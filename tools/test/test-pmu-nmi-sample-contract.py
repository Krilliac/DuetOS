#!/usr/bin/env python3
"""L21b contract: PMU samples carry cpu, pid and a bounded caller chain.

QEMU TCG has no perfmon, so no CI boot ever runs the NMI watchdog's PMU
overflow path. The host tests (test_diag_pmu_bridge_g3,
test_perf_frames_l21b) pin the ring, the walker and the profiler ingest;
this script is the wiring guard for the code they cannot compile:
  1. traps.cpp hands the whole trap frame to NmiWatchdogHandleNmi;
  2. nmi_watchdog.cpp records through the 5-argument PerfRecord with a real
     CPU id and the pid from SchedNmiCurrentTaskSample (no lock / log
     process accessor such as CurrentProcess);
  3. the frame-pointer walk is gated on a ring-0 frame ((cs & 3) == 0) whose
     RSP lies inside the task's kernel stack, starts at the interrupted RSP
     and bounds return addresses to _text_start/_text_end;
  4. the NMI sample path neither logs nor touches the serial line;
  5. the heartbeat bridge forwards through ProfilerIngestPerfSamples, with
     no hard-coded cpu 0 / pid 0 / depth 1 call left;
  6. SchedNmiCurrentTaskSample reads current_task without CurrentCpuPinned
     or Current().
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
TRAPS = ROOT / "kernel" / "arch" / "x86_64" / "traps.cpp"
NMI = ROOT / "kernel" / "arch" / "x86_64" / "nmi_watchdog.cpp"
HEARTBEAT = ROOT / "kernel" / "diag" / "heartbeat.cpp"
SCHED = ROOT / "kernel" / "sched" / "sched.cpp"
PERF_H = ROOT / "kernel" / "diag" / "perf_profile.h"


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def function_body(src: str, signature_re: str) -> str | None:
    m = re.search(signature_re, src)
    if not m:
        return None
    i = src.index("{", m.end() - 1)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i : j + 1]
    return None


def main() -> int:
    errors = []
    traps = strip_comments(TRAPS.read_text(encoding="utf-8"))
    nmi = strip_comments(NMI.read_text(encoding="utf-8"))
    hb = strip_comments(HEARTBEAT.read_text(encoding="utf-8"))
    sched = strip_comments(SCHED.read_text(encoding="utf-8"))
    perf_h = strip_comments(PERF_H.read_text(encoding="utf-8"))

    # 1. Whole frame into the watchdog.
    if not re.search(r"NmiWatchdogHandleNmi\s*\(\s*\*\s*frame\s*\)", traps):
        errors.append("traps.cpp must call NmiWatchdogHandleNmi(*frame) (the sampler needs cs/rsp/rbp)")
    if re.search(r"NmiWatchdogHandleNmi\s*\(\s*frame\s*->\s*rip\s*\)", traps):
        errors.append("traps.cpp still passes only frame->rip to NmiWatchdogHandleNmi")

    # 2. Five-argument PerfRecord with real attribution.
    if not re.search(r"bool\s+NmiWatchdogHandleNmi\s*\(\s*const\s+TrapFrame\s*&\s*frame\s*\)", nmi):
        errors.append("nmi_watchdog.cpp: NmiWatchdogHandleNmi(const TrapFrame& frame) not found")
    sample = function_body(nmi, r"void\s+RecordPmuSample\s*\(\s*const\s+TrapFrame\s*&\s*frame\s*\)\s*\{")
    if sample is None:
        errors.append("nmi_watchdog.cpp: RecordPmuSample(const TrapFrame&) not found")
        sample = ""
    handler = function_body(nmi, r"bool\s+NmiWatchdogHandleNmi\s*\(\s*const\s+TrapFrame\s*&\s*frame\s*\)\s*\{") or ""
    if "RecordPmuSample(frame)" not in handler:
        errors.append("NmiWatchdogHandleNmi does not call RecordPmuSample(frame)")
    rec = re.search(r"PerfRecord\s*\(([^;]*)\)\s*;", sample, flags=re.S)
    if not rec:
        errors.append("RecordPmuSample does not call PerfRecord")
    else:
        args = [a.strip() for a in re.split(r",(?![^()]*\))", rec.group(1))]
        if len(args) != 5:
            errors.append(f"PerfRecord must take 5 arguments (rip, cpu, pid, callers, count); found {len(args)}")
        else:
            if args[0] != "frame.rip":
                errors.append("PerfRecord's rip must be frame.rip")
            if "CurrentCpuIdOrBsp" not in args[1]:
                errors.append("PerfRecord's cpu must come from cpu::CurrentCpuIdOrBsp()")
            if "pid" not in args[2] or re.fullmatch(r"0u?", args[2]):
                errors.append("PerfRecord's pid must be the sampled pid, not a constant")
            if args[3] != "callers" or args[4] != "caller_count":
                errors.append("PerfRecord must pass the walked callers / caller_count")
    if "SchedNmiCurrentTaskSample" not in sample:
        errors.append("RecordPmuSample must read the task through SchedNmiCurrentTaskSample")
    for bad in ("CurrentProcess", "CurrentTask(", "TaskProcess("):
        if bad in sample:
            errors.append(f"RecordPmuSample calls {bad} (may lock); use SchedNmiCurrentTaskSample")

    # 3. Walk gating.
    if not re.search(r"\(\s*frame\.cs\s*&\s*3u?\s*\)\s*==\s*0", sample):
        errors.append("the caller walk is not gated on a ring-0 frame ((frame.cs & 3) == 0)")
    if not (re.search(r"frame\.rsp\s*>=\s*stack_lo", sample) and re.search(r"frame\.rsp\s*<\s*stack_hi", sample)):
        errors.append("the caller walk is not gated on stack_lo <= frame.rsp < stack_hi")
    walk = re.search(r"PerfWalkFramePointers\s*\(([^;]*)\)\s*;", sample, flags=re.S)
    if not walk:
        errors.append("RecordPmuSample does not call PerfWalkFramePointers")
    else:
        wargs = [a.strip() for a in re.split(r",(?![^()]*\))", walk.group(1))]
        if len(wargs) != 7:
            errors.append(f"PerfWalkFramePointers takes 7 arguments; found {len(wargs)}")
        else:
            if wargs[0] != "frame.rbp" or wargs[1] != "frame.rsp" or wargs[2] != "stack_hi":
                errors.append("the walk must cover [frame.rsp, stack_hi) starting at frame.rbp")
            if "_text_start" not in wargs[3] or "_text_end" not in wargs[4]:
                errors.append("the walk must bound return addresses to [_text_start, _text_end)")
    if not re.search(r"inline\s+u32\s+PerfWalkFramePointers\s*\(\s*u64\s+rbp\s*,\s*u64\s+lo\s*,\s*u64\s+hi\s*,"
                     r"\s*u64\s+text_lo\s*,\s*u64\s+text_hi", perf_h):
        errors.append("perf_profile.h: PerfWalkFramePointers(rbp, lo, hi, text_lo, text_hi, ...) not found")

    # 4. No logging from NMI context.
    for bad in ("KLOG_", "SerialWrite", "Panic", "KMalloc", "SpinLock"):
        if bad in sample:
            errors.append(f"RecordPmuSample uses {bad} (NMI context: no logging, locks or allocation)")

    # 5. Bridge.
    bridge = function_body(hb, r"u32\s+BridgePmuSamplesToProfiler\s*\(\s*\)\s*\{") or ""
    if "ProfilerIngestPerfSamples" not in bridge:
        errors.append("BridgePmuSamplesToProfiler does not forward through ProfilerIngestPerfSamples")
    if re.search(r"ProfilerRecordSample\s*\([^;]*0u\s*,\s*0u\s*,", bridge, flags=re.S):
        errors.append("BridgePmuSamplesToProfiler still records cpu 0 / pid 0")

    # 6. NMI-safe accessor.
    acc = function_body(sched, r"bool\s+SchedNmiCurrentTaskSample\s*\([^)]*\)\s*\{")
    if acc is None:
        errors.append("sched.cpp: SchedNmiCurrentTaskSample not found")
    else:
        for bad in ("CurrentCpuPinned", "Current()", "CurrentTask()", "KLOG_", "SpinLock"):
            if bad in acc:
                errors.append(f"SchedNmiCurrentTaskSample uses {bad} (must be plain loads)")
        if "current_task" not in acc:
            errors.append("SchedNmiCurrentTaskSample must read PerCpu::current_task directly")

    if errors:
        for e in errors:
            print(f"FAIL: {e}")
        print(f"pmu-nmi-sample contract: {len(errors)} failure(s)")
        return 1
    print("pmu-nmi-sample contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
