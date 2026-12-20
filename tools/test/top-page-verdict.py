#!/usr/bin/env python3
"""Boot verdict for tools/test/top-page-syscall-smoke.sh (va_probe=top-page).

WHY
    The top-page probe ends with one deliberate ring-3 #PF: a `syscall` that
    ends exactly at the user VA ceiling returns to 0x7FFFFFFFF000, which is
    canonical but never mappable, and DuetOS kills a Linux task on a plain
    ring-3 #PF. That kill is the point of the leg (a ring-3 fault, not a CPL0
    #GP), but the strict boot verifier (verify-boot-verdict.py) forbids every
    `[task-kill]`, `#PF ...` and CPU-exception line, so the run could never
    pass it.

    This tool removes exactly that one expected kill record and nothing else,
    then runs the unchanged strict verifier on the rest:
      - the probe must have announced the kill first
        (`[top-page-probe] expect one ring-3 fault (unmapped fetch) va=0x7ffffffff000
        pid=...`),
        after `[smoke] top-page-syscall OK`;
      - the record is the first `[task-kill]` after the announcement, its task
        is `top-page-probe`, the vector is #PF and rip = cr2 = 0x7ffffffff000;
      - the record ends at the first `[sched] finalizing task cancellation`
        line for `top-page-probe` (reason=UserFault);
      - only lines inside that window that match a forbidden verifier
        signature AND the known shape of a ring-3 kill dump are dropped. A
        second kill, a kill of another task, a kernel fault or any FAIL line
        inside the window stays in the log and fails the verifier.
    It then requires every leg's evidence line (see REQUIRED_ONCE).

USAGE
    top-page-verdict.py LOG --expected-cpus N --completion-sentinel S
    top-page-verdict.py --self-test

EXIT
    0 pass, 1 fail. One JSON line on stdout either way.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("duetos_verify_boot_verdict", HERE / "verify-boot-verdict.py")
assert _spec is not None and _spec.loader is not None
vbv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vbv)

CEILING = 0x7FFFFFFFF000
GATE_RIP = 0x800000000000

HEX = rb"0x([0-9a-fA-F]+)"
# The serial log is shared by every CPU and not every kernel writer holds the
# line lock, so another writer's partial output ("[guard] ") can land in front
# of a line this probe depends on. Evidence lines are therefore matched as the
# END of a physical line (search + "$"), never as a bare substring. The kill
# record itself is emitted under one SerialLineGuard starting with "\n", so
# its head and fields always start a physical line and stay "^"-anchored.
ANNOUNCE_RE = re.compile(rb"\[top-page-probe\] expect one ring-3 fault \(unmapped fetch\) va=" + HEX + rb" pid=" + HEX + rb"$")
KILL_HEAD_RE = re.compile(rb"^\[task-kill\] ring-3 task took (.*)$")
TASK_RE = re.compile(rb"^  task : (.*)$")
RIP_RE = re.compile(rb"^  rip  : " + HEX)
CR2_RE = re.compile(rb"^  cr2  : " + HEX)
FINAL_RE = re.compile(rb'\[sched\] finalizing task cancellation id=' + HEX + rb' name="([^"]*)" reason=([A-Za-z]+)$')
GATE_REFUSED_RE = re.compile(rb"\[arch/iretq\] non-canonical ring-3 return RIP refused  rip=" + HEX
                             + rb"  vector=" + HEX + rb"  task=" + HEX + rb"$")

# Lines of a ring-3 #PF kill dump (arch/x86_64/traps.cpp TrapDispatch,
# IsolateTask leg) that trip a strict-verifier signature. Only these may be
# dropped, and only inside the announced window.
KILL_DUMP_DROPPABLE = (
    re.compile(rb"^\[task-kill\] ring-3 task took #PF"),
)

REQUIRED_ONCE = (
    b"[va-probe] start va_probe=top-page",
    b"[smoke] top-page-syscall OK",
    b"[va-probe] rip-gate linux leg OK: SIGSEGV si_code=SI_KERNEL uc_rip=2^47, handler ran in ring 3",
    b"[va-probe] all legs finished",
)
REQUIRED_PATTERN_ONCE = tuple(
    re.compile(re.escape(label) + rb" done pid=" + HEX + rb" \(process gone\)$")
    for label in (b"[va-probe] top-page leg", b"[va-probe] rip-gate linux leg", b"[va-probe] rip-gate native leg"))


class TopPageVerdictError(Exception):
    def __init__(self, code: str, detail: str, line: int | None = None) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.line = line

    def payload(self) -> dict[str, object]:
        out: dict[str, object] = {"ok": False, "code": self.code, "detail": self.detail}
        if self.line is not None:
            out["line"] = self.line
        return out


def _hex(match: re.Match[bytes], group: int = 1) -> int:
    return int(match.group(group), 16)


def _is_forbidden(line: bytes) -> bool:
    return any(pattern.search(line) for _, pattern in vbv.FORBIDDEN_PATTERNS)


def find_kill_window(lines: list[tuple[int, bytes]]) -> tuple[set[int], dict[str, object]]:
    """Return the line numbers to drop and a summary of the expected kill."""
    ok_at = [n for n, l in lines if l.endswith(b"[smoke] top-page-syscall OK")]
    announces = [(i, n, m) for i, (n, l) in enumerate(lines) if (m := ANNOUNCE_RE.search(l))]
    if len(announces) != 1:
        raise TopPageVerdictError("announce_count", f"expected one kill announcement, saw {len(announces)}")
    a_idx, a_line, a_match = announces[0]
    if _hex(a_match, 1) != CEILING:
        raise TopPageVerdictError("announce_va", "announcement names the wrong address", a_line)
    if len(ok_at) != 1 or ok_at[0] > a_line:
        raise TopPageVerdictError("ok_before_announce", "[smoke] top-page-syscall OK must precede the announcement")

    head_idx = None
    end_idx = None
    for i in range(a_idx + 1, len(lines)):
        n, l = lines[i]
        if head_idx is None and b"[task-kill]" in l:
            head_idx = i
            continue
        m = FINAL_RE.search(l)
        if m is not None and m.group(2) == b"top-page-probe":
            if m.group(3) != b"UserFault":
                raise TopPageVerdictError("kill_reason", f"top-page-probe ended with reason {m.group(3)!r}", n)
            end_idx = i
            break
    if head_idx is None:
        raise TopPageVerdictError("no_kill", "no [task-kill] after the announcement")
    if end_idx is None or end_idx < head_idx:
        raise TopPageVerdictError("no_kill_end", "no UserFault finalization of top-page-probe after the kill")
    head_line, head = lines[head_idx]
    hm = KILL_HEAD_RE.fullmatch(head)
    if hm is None or not hm.group(1).startswith(b"#PF"):
        raise TopPageVerdictError("kill_vector", "the first kill after the announcement is not a ring-3 #PF", head_line)

    task = rip = cr2 = None
    kills = 0
    for n, l in lines[head_idx:end_idx + 1]:
        if b"[task-kill]" in l:
            kills += 1
        if task is None and (m := TASK_RE.match(l)):
            task = m.group(1)
        if rip is None and (m := RIP_RE.match(l)):
            rip = _hex(m)
        if cr2 is None and (m := CR2_RE.match(l)):
            cr2 = _hex(m)
    if kills != 1:
        raise TopPageVerdictError("kill_count", f"{kills} kill records in the expected window", head_line)
    if task is None or b"top-page-probe" not in task:
        raise TopPageVerdictError("kill_task", f"killed task is {task!r}, not top-page-probe", head_line)
    if rip != CEILING or cr2 != CEILING:
        raise TopPageVerdictError(
            "kill_address", f"rip={rip!r} cr2={cr2!r}, both must be {CEILING:#x}", head_line)

    drop: set[int] = set()
    for n, l in lines[head_idx:end_idx + 1]:
        if _is_forbidden(l) and any(p.search(l) for p in KILL_DUMP_DROPPABLE):
            drop.add(n)
    summary = {"kill_line": head_line, "kill_end_line": lines[end_idx][0], "dropped": len(drop)}
    return drop, summary


def check_legs(lines: list[tuple[int, bytes]]) -> dict[str, object]:
    texts = [l for _, l in lines]
    for want in REQUIRED_ONCE:
        count = sum(1 for l in texts if l.endswith(want))
        if count != 1:
            raise TopPageVerdictError("missing_evidence", f"{want.decode()!r} seen {count} times (want 1)")
    for pattern in REQUIRED_PATTERN_ONCE:
        count = sum(1 for l in texts if pattern.search(l))
        if count != 1:
            raise TopPageVerdictError("missing_evidence", f"{pattern.pattern!r} seen {count} times (want 1)")
    refused = [(n, _hex(m)) for n, l in lines if (m := GATE_REFUSED_RE.search(l))]
    if len(refused) != 2 or any(v != GATE_RIP for _, v in refused):
        raise TopPageVerdictError(
            "gate_refusals", f"want exactly 2 gate refusals of rip={GATE_RIP:#x}, saw {refused}")
    native_end = [n for n, l in lines if (m := FINAL_RE.search(l)) and m.group(2) == b"va-gate-native"]
    native_ok = [n for n, l in lines
                 if (m := FINAL_RE.search(l)) and m.group(2) == b"va-gate-native" and m.group(3) == b"UserFault"]
    if len(native_end) != 1 or len(native_ok) != 1:
        raise TopPageVerdictError("native_leg", "va-gate-native must be cancelled once with reason=UserFault")
    return {"gate_refusals": len(refused)}


def verify(path: Path, *, expected_cpus: int, completion_sentinel: str) -> dict[str, object]:
    try:
        lines = list(vbv._bounded_lines(path))
    except vbv.VerdictError as exc:
        raise TopPageVerdictError(exc.code, exc.detail, exc.line) from exc
    drop, kill = find_kill_window(lines)
    legs = check_legs(lines)
    with tempfile.TemporaryDirectory() as tmp:
        filtered = Path(tmp) / "filtered.log"
        with filtered.open("wb") as out:
            for n, l in lines:
                if n not in drop:
                    out.write(l + b"\n")
        try:
            strict = vbv.verify_boot_log(filtered, expected_cpus=expected_cpus,
                                         completion_sentinel=completion_sentinel, expected_exit_class="pass")
        except vbv.VerdictError as exc:
            # Map the filtered line number back to the original log.
            kept = [n for n, _ in lines if n not in drop]
            orig = kept[exc.line - 1] if exc.line is not None and 0 < exc.line <= len(kept) else None
            raise TopPageVerdictError(f"strict_{exc.code}", exc.detail, orig) from exc
    return {"ok": True, "code": "pass", "expected_kill": kill, "legs": legs, "strict": strict}


# ---------------------------------------------------------------------------
# Self-test on synthetic logs: the tolerance must stay exactly one kill wide.
# ---------------------------------------------------------------------------

def _synthetic(kill_task: str = "top-page-probe", rip: str = "0x00007ffffffff000",
               extra_kill: bool = False, announce: bool = True, gate_refusals: int = 2,
               kill_in_window_extra: bytes | None = None, start_prefix: bytes = b"",
               head_prefix: bytes = b"") -> bytes:
    rows = [
        b"[smp] online=4/4",
        b"[boot-report] result=pass",
        start_prefix + b"[va-probe] start va_probe=top-page",
        b"[top-page-probe] ok mmap-fixed-reserved-page rc=0xfffffffffffffff4",
        b"[smoke] top-page-syscall OK",
    ]
    if announce:
        rows.append(b"[top-page-probe] expect one ring-3 fault (unmapped fetch) va=0x7ffffffff000 pid=0x2a")
    rows += [
        b"",
        head_prefix + b"[task-kill] ring-3 task took #PF Page fault \xe2\x80\x94 terminating",
        b"  task : " + kill_task.encode(),
        b"  rip  : " + rip.encode(),
        b"  cr2  : " + rip.encode(),
    ]
    if kill_in_window_extra is not None:
        rows.append(kill_in_window_extra)
    rows += [
        b'[sched] finalizing task cancellation id=0x2b name="' + kill_task.encode() + b'" reason=UserFault',
        b"[va-probe] top-page leg done pid=0x2a (process gone)",
    ]
    rows += [b"[arch/iretq] non-canonical ring-3 return RIP refused  rip=0x0000800000000000  vector=0x80  task=0x30"]
    rows += [b"[va-probe] rip-gate linux leg OK: SIGSEGV si_code=SI_KERNEL uc_rip=2^47, handler ran in ring 3",
             b"[va-probe] rip-gate linux leg done pid=0x2c (process gone)"]
    rows += [b"[arch/iretq] non-canonical ring-3 return RIP refused  rip=0x0000800000000000  vector=0x80  task=0x31"
             ] * (gate_refusals - 1)
    rows += [b'[sched] finalizing task cancellation id=0x31 name="va-gate-native" reason=UserFault',
             b"[va-probe] rip-gate native leg done pid=0x2d (process gone)",
             b"[va-probe] all legs finished"]
    if extra_kill:
        rows += [b"[task-kill] ring-3 task took #GP General protection \xe2\x80\x94 terminating"]
    rows += [b"[smoke] profile=bringup complete",
             b"smoke: qemu_rc=33 exit_class=pass exit_phase=n/a"]
    return b"\n".join(rows) + b"\n"


def self_test() -> int:
    cases = [
        ("good", _synthetic(), True),
        ("second kill elsewhere", _synthetic(extra_kill=True), False),
        ("kill of another task", _synthetic(kill_task="synxtest"), False),
        ("kill at another address", _synthetic(rip="0x0000000000401000"), False),
        ("no announcement", _synthetic(announce=False), False),
        ("one gate refusal", _synthetic(gate_refusals=1), False),
        ("kernel fault inside window", _synthetic(kill_in_window_extra=b"PANIC: arch/traps"), False),
        ("fail line inside window", _synthetic(kill_in_window_extra=b"[va-probe] FAIL top-page leg value=0x1"), False),
        # Seen on Node1 (lgtp-try3): a writer without the line lock left
        # "[guard] " in front of an evidence line. Tolerated ...
        ("foreign fragment before evidence", _synthetic(start_prefix=b"[guard] "), True),
        # ... but never when the fragment is itself a forbidden signature,
        ("forbidden fragment before evidence", _synthetic(start_prefix=b"PANIC: x "), False),
        # and the kill head (emitted under SerialLineGuard after "\n") must
        # start its line, so a prefixed head is refused.
        ("kill head not at line start", _synthetic(head_prefix=b"[guard] "), False),
    ]
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name, blob, want in cases:
            p = Path(tmp) / "case.log"
            p.write_bytes(blob)
            try:
                verify(p, expected_cpus=4, completion_sentinel="[smoke] profile=bringup complete")
                got = True
            except TopPageVerdictError:
                got = False
            if got != want:
                print(f"SELF-TEST FAIL: {name}: verdict {got}, want {want}")
                bad += 1
    print("self-test " + ("OK" if bad == 0 else f"FAILED ({bad})"))
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("log", nargs="?", type=Path)
    parser.add_argument("--expected-cpus", type=int, default=4)
    parser.add_argument("--completion-sentinel", default="[smoke] profile=bringup complete")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if args.log is None:
        parser.error("LOG is required unless --self-test")
    try:
        payload = verify(args.log, expected_cpus=args.expected_cpus, completion_sentinel=args.completion_sentinel)
    except TopPageVerdictError as exc:
        print(json.dumps(exc.payload(), sort_keys=True))
        return 1
    print(json.dumps(payload, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
