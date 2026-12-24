#!/usr/bin/env python3
"""Behavioural test of the diff-boot-smoke.sh exit-code contract.

Drives the real script with stub row runners (DUETOS_DIFF_PROFILE_SCRIPT /
DUETOS_DIFF_BOCHS_SCRIPT), so no emulator is needed. Pins:
  - a Bochs (advisory row D) failure, skip or divergence never changes rc 0;
  - a QEMU row failure gives rc 1;
  - a QEMU A/B canonical divergence gives rc 2;
  - a QEMU row environment skip gives rc 3;
  - config-dependent timing/phase noise normalised by filter_canonical does
    not diverge rows;
  - serial interleave (a klog line inside a sentinel, or another writer's
    fragment glued in front of one) is repaired, not dropped: the repaired
    rows converge, and a sentinel that is missing or differs after repair
    still diverges (flake family FL-diff-boot-smoke-trunc);
  - all of that with the CR LF line ends of a real serial log too.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/test/diff-boot-smoke.sh"

# Stub profile runner: row identity comes from the env the matrix sets
# (DUETOS_CPU=max -> B, DUETOS_LEGACY=1 -> C, else A). STUB_RC_<row> is the
# exit status, STUB_EXTRA_<row> an extra sentinel line to log.
QEMU_STUB = r"""#!/usr/bin/env bash
profile="$1"; dir="$2"
row=A
[[ "${DUETOS_CPU:-}" == "max" ]] && row=B
[[ "${DUETOS_LEGACY:-}" == "1" ]] && row=C
rcvar="STUB_RC_${row}"; extravar="STUB_EXTRA_${row}"
{
  echo "[smoke] bringup-complete"
  echo "[boot] kernel up"
  case "${row}" in
    A) echo "[boot] phase=sched complete t=58663 dur=57664ms"
       echo "[boot] phase=paging complete t=0 dur=17245374586cyc(pre-clock)"
       echo "[boot] stack canary randomized (source=tsc-mixed)"
       echo "[t=1.5ms] [I] boot : metrics bringup-complete   heap_used=10   heap_free=20   frames_free=67693   ctx_switches=4"
       echo "[smoke] sched stats at entry: live=0x1 sleeping=0x2" ;;
    B) echo "[boot] phase=sched complete t=59361 dur=58314ms"
       echo "[boot] phase=paging complete t=0 dur=14607999216cyc(pre-clock)"
       echo "[boot] stack canary randomized (source=rdseed)"
       echo "[t=1.9ms] [I] boot : metrics bringup-complete   heap_used=11   heap_free=21   frames_free=67694   ctx_switches=5"
       echo "[smoke] sched stats at entry: live=0x1 sleeping=0x2" ;;
    C) echo "[boot] DuetOS kernel reached long mode."
       echo "[boot] phase=sched complete t=75662 dur=74581ms"
       echo "[boot] phase=paging complete t=0 dur=18069510834cyc(pre-clock)"
       echo "[boot] stack canary randomized (source=tsc-mixed)"
       echo "[t=2.1ms] [I] boot : metrics bringup-complete   heap_used=12   heap_free=22   frames_free=65844   ctx_switches=6"
       echo "[smoke] sched stats at entry: live=0x1 sleeping=0x2[t=88417.461ms] [I] cap-audit : syscall allow   nr=0x99" ;;
  esac
  # %b so one STUB_EXTRA can carry several physical lines (backslash-n).
  [[ -n "${!extravar:-}" ]] && printf '%b\n' "${!extravar}"
  true
} | { if [[ -n "${STUB_CRLF:-}" ]]; then sed 's/$/\r/'; else cat; fi; } > "${dir}/smoke-${profile}.log"
exit "${!rcvar:-0}"
"""

BOCHS_STUB = r"""#!/usr/bin/env bash
profile="$1"; dir="$2"
{
  echo "[smoke] bringup-complete"
  [[ -n "${STUB_EXTRA_D:-}" ]] && echo "${STUB_EXTRA_D}"
} > "${dir}/bochs-${profile}.log"
echo "limit=${DUETOS_TIMEOUT:-none}" > "${STUB_LIMIT_FILE:-/dev/null}"
exit "${STUB_RC_D:-0}"
"""


def write_exe(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def run(case_env: dict[str, str]) -> tuple[int, str]:
    tmp = Path(tempfile.mkdtemp(prefix="diffboot-"))
    try:
        bindir = tmp / "bin"
        bindir.mkdir()
        (bindir / "duetos.iso").write_bytes(b"iso")
        stubs = tmp / "stubs"
        stubs.mkdir()
        write_exe(stubs / "qemu-system-x86_64", "#!/bin/sh\nexit 0\n")
        write_exe(stubs / "profile.sh", QEMU_STUB)
        write_exe(stubs / "bochs.sh", BOCHS_STUB)
        env = dict(os.environ)
        env["PATH"] = str(stubs) + os.pathsep + env.get("PATH", "")
        env["DUETOS_DIFF_PROFILE_SCRIPT"] = str(stubs / "profile.sh")
        env["DUETOS_DIFF_BOCHS_SCRIPT"] = str(stubs / "bochs.sh")
        env.pop("DUETOS_BOCHS_TIMEOUT", None)
        env.update(case_env)
        p = subprocess.run(
            ["bash", str(SCRIPT), "bringup", str(bindir)],
            env=env, capture_output=True, text=True, timeout=120,
        )
        return p.returncode, p.stdout + p.stderr
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


SLEEP = "[smoke] sleeping ticks=0x0000000000000064"
BLOCK_WHOLE = "[block] registered name=raid_st0 handle=0x4 gen=0x1 writable=yes"
KLOG = "[t=76281.421ms] [D] arch/timer : tick   val=0x1ce8 (7400)"
MARKER = "[boot] >>> SmokeProfileSleepAndExit"
SPAWN = '[ring3] elf spawn name="/bin/netd_probe" pid=0xb entry=0x400080 stack_top=0x7ffff000'
PE_SPAWN = '[ring3] pe spawn name="ring3-hello-pe" pid=0xc entry=0x140001000 image_base=0x140000000 stack_top=0x7ffff000'
HELLO = "Hello from ring 3!"

CASES = [
    ("all rows agree", {}, 0),
    ("bochs fails (rc1) -> still 0", {"STUB_RC_D": "1"}, 0),
    ("bochs skips (rc2) -> still 0", {"STUB_RC_D": "2"}, 0),
    ("bochs canonical differs -> still 0", {"STUB_EXTRA_D": "[smoke] only-in-bochs"}, 0),
    ("config-dependent noise (timing, canary source, metrics, long-mode line, torn line) is normalised", {}, 0),
    ("QEMU row B fails -> 1", {"STUB_RC_B": "1"}, 1),
    ("QEMU row C fails with bochs ok -> 1", {"STUB_RC_C": "1"}, 1),
    ("QEMU A/B canonical diff -> 2", {"STUB_EXTRA_B": "[smoke] only-in-b"}, 2),
    ("QEMU row env skip -> 3", {"STUB_RC_A": "2"}, 3),
    # Serial interleave, shapes taken from the CI artifacts of runs
    # 50575391554 (glued prefix) and 50566708067 (klog line inside a sentinel).
    ("fragment glued before a sentinel is split off -> 0",
     {"STUB_EXTRA_A": "0xffffffff8954c810" + SLEEP,
      "STUB_EXTRA_B": SLEEP, "STUB_EXTRA_C": SLEEP}, 0),
    ("klog line inside a sentinel is split out and the sentinel rejoined -> 0",
     {"STUB_EXTRA_A": BLOCK_WHOLE,
      "STUB_EXTRA_B": "[block] registered name=" + KLOG + "\\nraid_st0 handle=0x4 gen=0x1 writable=yes",
      "STUB_EXTRA_C": "[block] registered name=raid_st0 handle=0x4 gen=0x1" + KLOG + "\\n writable=yes"}, 0),
    # A boot marker is one write, newline included. It lands inside a line that
    # another writer prints in pieces, also behind a blank (PR 519, job
    # 157694203823: row C lacked the marker; saved boot logs show the shapes).
    ("boot marker behind a fragment that ends in a blank -> 0",
     {"STUB_EXTRA_A": "[guard] " + MARKER + "\\nALLOW kind=pe",
      "STUB_EXTRA_B": MARKER, "STUB_EXTRA_C": MARKER}, 0),
    ("boot marker inside a sentinel is taken out and the sentinel rejoined -> 0",
     {"STUB_EXTRA_A": MARKER + "\\n" + BLOCK_WHOLE,
      "STUB_EXTRA_B": "[block] registered name=" + MARKER + "\\nraid_st0 handle=0x4 gen=0x1 writable=yes",
      "STUB_EXTRA_C": "[block] registered " + MARKER + "\\nname=raid_st0 handle=0x4 gen=0x1 writable=yes"}, 0),
    # The same for the spawn line, which lands behind the blank of a user program's unfinished line (2026-12-22, row C).
    ("spawn line behind a fragment that ends in a blank -> 0",
     {"STUB_EXTRA_A": SPAWN, "STUB_EXTRA_B": SPAWN,
      "STUB_EXTRA_C": "[duet-pkg] writing " + SPAWN + "\\n/tmp/selftest.toml.part" + KLOG + "\\n"}, 0),
    ("spawn line really missing on C -> 2",
     {"STUB_EXTRA_A": SPAWN, "STUB_EXTRA_B": SPAWN, "STUB_EXTRA_C": "[duet-pkg] writing /tmp/selftest.toml.part"}, 2),
    # The PE spawn line is one guarded write like the ELF one (kernel/proc/spawn.cpp).
    ("PE spawn line behind a fragment that ends in a blank -> 0",
     {"STUB_EXTRA_A": PE_SPAWN, "STUB_EXTRA_B": PE_SPAWN,
      "STUB_EXTRA_C": "[duet-pkg] writing " + PE_SPAWN + "\\n/tmp/selftest.toml.part" + KLOG + "\\n"}, 0),
    ("PE spawn line really missing on C -> 2",
     {"STUB_EXTRA_A": PE_SPAWN, "STUB_EXTRA_B": PE_SPAWN, "STUB_EXTRA_C": "[duet-pkg] writing /tmp/selftest.toml.part"}, 2),
    # A shell prompt has no newline, so the next writer's line stands behind it: the user
    # shell's `duet$ `, the kernel shell's `$ `. Also when a klog line landed in between.
    ("program text behind a shell prompt -> 0",
     {"STUB_EXTRA_A": HELLO, "STUB_EXTRA_B": "duet$ " + HELLO, "STUB_EXTRA_C": "$ " + HELLO}, 0),
    ("program text behind a prompt and a klog line -> 0",
     {"STUB_EXTRA_A": HELLO, "STUB_EXTRA_B": "duet$ " + KLOG + "\\n" + HELLO,
      "STUB_EXTRA_C": "duet$ duet$ " + HELLO}, 0),
    ("sentinel behind a shell prompt -> 0",
     {"STUB_EXTRA_A": MARKER + "\\n" + SLEEP, "STUB_EXTRA_B": "duet$ " + MARKER + "\\nduet$ " + SLEEP,
      "STUB_EXTRA_C": "$ " + MARKER + "\\n" + SLEEP}, 0),
    # A klog line and the prompt that the shell draws again after it, inside a sentinel.
    ("a prompt alone between the halves of a sentinel -> 0",
     {"STUB_EXTRA_A": BLOCK_WHOLE, "STUB_EXTRA_B": BLOCK_WHOLE,
      "STUB_EXTRA_C": "[block] registered name=" + KLOG + "\\nduet$ \\nraid_st0 handle=0x4 gen=0x1 writable=yes"}, 0),
    ("rest of a sentinel behind a redrawn prompt -> 0",
     {"STUB_EXTRA_A": BLOCK_WHOLE, "STUB_EXTRA_B": BLOCK_WHOLE,
      "STUB_EXTRA_C": "[block] registered name=" + KLOG + "\\n$ raid_st0 handle=0x4 gen=0x1 writable=yes"}, 0),
    ("program line after a sentinel that lost its end -> 2",
     {"STUB_EXTRA_A": BLOCK_WHOLE + "\\n" + HELLO, "STUB_EXTRA_B": BLOCK_WHOLE + "\\n" + HELLO,
      "STUB_EXTRA_C": "[block] registered name=" + KLOG + "\\n" + HELLO}, 2),
    ("only the prompt on B, no program text -> 2",
     {"STUB_EXTRA_A": HELLO, "STUB_EXTRA_B": "duet$ ", "STUB_EXTRA_C": "$ " + HELLO}, 2),
    ("other text behind the prompt on B -> 2",
     {"STUB_EXTRA_A": HELLO, "STUB_EXTRA_B": "duet$ " + HELLO[:-1], "STUB_EXTRA_C": HELLO}, 2),
    ("a prompt alone changes nothing -> 0",
     {"STUB_EXTRA_A": "duet$ ", "STUB_EXTRA_B": "$ ", "STUB_EXTRA_C": "duet$ ls\\n$"}, 0),
    ("boot marker really missing on A -> 2",
     {"STUB_EXTRA_A": "[guard] ALLOW kind=pe",
      "STUB_EXTRA_B": MARKER, "STUB_EXTRA_C": MARKER}, 2),
    ("boot marker cut off on A -> 2",
     {"STUB_EXTRA_A": "[guard] " + MARKER[:-4],
      "STUB_EXTRA_B": MARKER, "STUB_EXTRA_C": MARKER}, 2),
    ("sentinel really missing on A (only the fragment left) -> 2",
     {"STUB_EXTRA_A": "0xffffffff8954c810",
      "STUB_EXTRA_B": SLEEP, "STUB_EXTRA_C": SLEEP}, 2),
    ("torn sentinel whose rejoined text differs -> 2",
     {"STUB_EXTRA_A": BLOCK_WHOLE,
      "STUB_EXTRA_B": "[block] registered name=" + KLOG + "\\nraid_st9 handle=0x4 gen=0x1 writable=yes",
      "STUB_EXTRA_C": BLOCK_WHOLE}, 2),
]


def main() -> int:
    if shutil.which("bash") is None or sys.platform == "win32":
        print("SKIP: needs a POSIX bash (CI/Node1)")
        return 0
    bad = 0
    for name, env, want in CASES + [(f"{n} (CR LF)", {**e, "STUB_CRLF": "1"}, w) for n, e, w in CASES]:
        rc, out = run(env)
        status = "ok" if rc == want else "FAIL"
        print(f"{status}: {name}: rc={rc} want={want}")
        if rc != want:
            bad += 1
            print(out[-1500:])
    # The advisory row cannot pass yet, so it must not use up the job's time: its limit is its own, not the matrix's.
    with tempfile.TemporaryDirectory() as tmp:
        limit = Path(tmp) / "limit"
        run({"STUB_LIMIT_FILE": str(limit), "DUETOS_TIMEOUT": "480"})
        got = limit.read_text(encoding="utf-8").strip()
    print(f"{'ok' if got == 'limit=90' else 'FAIL'}: bochs row has its own time limit: {got}")
    bad += got != "limit=90"
    if bad:
        return 1
    print(f"diff-boot rc contract: {len(CASES)} cases ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
