#!/usr/bin/env python3
"""Serial sentinels in smoke scripts survive COM1 interleave.

CI job 156111096176 (run 50592477174, "tool smoke (env-powerbtn-smoke.sh)")
exited 2 with "SKIP ... no PWRBTN sentinel" although the guest printed it.
The log held

    [net/tcp-selftest] PASS ([env/sci] PWRBTN_STS latched

because the TCP selftest wrote its verdict as three bare SerialWrite calls
and the SCI handler's single-call sentinel landed between them.
env-powerbtn-smoke.sh matched the sentinel anchored at line start
(`^\\[env/sci\\] ...`), so a delivered SCI read as a strict SKIP.

Part 1 drives the real env-powerbtn-smoke.sh (copied into a scratch tree
next to stub tools/qemu/run.sh and qmp.sh, so no emulator is needed):
  - the real interleaved line from that job gives PASS (rc 0);
  - a sentinel glued after any fragment, or the armed milestone glued after
    one, still counts;
  - a log without the sentinel (other [env/sci] lines only, or the sentinel
    text torn across two lines) is still a strict SKIP (rc 2), and a panic
    after the sentinel is still a FAIL (rc 1).

Part 2 is a ratchet over the smoke shell scripts: a line-start-anchored
`^\\[tag\\]` match on a serial log is only allowed at the sites listed in
ALLOWED_ANCHORED, each with the reason it stays anchored.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/test/env-powerbtn-smoke.sh"

# Stub guest: logs STUB_LOG (printf %b, so one value carries several lines),
# stays alive STUB_LIFE seconds (the script waits for it to lead its own
# process group), then exits like a guest that powered off.
RUN_STUB = r"""#!/usr/bin/env bash
printf '%b\n' "${STUB_LOG:-}"
# Let the script's first armed()/latched() poll see the log before QMP
# starts reporting "shutdown" (otherwise a PASS case can read as rc=2).
sleep 1
: > "${STUB_MARK}"
sleep "${STUB_LIFE:-4}"
"""

# Stub QMP: `status` reports "running" until the stub guest has written its
# whole log, then "shutdown" (the CI race: the box powers itself off right
# after the output); every other command (powerdown) succeeds silently.
QMP_STUB = r"""#!/usr/bin/env bash
case "${1:-}" in
    status)
        st=running
        [[ -f "${STUB_MARK}" ]] && st=shutdown
        printf '{"return": {"running": false, "singlestep": false, "status": "%s"}}\n' "${st}" ;;
    *) printf '{"return": {}}\n' ;;
esac
"""

ARMED = "[acpi/sci] armed"
SENTINEL = "[env/sci] PWRBTN_STS latched"
# Verbatim from the job log (timestamps and ANSI colour codes stripped).
CI_INTERLEAVE = "\\n".join(
    [
        "[net/tcp-selftest] PASS (rfc6675 sack scoreboard)",
        "[net/tcp-selftest] PASS ([env/sci] PWRBTN_STS latched",
        "[env/sci] power button -> ACPI shutdown",
        "[shutdown] prepare kind=poweroff",
        "[shutdown] prepare done hooks=0",
        "[t=17670.720ms] [W] core/halt : shutdown requested -- trying ACPI S5",
        "rfc3168 ecn data plane)",
        "[net/tcp-selftest] PASS (rfc9768 accecn)",
    ]
)
BOOT = "[boot] All subsystems online"

CASES = [
    ("real interleaved line from CI job 156111096176 -> PASS", {"STUB_LOG": f"{BOOT}\\n{ARMED}\\n{CI_INTERLEAVE}"}, 0),
    ("sentinel at line start -> PASS", {"STUB_LOG": f"{ARMED}\\n{SENTINEL}"}, 0),
    ("sentinel glued after a hex fragment -> PASS", {"STUB_LOG": f"{ARMED}\\n0xffffffff8954c810{SENTINEL}"}, 0),
    ("armed milestone glued after a fragment -> PASS", {"STUB_LOG": f"[smoke] tick={ARMED}\\n{SENTINEL}"}, 0),
    (
        "other [env/sci] lines but no sentinel, guest shut down -> strict SKIP",
        {"STUB_LOG": f"{ARMED}\\n[env/sci] power button -> ACPI shutdown\\n[shutdown] prepare kind=poweroff"},
        2,
    ),
    (
        "sentinel text torn across two lines -> strict SKIP",
        {"STUB_LOG": f"{ARMED}\\n[env/sci] PWRBTN_STS[t=1.0ms] [I] acpi : x\\n latched"},
        2,
    ),
    ("armed never printed, guest shut down -> strict SKIP", {"STUB_LOG": BOOT, "STUB_LIFE": "2"}, 2),
    ("panic after the sentinel -> FAIL", {"STUB_LOG": f"{ARMED}\\n{SENTINEL}\\nPANIC: boom"}, 1),
]


def write_exe(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def run(case_env: dict[str, str]) -> tuple[int, str]:
    tmp = Path(tempfile.mkdtemp(prefix="pb-interleave-"))
    try:
        (tmp / "tools/test").mkdir(parents=True)
        (tmp / "tools/qemu").mkdir(parents=True)
        (tmp / "build/x86_64-release").mkdir(parents=True)
        (tmp / "build/x86_64-release/duetos.iso").write_bytes(b"iso")
        (tmp / "work").mkdir()
        write_exe(tmp / "tools/test/env-powerbtn-smoke.sh", SCRIPT.read_text(encoding="utf-8"))
        write_exe(tmp / "tools/qemu/run.sh", RUN_STUB)
        write_exe(tmp / "tools/qemu/qmp.sh", QMP_STUB)
        env = dict(os.environ)
        env.update(
            {
                "DUETOS_PRESET": "x86_64-release",
                "DUETOS_SMOKE_STRICT": "1",
                "PB_ARMED_WAIT_SECS": "6",
                "PB_OBSERVE_SECS": "2",
                "TMPDIR": str(tmp / "work"),
                "STUB_MARK": str(tmp / "work/guest-printed"),
            }
        )
        env.update(case_env)
        p = subprocess.run(
            ["bash", str(tmp / "tools/test/env-powerbtn-smoke.sh")],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            start_new_session=True,
        )
        return p.returncode, p.stdout + p.stderr
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# Anchored `^\[tag\]` matches that stay, keyed by script and a substring of
# the line. Everything else under SCAN_GLOBS must match the tag anywhere.
ALLOWED_ANCHORED: dict[str, list[tuple[str, str]]] = {
    # The canonical filter runs after the serial-interleave repair of
    # PR #506 (untangle_serial) where that has landed; the repair, not the
    # anchor, is what makes it interleave-tolerant. Owned by that change.
    "tools/test/diff-boot-smoke.sh": [("", "canonical filter owned by the diff-boot interleave repair")],
    # DP-20 deliberately requires each legacy-identity row on a line of its
    # own and compares the anchored row count with the summary: a glued row
    # must FAIL there, so loosening it would hide the defect it detects.
    "tools/test/iommu-smoke.sh": [
        ("legacy-identity", "line-anchored rows are the DP-20 gate itself"),
        ('grep -nE "^\\[iommu\\]|^\\[dma-fault-probe\\]', "failure diagnostics only, no verdict"),
        ('grep -E "^\\[dmar|^\\[vtd', "success report only, no verdict"),
    ],
    "tools/test/profile-boot-smoke.sh": [
        ("grep -aE '^\\[smoke\\]|^\\[boot\\] >>>", "failure diagnostics only, no verdict"),
        ("grep -aE '^\\[hello-pe\\]", "failure diagnostics only, no verdict"),
    ],
    "tools/test/qemu-hda-audible-smoke.sh": [("grep -aE '^\\[hda|", "log excerpt only, no verdict")],
    # Interactive report rigs: they print a report and never set an exit
    # status from these matches.
    "tools/test/run-elf.sh": [("elfexec", "report only"), ("elf-load", "report only")],
    "tools/test/run-exe.sh": [("peexec", "report only"), ("pe-load", "report only")],
    # Not serial logs: Cargo.toml sections.
    "tools/test/fuzz-rust-wifi80211.sh": [("dependencies", "Cargo.toml, not a serial log")],
}
SCAN_GLOBS = ("tools/test/*.sh", "tools/qemu/*.sh")
ANCHORED = re.compile(r"\^\\\[")


def anchored_violations() -> list[str]:
    bad: list[str] = []
    scanned: set[str] = set()
    for pattern in SCAN_GLOBS:
        for path in sorted(ROOT.glob(pattern)):
            rel = path.relative_to(ROOT).as_posix()
            scanned.add(rel)
            allowed = ALLOWED_ANCHORED.get(rel, [])
            for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if line.lstrip().startswith("#") or not ANCHORED.search(line):
                    continue
                if any(needle in line for needle, _reason in allowed):
                    continue
                bad.append(f"{rel}:{lineno}: {line.strip()}")
    # A scan that finds no scripts would pass vacuously.
    if SCRIPT.relative_to(ROOT).as_posix() not in scanned:
        bad.append(f"ratchet scanned {len(scanned)} scripts and not {SCRIPT.relative_to(ROOT).as_posix()}")
    return bad


def main() -> int:
    failures = 0

    violations = anchored_violations()
    for v in violations:
        print(f"FAIL: line-start-anchored serial sentinel match (interleave-fragile): {v}")
    failures += len(violations)
    if not violations:
        print("ok: no unlisted ^\\[tag\\] serial matches in smoke scripts")

    ran = 0
    if sys.platform == "win32" or shutil.which("bash") is None or shutil.which("setsid") is None:
        print("SKIP: behavioural cases need a POSIX bash with setsid (CI/Node1)")
    else:
        for name, env, want in CASES:
            ran += 1
            rc, out = run(env)
            status = "ok" if rc == want else "FAIL"
            print(f"{status}: {name}: rc={rc} want={want}")
            if rc != want:
                failures += 1
                print(out[-1500:])

    if failures:
        print(f"env-powerbtn interleave contract: {failures} failure(s)")
        return 1
    print(f"env-powerbtn interleave contract: ratchet ok, {ran}/{len(CASES)} behavioural cases run and ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
