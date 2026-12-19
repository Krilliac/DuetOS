#!/usr/bin/env python3
"""Contract: diff-boot-smoke is a BLOCKING gate on the QEMU rows (owner decision 16).

Rows A-C (QEMU) must converge; filter_canonical normalises the config-dependent
values. The Bochs row D is advisory inside diff-boot-smoke.sh, so the job must
not be continue-on-error, must fail the step on every non-zero matrix verdict
(rc 1 row failed, rc 2 divergence, rc 3 skip: the job installs every
prerequisite), must still write a GITHUB_STEP_SUMMARY with per-row rc, and the
script must keep the stub-runner overrides that tools/test/test-diff-boot-smoke-rc.py
drives. The behavioural rc mapping itself is that test's job.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_workflow_lib as lib  # noqa: E402

ROW = re.compile(r'^\s*"([^"|]+)\|(qemu|bochs)\|[^|"]*\|[^|"]*\|[01]\|([01])"\s*$')


def check(block: str, script: str) -> list[str]:
    errs: list[str] = []
    if re.search(r"^\s*continue-on-error:\s*true", block, re.M):
        errs.append("diff-boot-smoke job must be blocking (no continue-on-error)")
    if "GITHUB_STEP_SUMMARY" not in block:
        errs.append("diff-boot-smoke must write a GITHUB_STEP_SUMMARY (per-row rc)")
    if not re.search(r"^\s*0\)[^\n]*\bexit 0\b", block, re.M):
        errs.append("diff-boot-smoke step must `exit 0` when the matrix converges (rc 0)")
    if not re.search(r"^\s*exit 1\s*$", block, re.M):
        errs.append("diff-boot-smoke step must `exit 1` on every non-zero matrix verdict")
    if re.search(r"^\s*exit 0\s*$", block, re.M):
        errs.append("diff-boot-smoke step must not end in an unconditional `exit 0`")
    if "Roadmap.md" not in block:
        errs.append("diff-boot-smoke job comment must point at its Roadmap row (Bochs row D)")
    for needle in ("DUETOS_DIFF_PROFILE_SCRIPT", "DUETOS_DIFF_BOCHS_SCRIPT"):
        if needle not in script:
            errs.append(f"diff-boot-smoke.sh must keep the {needle} override")
    rows = [m for m in (ROW.match(ln) for ln in script.splitlines()) if m]
    if len(rows) < 4:
        errs.append(f"diff-boot-smoke.sh ROWS: expected at least 4 rows, parsed {len(rows)}")
    for m in rows:
        tag, engine, advisory = m.group(1), m.group(2), m.group(3)
        if engine == "bochs" and advisory != "1":
            errs.append(f"row {tag}: bochs row must have advisory=1, has {advisory}")
        if engine == "qemu" and advisory != "0":
            errs.append(f"row {tag}: QEMU row must be gating (advisory=0), has {advisory}")
    return errs


def self_test() -> None:
    bad = "    continue-on-error: true\n            3) echo x ;;\n          exit 0\n"
    errs = check(bad, '    "A-x|qemu|tcg|q|0|1"\n    "D-x|bochs|tcg|q|0|0"\n')
    assert any("blocking" in e for e in errs), errs
    assert any("exit 1" in e for e in errs), errs
    assert any("unconditional" in e for e in errs), errs
    assert any("advisory=1" in e for e in errs), errs
    assert any("gating" in e for e in errs), errs
    assert any("GITHUB_STEP_SUMMARY" in e for e in errs), errs
    assert any("DUETOS_DIFF_PROFILE_SCRIPT" in e for e in errs), errs


def main() -> int:
    self_test()
    jobs = lib.load_jobs(lib.WORKFLOWS / "build.yml")
    if "diff-boot-smoke" not in jobs:
        print("FAIL: build.yml has no diff-boot-smoke job")
        return 1
    script = (lib.ROOT / "tools/test/diff-boot-smoke.sh").read_text(encoding="utf-8")
    errs = check(jobs["diff-boot-smoke"], script)
    for e in errs:
        print("FAIL: " + e)
    if errs:
        return 1
    print("diff-boot gate contract: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
