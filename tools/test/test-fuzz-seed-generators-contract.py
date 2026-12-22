#!/usr/bin/env python3
"""Contract: every libFuzzer harness has a seed generator that works.

WHY
    tools/test/fuzz-all.sh seeds each harness corpus from
    tests/fuzz/seeds/gen_<name>_seeds.py. A harness added without a
    generator, or a generator that throws or writes nothing, silently
    drops CI back to fuzzing from empty input while the gate stays green
    (backlog tests-coverage:fuzz-missing-seeds).

CHECKS (stdlib only, no build needed)
    1. Every `$(BIN)/fuzz_<name>` in the Makefile HARNESSES list has
       seeds/gen_<name>_seeds.py.
    2. Every generator, run into an empty directory, exits 0 and writes at
       least one non-empty file.
    3. fuzz-all.sh run_one fails a harness on a generator error or an
       empty corpus (a static check on the script text).
    4. Two fuzz-all.sh runs at the same time keep their results apart: a
       harness that fails in one run is not vouched for by its namesake in
       the other (run with two stand-in fuzz directories).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FUZZ = ROOT / "tests" / "fuzz"
GEN_TIMEOUT_SECONDS = 120


def harness_names() -> list[str]:
    text = (FUZZ / "Makefile").read_text(encoding="utf-8")
    m = re.search(r"^HARNESSES\s*:?=(.*?)^\s*$", text, re.S | re.M)
    if not m:
        sys.exit("FAIL: HARNESSES list not found in tests/fuzz/Makefile")
    names = re.findall(r"\$\(BIN\)/fuzz_([A-Za-z0-9_]+)", m.group(1))
    if not names:
        sys.exit("FAIL: HARNESSES list is empty")
    return names


def stand_in(root: Path, harnesses: dict[str, str]) -> subprocess.Popen:
    """Start fuzz-all.sh on a fuzz directory whose harnesses are shell scripts."""
    (root / "build").mkdir(parents=True)
    (root / "bin").mkdir()
    scripts = {root / "build" / f"fuzz_{name}": body for name, body in harnesses.items()}
    scripts[root / "bin" / "make"] = "exit 0"  # there is nothing to build
    for path, body in scripts.items():
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
    # TMPDIR: fuzz-all.sh keeps the logs of a failed run, and one fails here.
    env = dict(os.environ, FUZZ_DIR=str(root), FUZZ_SECONDS="1", FUZZ_JOBS="2", TMPDIR=str(root),
               PATH=str(root / "bin") + os.pathsep + os.environ["PATH"])
    return subprocess.Popen(
        ["bash", str(ROOT / "tools" / "test" / "fuzz-all.sh")], env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


def check_parallel_runs(failures: list[str]) -> None:
    if shutil.which("bash") is None:
        failures.append("bash is needed to run fuzz-all.sh")
        return
    with tempfile.TemporaryDirectory() as tmp:
        go = Path(tmp) / "bad-done"
        # The bad run's zz_wait keeps it from reading results until the good
        # run, which starts its own contract_a after the bad one failed, ended.
        good_done = Path(tmp) / "good-done"
        wait = "i=0; while [ ! -e '%s' ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done"
        bad = stand_in(Path(tmp) / "bad", {
            "contract_a": f": > '{go}'; exit 9", "contract_zz": wait % good_done})
        good = stand_in(Path(tmp) / "good", {
            "contract_a": (wait % go) + "; sleep 0.5; echo 'cov: 1 ft: 1'"})
        good_out, _ = good.communicate(timeout=60)
        good_done.touch()
        bad_out, _ = bad.communicate(timeout=60)
        if good.returncode != 0:
            failures.append(f"fuzz-all.sh: a clean run failed beside another one:\n{good_out}")
        if bad.returncode != 1 or "exit 9" not in bad_out:
            failures.append(
                f"fuzz-all.sh: a failing harness passed beside another run (exit {bad.returncode}):\n{bad_out}")


def main() -> int:
    failures: list[str] = []
    names = harness_names()
    gens: dict[str, Path] = {}
    for name in names:
        gen = FUZZ / "seeds" / f"gen_{name}_seeds.py"
        if not gen.is_file():
            failures.append(f"fuzz_{name}: no seeds/gen_{name}_seeds.py")
        else:
            gens[name] = gen

    for name, gen in gens.items():
        with tempfile.TemporaryDirectory() as out:
            try:
                proc = subprocess.run(
                    [sys.executable, str(gen), out],
                    capture_output=True, text=True,
                    timeout=GEN_TIMEOUT_SECONDS, cwd=FUZZ,
                )
            except subprocess.TimeoutExpired:
                failures.append(f"fuzz_{name}: generator exceeded {GEN_TIMEOUT_SECONDS}s")
                continue
            if proc.returncode != 0:
                tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:]
                failures.append(f"fuzz_{name}: generator exit {proc.returncode} {tail}")
                continue
            files = [p for p in Path(out).rglob("*") if p.is_file()]
            if not files or not any(p.stat().st_size > 0 for p in files):
                failures.append(f"fuzz_{name}: generator wrote no non-empty seed")

    script = (ROOT / "tools" / "test" / "fuzz-all.sh").read_text(encoding="utf-8")
    if "seed generator failed" not in script or "empty corpus" not in script:
        failures.append("fuzz-all.sh run_one must fail a harness on a generator error or an empty corpus")
    check_parallel_runs(failures)

    if failures:
        for f in failures:
            print("FAIL:", f)
        return 1
    print(f"PASS: {len(gens)}/{len(names)} harnesses have a working seed generator; parallel runs stay apart")
    return 0


if __name__ == "__main__":
    sys.exit(main())
