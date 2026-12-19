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
"""

from __future__ import annotations

import re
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

    if failures:
        for f in failures:
            print("FAIL:", f)
        return 1
    print(f"PASS: {len(gens)}/{len(names)} harnesses have a working seed generator")
    return 0


if __name__ == "__main__":
    sys.exit(main())
