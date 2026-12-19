#!/usr/bin/env python3
"""CI preset-coverage contract (stdlib only).

Every (cache variable, value) pair that any non-hidden CMake configure preset
sets must appear in the effective (inherits-flattened) cache of some preset
that a workflow actually names. A flag that no CI job compiles bit-rots
silently (compile errors under its #if blocks, a boot that no longer reaches
bringup). Also pins that the presets whose value is runtime behaviour
(UBSan trap, integer UBSan, KARL link randomisation) keep `smoke: true` in the
build-flavor-matrix, and that the matrix names its presets.

Usage: python3 tools/test/test-ci-preset-coverage-contract.py
Exit 0 = contract holds, 1 = violation(s) printed.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_workflow_lib as lib  # noqa: E402

SMOKE_REQUIRED = ("x86_64-debug-ubsan-trap", "x86_64-debug-san", "x86_64-release-karl")


def norm(value) -> str:
    if isinstance(value, dict):
        value = value.get("value")
    return str(value)


def resolve(configure: dict, name: str, seen: tuple = ()) -> dict[str, str]:
    if name in seen:
        raise ValueError("inherits cycle at " + name)
    preset = configure[name]
    parents = preset.get("inherits", [])
    if isinstance(parents, str):
        parents = [parents]
    out: dict[str, str] = {}
    for parent in reversed(parents):  # earlier parents take precedence
        out.update(resolve(configure, parent, seen + (name,)))
    for key, value in preset.get("cacheVariables", {}).items():
        out[key] = norm(value)
    return out


def named_in(text: str, name: str) -> bool:
    live = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    return re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", live) is not None


def check(doc: dict, workflow_text: str, flavor_block: str | None = None) -> list[str]:
    configure = {p["name"]: p for p in doc["configurePresets"]}
    visible = sorted(n for n, p in configure.items() if not p.get("hidden"))
    built = [n for n in visible if named_in(workflow_text, n)]
    covered: set[tuple[str, str]] = set()
    for n in built:
        covered.update(resolve(configure, n).items())
    errors: list[str] = []
    for n in visible:
        for pair in sorted(resolve(configure, n).items()):
            if pair not in covered:
                errors.append("%s=%s (set by preset '%s') is compiled by no CI-built preset" % (pair[0], pair[1], n))
                covered.add(pair)  # report each pair once
    if flavor_block is not None:
        for n in SMOKE_REQUIRED:
            if not re.search(r"preset:\s*" + re.escape(n) + r"\s*\n\s*smoke:\s*true\b", flavor_block):
                errors.append("build-flavor-matrix must list '%s' with smoke: true" % n)
        # The integer-sanitizer boot passes the bringup profile even when it is
        # full of [ubsan] reports, so the leg must also run the report gate.
        if not re.search(r"tools/check-ubsan-reports\.py[^\n]*smoke-bringup\.log", flavor_block) or \
                "matrix.preset == 'x86_64-debug-san'" not in flavor_block:
            errors.append("build-flavor-matrix must run tools/check-ubsan-reports.py on the x86_64-debug-san smoke-bringup.log")
    return errors


def self_test() -> None:
    doc = {"configurePresets": [
        {"name": "base", "hidden": True, "cacheVariables": {"A": "1"}},
        {"name": "built", "inherits": "base"},
        {"name": "alias", "inherits": "built"},
        {"name": "orphan", "inherits": "base", "cacheVariables": {"B": "ON"}},
    ]}
    wf = "run: cmake --preset built\n# cmake --preset orphan (comment: must not count)\n"
    errs = check(doc, wf)
    assert errs == ["B=ON (set by preset 'orphan') is compiled by no CI-built preset"], errs
    assert check(doc, wf + "  - preset: orphan\n") == []
    block = "- preset: x86_64-debug-san\n  smoke: false\n"
    assert any("x86_64-debug-san" in e for e in check(doc, wf + "  - preset: orphan\n", block))
    ok = ("- preset: x86_64-debug-ubsan-trap\n  smoke: true\n- preset: x86_64-debug-san\n  smoke: true\n"
          "- preset: x86_64-release-karl\n  smoke: true\n")
    gate = ("if: matrix.preset == 'x86_64-debug-san'\nrun: python3 tools/check-ubsan-reports.py "
            "build/${{ matrix.preset }}/smoke-bringup.log\n")
    assert not any("check-ubsan-reports" in e for e in check(doc, wf + "  - preset: orphan\n", ok + gate))
    assert any("check-ubsan-reports" in e for e in check(doc, wf + "  - preset: orphan\n", ok))


def trap_smoke_errors(ubsan_cpp: str, kernel_cmake: str) -> list[str]:
    """Trap mode must not run the deliberate-overflow preset smoke (it would #UD at boot)."""
    errs: list[str] = []
    if "DUETOS_UBSAN_TRAP=1" not in kernel_cmake:
        errs.append("kernel/CMakeLists.txt must define DUETOS_UBSAN_TRAP=1 in trap mode")
    guards = [ln for ln in ubsan_cpp.splitlines() if ln.startswith("#if") and "DUETOS_UBSAN" in ln]
    if not guards or any("DUETOS_UBSAN_TRAP" not in ln for ln in guards):
        errs.append("kernel/diag/ubsan.cpp: every DUETOS_UBSAN preset-smoke guard must exclude DUETOS_UBSAN_TRAP")
    return errs


def main() -> int:
    self_test()
    doc = json.loads((lib.ROOT / "CMakePresets.json").read_text(encoding="utf-8"))
    jobs = lib.load_jobs(lib.WORKFLOWS / "build.yml")
    errors = check(doc, lib.workflow_text_all(), jobs.get("build-flavor-matrix", ""))
    errors += trap_smoke_errors((lib.ROOT / "kernel/diag/ubsan.cpp").read_text(encoding="utf-8"),
                                (lib.ROOT / "kernel/CMakeLists.txt").read_text(encoding="utf-8"))
    for err in errors:
        print("FAIL: " + err)
    if errors:
        return 1
    print("ci-preset-coverage: every preset flag is compiled by a CI-built preset")
    return 0


if __name__ == "__main__":
    sys.exit(main())
