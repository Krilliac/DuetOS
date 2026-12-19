#!/usr/bin/env python3
"""Fail when a tool-side test or smoke is run by nothing.

WHY
    A test that no runner invokes cannot catch a regression. Tool-side
    tests are wired by hand-maintained lists (tests/host/CMakeLists.txt,
    .github/workflows/build.yml). tools/test/run-contract-tests.py globs
    tools/test/test-*.py, but it is a local convenience runner that no CI
    job calls, so a contract test that nobody lists is dead in CI too. A
    test that nobody lists is dead silently; this gate makes it fail loudly.

RULE
    Candidates: tools/build/test_*.py, tools/test/test-*.py,
                tools/test/*-vectors.py, tools/test/*-smoke.sh
                (tracked files only).
    A candidate is wired when its file name appears, on a path-token
    boundary, in a non-comment line of a runner other than itself: any
    CMakeLists.txt, any .github/workflows/*.yml|*.yaml, or any
    tools/**/*.sh|*.py except this gate and except contract tests
    (tools/test/test-*.py, tools/build/test_*.py), which READ scripts as
    text but do not run them. Whole-line `#` comments are dropped first, so
    a sibling smoke's "see also" note or a commented-out CMake/CI step does
    not count. In workflows and shell runners, selectors are dropped too: a
    `case` arm label inside a multi-line `case ... in` / `esac` block
    (`x-smoke.sh) export DUETOS_TIMEOUT=180 ;;` keeps only the arm body) and
    a `matrix.<key> == '...'` / `!= '...'` comparison. They pick a leg but do
    not run it, so dropping a tool-smokes matrix leg orphans its smoke even
    when a per-leg timeout arm or an `if:` still names it. Docs (*.md,
    wiki/, docs/) never count.

KNOWN LIMITS
    Presence, not execution: a name in a string, a Python docstring, a
    trailing `# ...` comment, a one-line `case` or a `[[ ... == x ]]` test,
    or a step that never runs still counts as wiring, and a runner that is
    itself never run is not traced.
    MANUAL_ONLY is for hardware-only smokes and is pinned by
    MANUAL_ONLY_CEILING (it may only shrink). PENDING_FIX holds runnable
    smokes that fail on main for a reason tracked in the Roadmap; it is
    pinned by PENDING_FIX_CEILING, and an entry fails the gate once a runner
    names it.

USAGE
    python3 tools/test/test-tool-test-wiring.py [--root DIR]
    python3 tools/test/test-tool-test-wiring.py --self-test

EXIT
    0 every candidate is wired, 1 an orphan, or a stale, wired-again or
    over-ceiling MANUAL_ONLY / PENDING_FIX entry.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]
SELF_REL = "tools/test/test-tool-test-wiring.py"

CANDIDATE_RES = (
    re.compile(r"^tools/build/test_[^/]+\.py$"),
    re.compile(r"^tools/test/test-[^/]+\.py$"),
    re.compile(r"^tools/test/[^/]+-vectors\.py$"),
    re.compile(r"^tools/test/[^/]+-smoke\.sh$"),
)

CONTRACT_TEST_RES = (
    re.compile(r"^tools/test/test-[^/]+\.py$"),
    re.compile(r"^tools/build/test_[^/]+\.py$"),
)

# Smokes that need physical hardware and so cannot run on a CI runner.
# repo-relative path -> reason, which must name the wiki page that documents
# the manual procedure. QEMU/OVMF smokes are NOT hardware-only: wire them into
# the tool-smokes matrix (or another smoke job) instead. The table may only
# shrink: MANUAL_ONLY_CEILING pins its size, so adding an entry fails the gate
# until a reviewer raises the ceiling on purpose.
MANUAL_ONLY_CEILING = 0
MANUAL_ONLY: dict[str, str] = {}

# Runnable smokes that fail on main for a known reason, whose repair (and CI
# wiring) is a tracked Roadmap item. repo-relative path -> reason, which must
# name wiki/reference/Roadmap.md. PENDING_FIX_CEILING pins the size like
# MANUAL_ONLY_CEILING, and an entry that becomes wired fails the gate, so the
# change that wires the smoke must delete its entry here.
PENDING_FIX_CEILING = 1
PENDING_FIX: dict[str, str] = {
    "tools/test/gfx-frames-clean-smoke.sh": (
        "fails on main: `gfx` is admin-gated on the COM1 shell, and the animated idle "
        "desktop likely keeps frames_clean flat; see wiki/reference/Roadmap.md Tier 2"
    ),
}


def is_candidate(rel: str) -> bool:
    return any(pattern.match(rel) for pattern in CANDIDATE_RES)


def is_runner(rel: str) -> bool:
    if rel == SELF_REL:
        return False
    # Contract tests read scripts as text; reading is not running.
    if any(pattern.match(rel) for pattern in CONTRACT_TEST_RES):
        return False
    path = PurePosixPath(rel)
    if path.name == "CMakeLists.txt":
        return True
    if rel.startswith(".github/workflows/") and path.suffix in (".yml", ".yaml"):
        return True
    return rel.startswith("tools/") and path.suffix in (".sh", ".py")


def drop_comment_lines(text: str) -> str:
    # CMake, YAML, shell and Python all start a line comment with '#'
    # (this also drops a '#!' shebang, which names no test).
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


CASE_OPEN_RE = re.compile(r"\bcase\b.*\bin\s*$")
CASE_CLOSE_RE = re.compile(r"^\s*esac\b")
# An arm label: optional '(', then patterns joined by '|', then ')'. A command
# line has a space between words outside a '|', so it never matches.
CASE_ARM_RE = re.compile(r"^(\s*)\(?\s*[^\s()|]+(?:\s*\|\s*[^\s()|]+)*\s*\)")
MATRIX_CMP_RE = re.compile(r"""matrix\.[\w.-]+\s*[!=]=\s*(?:'[^']*'|"[^"]*")""")


def drops_selectors(rel: str) -> bool:
    # CMake and Python are left alone: a CMake argument list or a Python call
    # can close on a line that starts with a path, which is not a case arm.
    return rel.startswith(".github/workflows/") or rel.endswith(".sh")


def drop_selectors(text: str) -> str:
    """Drop shell case-arm labels and matrix comparisons (they select, not run)."""
    out = []
    depth = 0
    for line in text.splitlines():
        if depth and CASE_CLOSE_RE.match(line):
            depth -= 1
            out.append(line)
            continue
        if depth:
            line = CASE_ARM_RE.sub(r"\1", line, count=1)
        if CASE_OPEN_RE.search(line):
            depth += 1
        out.append(MATRIX_CMP_RE.sub("", line))
    return "\n".join(out)


def runner_text(rel: str, text: str) -> str:
    text = drop_comment_lines(text)
    return drop_selectors(text) if drops_selectors(rel) else text


def names_file(text: str, name: str) -> bool:
    # Token boundary: 'xv-smoke.sh' must not wire 'v-smoke.sh'.
    return re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w.-])", text) is not None


def find_orphans(files: dict[str, str], skip: frozenset[str] = frozenset()) -> list[str]:
    runners = {rel: runner_text(rel, text) for rel, text in files.items() if is_runner(rel)}
    orphans = []
    for rel in sorted(files):
        if not is_candidate(rel) or rel in skip:
            continue
        name = PurePosixPath(rel).name
        if not any(names_file(text, name) for runner, text in runners.items() if runner != rel):
            orphans.append(rel)
    return orphans


def stale_entries(files: dict[str, str], table: dict[str, str]) -> list[str]:
    return sorted(rel for rel in table if rel not in files)


def wired_pending(files: dict[str, str], table: dict[str, str]) -> list[str]:
    """PENDING_FIX entries that a runner now names: the entry must go."""
    orphans = set(find_orphans(files))
    return sorted(rel for rel in table if rel in files and rel not in orphans)


def table_problems(label: str, table: dict[str, str], ceiling: int, pointer: str) -> list[str]:
    problems = []
    if len(table) > ceiling:
        problems.append(f"{label} has {len(table)} entries, above the pinned ceiling {ceiling}")
    for rel, reason in sorted(table.items()):
        if pointer not in reason:
            problems.append(f"{label} reason for {rel} must name {pointer}")
    return problems


def load_tracked(root: Path) -> dict[str, str]:
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8")
    files: dict[str, str] = {}
    for rel in listing.split("\0"):
        if not rel or not (is_candidate(rel) or is_runner(rel)):
            continue
        path = root / rel
        if path.is_file():
            files[rel] = path.read_text(encoding="utf-8", errors="replace")
    return files


def self_test() -> int:
    fixture = {
        "tools/build/test_orphan.py": "",
        "tools/build/test_wired.py": "",
        "tools/test/x-vectors.py": "",
        "tools/test/y-smoke.sh": "# usage: tools/test/y-smoke.sh (self-mention must not count)\n",
        "tools/test/z-smoke.sh": "",
        "tools/test/u-smoke.sh": "",
        "tools/test/v-smoke.sh": "",
        "tools/test/test-u-contract.py": "src = read('tools/test/u-smoke.sh')\n",
        # A contract test is a candidate too: run-contract-tests.py globs it,
        # but no CI job runs that, so it needs its own ctest registration.
        "tools/test/test-k-contract.py": "",
        # A comment in a sibling smoke (or a commented-out CMake/CI line) is not a runner.
        "tools/test/t-smoke.sh": "#!/usr/bin/env bash\n# see also tools/test/s-smoke.sh\n",
        "tools/test/s-smoke.sh": "",
        "tools/test/q-smoke.sh": "",
        "tools/test/p-smoke.sh": "",
        "tools/test/m-smoke.sh": "",
        # A case-arm label or a matrix comparison selects a smoke without
        # running it: o and r are named only that way once their matrix leg
        # is gone. n's arm body runs it; c's add_test closes on its path.
        "tools/test/o-smoke.sh": "",
        "tools/test/r-smoke.sh": "",
        "tools/test/n-smoke.sh": "",
        "tools/test/c-smoke.sh": "",
        "tools/qemu/launch.sh": (
            "bash tools/test/xv-smoke.sh\n"
            'case "$1" in\n'
            "  n-smoke.sh) bash tools/test/n-smoke.sh ;;\n"
            "esac\n"
        ),
        "tests/host/CMakeLists.txt": (
            "add_test(NAME w COMMAND python3 tools/build/test_wired.py)\n"
            "add_test(NAME u COMMAND python3 tools/test/test-u-contract.py)\n"
            "add_test(NAME g COMMAND python3 tools/test/test-tool-test-wiring.py)\n"
            "  # add_test(NAME q COMMAND bash tools/test/q-smoke.sh)\n"
            "add_test(NAME c COMMAND bash\n"
            "    tools/test/c-smoke.sh)\n"
        ),
        ".github/workflows/build.yml": (
            "run: bash tools/test/z-smoke.sh\n"
            "run: bash tools/test/t-smoke.sh\n"
            "        # - p-smoke.sh\n"
            "      - if: matrix.smoke == 'o-smoke.sh'\n"
            "        run: |\n"
            '          case "${{ matrix.smoke }}" in\n'
            "            r-smoke.sh) export DUETOS_TIMEOUT=180 ;;\n"
            "            *) export DUETOS_TIMEOUT=600 ;;\n"
            "          esac\n"
        ),
        "wiki/Page.md": "python3 tools/test/x-vectors.py\n",
        SELF_REL: "tools/build/test_orphan.py\n",
    }
    got = find_orphans(fixture, frozenset({"tools/test/m-smoke.sh"}))
    want = [
        "tools/build/test_orphan.py",
        "tools/test/o-smoke.sh",
        "tools/test/p-smoke.sh",
        "tools/test/q-smoke.sh",
        "tools/test/r-smoke.sh",
        "tools/test/s-smoke.sh",
        "tools/test/test-k-contract.py",
        "tools/test/u-smoke.sh",
        "tools/test/v-smoke.sh",
        "tools/test/x-vectors.py",
        "tools/test/y-smoke.sh",
    ]
    if got != want:
        print(f"FAIL: self-test orphans {got} != {want}")
        return 1
    grown = {"tools/test/h-smoke.sh": "needs hardware, see wiki/reference/Smoke-Test-Suite.md"}
    if not table_problems("MANUAL_ONLY", grown, 0, "wiki/"):
        print("FAIL: self-test: a MANUAL_ONLY entry above the ceiling was not reported")
        return 1
    if not table_problems("MANUAL_ONLY", {"tools/test/h-smoke.sh": "not wired yet"}, 1, "wiki/"):
        print("FAIL: self-test: a MANUAL_ONLY reason without a wiki pointer was not reported")
        return 1
    if table_problems("MANUAL_ONLY", grown, 1, "wiki/"):
        print("FAIL: self-test: a pinned, documented MANUAL_ONLY entry was rejected")
        return 1
    roadmap = "wiki/reference/Roadmap.md"
    if not table_problems("PENDING_FIX", {"tools/test/m-smoke.sh": "broken, see wiki/x.md"}, 1, roadmap):
        print("FAIL: self-test: a PENDING_FIX reason without the Roadmap pointer was not reported")
        return 1
    pending = {"tools/test/m-smoke.sh": f"broken, see {roadmap}", "tools/test/z-smoke.sh": f"see {roadmap}"}
    if wired_pending(fixture, pending) != ["tools/test/z-smoke.sh"]:
        print("FAIL: self-test: a PENDING_FIX entry that is wired again was not reported")
        return 1
    print("PASS: tool-test wiring self-test")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return self_test()

    try:
        files = load_tracked(args.root.resolve())
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"FAIL: cannot list tracked files under {args.root}: {exc}")
        return 1

    orphans = find_orphans(files, frozenset(MANUAL_ONLY) | frozenset(PENDING_FIX))
    stale = [f"MANUAL_ONLY lists {rel}, which is not a tracked file" for rel in stale_entries(files, MANUAL_ONLY)]
    stale += [f"PENDING_FIX lists {rel}, which is not a tracked file" for rel in stale_entries(files, PENDING_FIX)]
    stale += [
        f"PENDING_FIX lists {rel}, which a runner now names; delete the entry"
        for rel in wired_pending(files, PENDING_FIX)
    ]
    problems = table_problems("MANUAL_ONLY", MANUAL_ONLY, MANUAL_ONLY_CEILING, "wiki/")
    problems += table_problems("PENDING_FIX", PENDING_FIX, PENDING_FIX_CEILING, "wiki/reference/Roadmap.md")
    for rel in orphans:
        print(f"ORPHAN: {rel} is named by no CMakeLists.txt, workflow, or tools/ script")
    for line in stale:
        print(f"STALE: {line}")
    for problem in problems:
        print(f"TABLE: {problem}")
    if orphans or stale or problems:
        print("FAIL: register each orphan (tests/host/CMakeLists.txt add_test or a build.yml step) or delete it")
        return 1
    candidates = sum(1 for rel in files if is_candidate(rel))
    print(f"PASS: all {candidates} tool tests/smokes are wired to a runner")
    return 0


if __name__ == "__main__":
    sys.exit(main())
