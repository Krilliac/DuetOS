#!/usr/bin/env python3
"""Configuring again compiles nothing, and the image still names its commit and its build time.

CMake configures again whenever one of its inputs changes: a CMakeLists.txt, the
table of smoke programs, a file that a glob finds. What it writes then must not
make kernel objects out of date if nothing else changed. So the git strings
belong to one source file (kernel/util/build_info.cpp), and the build time is
no value of the configure step at all.

Usage:
    test-build-info-contract.py
    test-build-info-contract.py --build-dir build/x86_64-debug

--build-dir also takes a finished build tree, configures it again and asks ninja
what a build would do now.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HEADER = "duetos_build_info.h"
TEMPLATE = ROOT / "cmake" / f"{HEADER}.in"
OWNER = "kernel/util/build_info.cpp"
INCLUDE = re.compile(rf'^\s*#\s*include\s*["<]{re.escape(HEADER)}[">]', re.MULTILINE)
# ninja's own upkeep of build.ninja, not work on the image
UPKEEP = re.compile(r"Re-checking globbed directories|Re-running CMake")


def check_sources() -> list[str]:
    errors = []
    users = sorted(path.relative_to(ROOT).as_posix() for path in (ROOT / "kernel").rglob("*")
                   if path.suffix in (".h", ".cpp", ".c", ".S", ".inc") and path.is_file()
                   and INCLUDE.search(path.read_text(encoding="utf-8", errors="replace")))
    errors += [f"{user} includes {HEADER}: every new commit compiles it again, and all that include it"
               for user in users if user != OWNER]
    if OWNER not in users:
        errors.append(f"{OWNER} does not include {HEADER}: the image cannot name its commit")
    if "DUETOS_BUILD_DATE" in TEMPLATE.read_text(encoding="utf-8"):
        errors.append(f"{TEMPLATE.name} carries the time of the configure step, so every configure changes it")
    return errors


def check_build_dir(build: Path) -> list[str]:
    def run(*command: str) -> str:
        done = subprocess.run(command, capture_output=True, text=True)
        if done.returncode != 0:
            sys.exit(f"FAIL: {' '.join(command)}\n{done.stdout[-2000:]}{done.stderr[-2000:]}")
        return done.stdout

    def open_steps() -> list[str]:
        output = run("ninja", "-C", str(build), "-n")
        steps = re.findall(r"^\[\d+/\d+\] (.*)$", output, re.MULTILINE)
        if not steps and "no work to do" not in output:
            sys.exit(f"FAIL: ninja said neither what to do nor that there is nothing to do:\n{output[-2000:]}")
        return [step for step in steps if not UPKEEP.search(step)]

    before = open_steps()
    if before:
        return [f"{build} is not up to date ({len(before)} steps open), so this check would prove nothing"]
    run("cmake", str(build))
    after = open_steps()
    print(f"{build}: configured again, {len(after)} steps to do")
    return [f"configuring without a change leaves {len(after)} steps to do, for example: {after[0]}"] if after else []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--build-dir", type=Path, help="also check a finished build tree")
    args = parser.parse_args()
    errors = check_sources()
    if args.build_dir:
        errors += check_build_dir(args.build_dir)
    for error in errors:
        print(f"FAIL: {error}")
    print(f"build info contract: {'FAIL' if errors else 'PASS'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
