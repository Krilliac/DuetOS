#!/usr/bin/env python3
"""Configuring again compiles nothing, and the image still names its commit and its build time.

CMake configures again whenever one of its inputs changes: a CMakeLists.txt, the
table of smoke programs, a file that a glob finds. What it writes then must not
make kernel objects out of date if nothing else changed. So the git strings
belong to one source file (kernel/util/build_info.cpp), and the build time is
no value of the configure step at all: cmake/DuetOSBuildDate.cmake takes it when
everything else in the image is ready. A small project with the real module,
template and build_info.cpp shows what is compiled after which change, and what
the program then says about itself.

Usage:
    test-build-info-contract.py
    test-build-info-contract.py --build-dir build/x86_64-debug

--build-dir also takes a finished build tree: neither a second build nor a build
after configuring again may run a step.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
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

    def build_steps() -> list[str]:
        # A real build: a dry run (-n) ends after ninja's own upkeep and says nothing about the rest.
        output = run("ninja", "-C", str(build))
        steps = re.findall(r"^\[\d+/\d+\] (.*)$", output, re.MULTILINE)
        if not steps and "no work to do" not in output:
            sys.exit(f"FAIL: ninja said neither what to do nor that there is nothing to do:\n{output[-2000:]}")
        return [step for step in steps if not UPKEEP.search(step)]

    again = build_steps()
    run("cmake", str(build))
    after = build_steps()
    print(f"{build}: built again: {len(again)} steps; configured and built again: {len(after)} steps")
    return [f"{what} without a change runs {len(steps)} steps, for example: {steps[0]}"
            for what, steps in (("a second build", again), ("a build after configuring", after)) if steps]


PROJECT = """cmake_minimum_required(VERSION 3.25)
project(image CXX)
set(CMAKE_CXX_STANDARD 23)
include("${CMAKE_SOURCE_DIR}/git.cmake")
configure_file("@ROOT@/cmake/duetos_build_info.h.in" "${CMAKE_BINARY_DIR}/duetos_build_info.h" @ONLY)
include_directories("@ROOT@/kernel" "${CMAKE_BINARY_DIR}")
add_library(objects OBJECT plain.cpp "@ROOT@/kernel/util/build_info.cpp")
include("@ROOT@/cmake/DuetOSBuildDate.cmake")
duetos_add_build_date(build-date DEPENDS $<TARGET_OBJECTS:objects>)
add_executable(image $<TARGET_OBJECTS:objects> $<TARGET_OBJECTS:build-date>)
"""
PROGRAM = """#include "util/build_config.h"
#include <cstdio>
int main()
{
    using namespace duetos::core;
    std::printf("%s|%s|%s|%s|%s|%s", BuildGitHash(), BuildGitBranch(), BuildGitSubject(), BuildGitAuthorDate(),
                BuildGitHashAndBranch(), BuildDate());
}
"""


class Image:
    """The small project: build() returns (sources compiled, was it linked, what the program says)."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        (folder / "CMakeLists.txt").write_text(PROJECT.replace("@ROOT@", ROOT.as_posix()))
        (folder / "plain.cpp").write_text(PROGRAM)
        self.commit("1111111111")
        self.run("cmake", "-G", "Ninja", "-S", ".", "-B", "build")

    def run(self, *command: str, **env: str) -> str:
        done = subprocess.run(command, cwd=self.folder, env={**os.environ, "SOURCE_DATE_EPOCH": "", **env},
                              capture_output=True, text=True)
        if done.returncode != 0:
            sys.exit(f"FAIL: {' '.join(command)}\n{done.stdout[-2000:]}{done.stderr[-2000:]}")
        return done.stdout

    def commit(self, commit_hash: str) -> None:
        values = {"hash": commit_hash, "subject": "a; subject", "branch": "main", "author_date": "2026-01-02T03:04:05Z"}
        (self.folder / "git.cmake").write_text("".join(f'set(_duetos_git_{k} "{v}")\n' for k, v in values.items()))

    def build(self, **env: str) -> tuple[set[str], bool, list[str]]:
        output = self.run("ninja", "-C", "build", **env)
        compiled = set(re.findall(r"Building CXX object \S*?(\w+)\.cpp\.o", output))
        return compiled, "Linking CXX executable" in output, self.run("build/image").split("|")


def check_small_project() -> list[str]:
    errors = []

    def expect(what: str, got: object, wanted: object) -> None:
        if got != wanted:
            errors.append(f"{what}: {got}, expected {wanted}")

    with tempfile.TemporaryDirectory(prefix="build-info-") as folder:
        image = Image(Path(folder))
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        compiled, linked, first = image.build()
        expect("first build", (compiled, linked), ({"plain", "build_info", "build_date_generated"}, True))
        expect("git strings", first[:5],
               ["1111111111", "main", "a; subject", "2026-01-02T03:04:05Z", "1111111111 main"])
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if not started <= first[5] <= now:
            errors.append(f"the first image says it was built at {first[5]}, but it was between {started} and {now}")

        time.sleep(1.1)  # the build time counts seconds
        image.run("cmake", "build")
        expect("configured again without a change", image.build(), (set(), False, first))

        with (Path(folder) / "plain.cpp").open("a") as handle:
            handle.write("// changed\n")
        compiled, _, second = image.build()
        expect("one source changed", compiled, {"plain", "build_date_generated"})
        if not second[5] > first[5]:
            errors.append(f"an image linked from a new object still says {second[5]}")

        time.sleep(1.1)
        image.commit("2222222222+")
        compiled, _, third = image.build()
        expect("new commit", compiled, {"build_info", "build_date_generated"})
        expect("hash of the new commit", third[0], "2222222222+")
        if not third[5] > second[5]:
            errors.append(f"an image with a new commit still says {third[5]}")

        with (Path(folder) / "plain.cpp").open("a") as handle:
            handle.write("// changed again\n")
        expect("SOURCE_DATE_EPOCH", image.build(SOURCE_DATE_EPOCH="1700000000")[2][5], "2023-11-14T22:13:20Z")
        expect("nothing changed", image.build()[:2], (set(), False))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--build-dir", type=Path, help="also check a finished build tree")
    args = parser.parse_args()
    errors = check_sources()
    if os.name == "nt":
        print("SKIP: the small project is built on the Linux build host")
    else:
        missing = [tool for tool in ("cmake", "ninja") if not shutil.which(tool)]
        errors += [f"needed on the build host: {', '.join(missing)}"] if missing else check_small_project()
    if args.build_dir:
        errors += check_build_dir(args.build_dir)
    for error in errors:
        print(f"FAIL: {error}")
    print(f"build info contract: {'FAIL' if errors else 'PASS'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
