#!/usr/bin/env python3
"""One changed smoke program rebuilds that program and nothing else.

Runs the real userland/apps/build-smokes.sh and cmake/DuetOSSmokePes.cmake in a
small CMake project with three programs: which steps does a build run after a
change, and does a table that does not match the sources stop the build
with the name of the program? A stand-in compiler is enough for that, and it
shows that every link is told to leave the time stamp out. Where the mingw
compiler is installed, one real program is also linked twice, in different
seconds, and must come out byte-identical.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "userland" / "apps" / "build-smokes.sh"
MODULE = ROOT / "cmake" / "DuetOSSmokePes.cmake"
TOOLS = ("bash", "cmake", "ninja")

# Output = flags + sources + headers, dependencies as gcc writes them.
FAKE_COMPILER = r'''#!/bin/bash
out="" dep="" src="" flags=()
while [[ $# -gt 0 ]]; do
    case $1 in
        -o) out=$2; shift ;;
        -MF) dep=$2; shift ;;
        -MT) target=$2; shift ;;
        *.c) src=$1 ;;
        *) flags+=("$1") ;;
    esac
    shift
done
echo "$src" >> "$COMPILE_LOG"
grep -q '^#error' "$src" && { echo "$src: error" >&2; exit 1; }
{ printf '%s\n' "${flags[@]}"; grep -v '^//' "$src" "$PWD/smoke_common.h"; } > "$out"
[[ -z $dep ]] || printf '%s: %s \\\n %s\n' "$target" "$src" "$PWD/smoke_common.h" > "$dep"
'''

PROJECT = '''cmake_minimum_required(VERSION 3.25)
project(smokes NONE)
include("@MODULE@")
duetos_add_smoke_pes(SCRIPT "${CMAKE_SOURCE_DIR}/apps/build-smokes.sh"
                     OUT_DIR "${CMAKE_BINARY_DIR}/pes" COMPILER "${CMAKE_SOURCE_DIR}/fake-cc")
duetos_smoke_pe_path(_alpha alpha)
add_custom_command(OUTPUT embed-alpha COMMAND "${CMAKE_COMMAND}" -E copy "${_alpha}" embed-alpha DEPENDS "${_alpha}")
add_custom_target(embed ALL DEPENDS embed-alpha)
@EXTRA@
'''


def run(*command: str, cwd: Path, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True)


@unittest.skipIf(os.name == "nt", "build-smokes.sh and ninja run on the Linux build host")
class SmokeBuildSteps(unittest.TestCase):
    def setUp(self) -> None:
        missing = [tool for tool in TOOLS if not shutil.which(tool)]
        self.assertFalse(missing, f"needed on the build host: {missing}")
        self.tmp = Path(tempfile.mkdtemp(prefix="smoke-steps-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.apps = self.tmp / "apps"
        self.log = self.tmp / "compiled.log"
        for name in ("alpha", "beta", "gamma"):
            (self.apps / name).mkdir(parents=True)
            (self.apps / name / f"{name}.c").write_text(f'#include "smoke_common.h"\nint {name};\n')
        (self.apps / "smoke_common.h").write_text("int common;\n")
        self.write_table("alpha", "beta", "gamma")
        fake = self.tmp / "fake-cc"
        fake.write_text(FAKE_COMPILER)
        fake.chmod(0o755)
        self.write_project()

    def write_table(self, *names: str) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        head, rest = text.split("declare -A APPS=(\n", 1)
        tail = rest.split("\n)\n", 1)[1]
        rows = "".join(f'    [{name}]="-lkernel32"\n' for name in names)
        target = self.apps / "build-smokes.sh"
        target.write_text(f"{head}declare -A APPS=(\n{rows})\n{tail}")
        target.chmod(0o755)

    def write_project(self, extra: str = "") -> None:
        (self.tmp / "CMakeLists.txt").write_text(PROJECT.replace("@MODULE@", MODULE.as_posix()).replace("@EXTRA@", extra))

    def configure(self) -> subprocess.CompletedProcess:
        return run("cmake", "-G", "Ninja", "-S", ".", "-B", "build", cwd=self.tmp)

    def build(self) -> list[str]:
        """Build everything; the sources that were compiled. self.steps: what ninja ran."""
        self.log.write_text("")
        done = run("ninja", "-C", "build", cwd=self.tmp, env={"COMPILE_LOG": str(self.log)})
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        steps = re.findall(r"^\[\d+/\d+\] (.*)$", done.stdout, re.MULTILINE)
        self.steps = [step for step in steps if not step.startswith("Re-checking globbed")]
        return sorted(self.log.read_text().split())

    def settled(self, note: str = "") -> None:
        self.assertEqual(self.build(), [], note)
        self.assertEqual(self.steps, [], note)

    def built_once(self) -> None:
        done = self.configure()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.build(), ["alpha/alpha.c", "beta/beta.c", "gamma/gamma.c"])
        self.settled()
        time.sleep(0.05)

    def test_a_changed_source_runs_one_program_step(self) -> None:
        self.built_once()
        (self.apps / "beta" / "beta.c").write_text('#include "smoke_common.h"\nint beta2;\n')
        self.assertEqual(self.build(), ["beta/beta.c"])
        self.assertEqual(self.steps, ["Compiling smoke program beta"])
        self.settled()

    def test_a_header_reaches_every_program_that_includes_it(self) -> None:
        self.built_once()
        (self.apps / "smoke_common.h").write_text("int common2;\n")
        self.assertEqual(len(self.build()), 3)
        self.settled()

    def test_an_edit_without_effect_does_not_reach_the_embed_step_and_settles(self) -> None:
        self.built_once()
        embedded = (self.tmp / "build" / "embed-alpha").stat().st_mtime_ns
        for edited in (self.apps / "alpha" / "alpha.c", self.apps / "smoke_common.h", self.apps / "build-smokes.sh"):
            with edited.open("a") as handle:
                handle.write("// only a comment\n" if edited.suffix != ".sh" else "# only a comment\n")
            self.assertIn("alpha/alpha.c", self.build(), edited.name)
            self.settled(edited.name)
            time.sleep(0.05)
        self.assertEqual((self.tmp / "build" / "embed-alpha").stat().st_mtime_ns, embedded)

    def test_a_new_row_is_picked_up_without_a_manual_configure(self) -> None:
        self.built_once()
        (self.apps / "delta").mkdir()
        (self.apps / "delta" / "delta.c").write_text("int delta;\n")
        self.write_table("alpha", "beta", "gamma", "delta")
        self.assertIn("delta/delta.c", self.build())
        self.assertTrue((self.tmp / "build" / "pes" / "delta" / "delta.exe").exists())

    def test_a_row_without_a_source_stops_the_build_with_its_name(self) -> None:
        self.write_table("alpha", "beta", "gamma", "orphan_row")
        done = self.configure()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("orphan_row", done.stderr)

    def test_a_program_without_a_row_stops_the_build_with_its_name(self) -> None:
        self.write_project("duetos_smoke_pe_path(_x rowless)")
        done = self.configure()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("rowless", done.stderr)

    def test_without_options_the_script_builds_all_and_names_a_failure(self) -> None:
        script = self.apps / "build-smokes.sh"
        env = {"CC": str(self.tmp / "fake-cc"), "COMPILE_LOG": str(self.log)}
        out = self.tmp / "out"
        done = run(str(script), "--out-dir", str(out), cwd=self.tmp, env=env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(sorted(p.name for p in out.glob("*/*.exe")), ["alpha.exe", "beta.exe", "gamma.exe"])
        (self.apps / "beta" / "beta.c").write_text("#error\n")
        done = run(str(script), "--out-dir", str(out), cwd=self.tmp, env=env)
        self.assertNotEqual(done.returncode, 0)
        self.assertRegex(done.stderr, r"(?m)^error:.*\bbeta\b")
        self.assertNotIn("All smoke PEs built", done.stdout)

    def test_every_link_is_told_to_leave_the_time_stamp_out(self) -> None:
        # The test below proves the effect, but skips on a host without mingw, as in the CI host-tests job.
        self.built_once()
        for name in ("alpha", "beta", "gamma"):
            flags = (self.tmp / "build" / "pes" / name / f"{name}.exe").read_text().splitlines()
            self.assertIn("-Wl,--no-insert-timestamp", flags, name)

    def test_two_links_of_a_real_program_are_identical(self) -> None:
        if not shutil.which("x86_64-w64-mingw32-gcc"):
            self.skipTest("mingw compiler not installed")
        images = []
        for name in ("one", "two"):
            done = run(str(SCRIPT), "--out-dir", str(self.tmp / name), "--app", "mem_smoke", cwd=self.tmp,
                       env={"CC": "x86_64-w64-mingw32-gcc"})
            self.assertEqual(done.returncode, 0, done.stderr)
            images.append((self.tmp / name / "mem_smoke" / "mem_smoke.exe").read_bytes())
            time.sleep(1.1)  # the time stamp of a PE file counts seconds
        self.assertEqual(images[0][:2], b"MZ")
        self.assertEqual(images[0], images[1])


if __name__ == "__main__":
    sys.exit(unittest.main())
