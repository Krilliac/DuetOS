#!/usr/bin/env python3
"""Contract: CI jobs install packages only through tools/build/ci-apt-install.sh.

WHY
    CI jobs were killed at their 30 minute limit while a slow mirror
    (80 to 160 kB/s) served packages that no job uses: the recommendations of
    QEMU (GStreamer, PipeWire, libcaca, GTK) and a second mingw compiler.

CHECKS
    Behaviour of the script, with stand-ins for sudo, apt-get, dpkg-query and
    sleep: it installs without recommendations, asks only for what is missing,
    touches no mirror when nothing is, tries again and then fails.
    The workflows: no step runs apt itself, the script is there when a step
    calls it (checkout first, and not after a job has switched to the commit
    it releases, which can be older than the script), every name is a package,
    and a package that used to arrive as a recommendation is named by the jobs
    that need it.
    Stdlib only: the job that runs this has no PyYAML.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_workflow_lib as lib  # noqa: E402

SCRIPT = lib.ROOT / "tools/build/ci-apt-install.sh"
CALL = "tools/build/ci-apt-install.sh"
APT = re.compile(r"\b(?:apt|apt-get|aptitude)\s+(?:\S+\s+)*?(?:install|update|upgrade|dist-upgrade|full-upgrade|satisfy|build-dep)\b")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]+")
# Meta packages that pull in a second compiler of 60 MB; the default
# x86_64-w64-mingw32-gcc is the win32 one with or without them.
TOO_MUCH = {"gcc-mingw-w64", "gcc-mingw-w64-x86-64", "gcc-mingw-w64-i686", "mingw-w64"}
# A step that puts another commit's tree in place: release.yml builds the commit
# named by its source_ref input, and that commit need not have the script.
OTHER_COMMIT = re.compile(r"^\s*ref:\s|\bgit\s+(?:checkout|switch|reset)\b")


def commands(text: str) -> list[str]:
    """The lines of a workflow without comments, continued lines joined."""
    kept = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    return re.sub(r"\\\n\s*", " ", "\n".join(kept)).splitlines()


def calls(block: str) -> list[list[str]]:
    """The packages of each call of the script in a job."""
    return [ln.split(CALL, 1)[1].split(" #")[0].split() for ln in commands(block) if CALL in ln]


def violations(name: str, block: str) -> list[str]:
    errs = [f"{name}: runs apt itself, use {CALL}: {ln.strip()}" for ln in commands(block) if APT.search(ln)]
    lines = commands(block)
    first = next((i for i, ln in enumerate(lines) if CALL in ln), None)
    if first is not None and not any("uses: actions/checkout@" in ln for ln in lines[:first]):
        errs.append(f"{name}: calls {CALL} before actions/checkout")
    seen_other = False
    for ln in lines:
        seen_other = seen_other or bool(OTHER_COMMIT.search(ln))
        if CALL in ln and seen_other:
            errs.append(f"{name}: calls {CALL} after a checkout of another commit, which may not have it")
            break
    named = {p for call in calls(block) for p in call}
    for call in calls(block):
        errs += [f"{name}: {p!r} is not a package name" for p in call if not PACKAGE.fullmatch(p)]
        if not call:
            errs.append(f"{name}: {CALL} without packages")
    for p in sorted(named & TOO_MUCH):
        errs.append(f"{name}: {p} brings a second compiler; name gcc-mingw-w64-<arch>-win32")
    # The sanitizer and libFuzzer runtimes are no dependency of clang-18.
    text = "\n".join(lines)
    if re.search(r"cmake -S tests/host|tests/fuzz|fuzz-all\.sh", text) and "clang-18" in named \
            and "libclang-rt-18-dev" not in named:
        errs.append(f"{name}: links sanitizers but does not name libclang-rt-18-dev")
    # Only qemu-system-x86 depends on the network card ROMs. Every other
    # machine stops with 'failed to find romfile "efi-virtio.rom"' when it
    # gets its default network card, as the aarch64 panic run does.
    if any(p.startswith("qemu-system-") for p in named) and not {"qemu-system-x86", "ipxe-qemu"} & named:
        errs.append(f"{name}: QEMU for another machine than x86 does not bring ipxe-qemu; name it")
    # The host suite holds contract tests as well: one imports yaml, one skips
    # its live case without llvm-objdump-18. The runner image has had both, but
    # nothing says that it will.
    if re.search(r"ctest --test-dir \S*host-tests", text) and not {"python3-yaml", "llvm-18"} <= named:
        errs.append(f"{name}: runs the host tests but does not name python3-yaml and llvm-18")
    if "qemu-system-x86" in named and "ovmf" not in named:
        errs.append(f"{name}: has QEMU but does not name ovmf")
    if "grub-common" in named and not {"grub-pc-bin", "grub-efi-amd64-bin", "xorriso", "mtools"} <= named:
        errs.append(f"{name}: grub-mkrescue needs grub-pc-bin, grub-efi-amd64-bin, xorriso and mtools")
    return errs


STAND_INS = {
    "sudo": 'echo "sudo $*" >> "$T/log"\nexec "$@"\n',
    "sleep": 'echo "sleep $*" >> "$T/log"\n',
    "timeout": 'shift\nexec "$@"\n',
    # Knows the packages in $T/installed; a removed one keeps its config files.
    "dpkg-query": 'for p; do :; done\n'
                  'if grep -qxF -- "$p" "$T/installed"; then printf installed; exit 0; fi\n'
                  'if grep -qxF -- "$p" "$T/removed"; then printf config-files; exit 0; fi\n'
                  'echo "no packages found matching $p" >&2; exit 1\n',
    # Fails as often as $T/<command>-fails says.
    "apt-get": 'n=$(cat "$T/$1-fails" 2>/dev/null || echo 0)\n'
               'if [ "$n" -gt 0 ]; then echo $((n - 1)) > "$T/$1-fails"; exit 100; fi\n',
}


class Script(unittest.TestCase):
    def run_script(self, *packages: str, installed: str = "", removed: str = "", update_fails: int = 0,
                   install_fails: int = 0) -> tuple[int, list[str], str]:
        with tempfile.TemporaryDirectory(prefix="ci-apt-") as tmp:
            t = Path(tmp)
            (t / "bin").mkdir()
            for name, body in STAND_INS.items():
                (t / "bin" / name).write_text("#!/bin/bash\n" + body, encoding="utf-8", newline="\n")
                (t / "bin" / name).chmod(0o755)
            (t / "installed").write_text(installed.replace(" ", "\n") + "\n", encoding="utf-8")
            (t / "removed").write_text(removed.replace(" ", "\n") + "\n", encoding="utf-8")
            (t / "update-fails").write_text(str(update_fails), encoding="utf-8")
            (t / "install-fails").write_text(str(install_fails), encoding="utf-8")
            (t / "log").touch()
            done = subprocess.run(["bash", str(SCRIPT), *packages], text=True, capture_output=True, timeout=60, check=False,
                                  env={**os.environ, "T": tmp, "PATH": f"{t / 'bin'}{os.pathsep}{os.environ['PATH']}"})
            return done.returncode, (t / "log").read_text(encoding="utf-8").splitlines(), done.stdout + done.stderr

    INSTALL = "sudo timeout 600 apt-get install -y --no-install-recommends "

    def test_installs_without_recommendations(self) -> None:
        self.assertEqual(self.run_script("ovmf", "g++")[:2], (0, ["sudo apt-get update", self.INSTALL + "ovmf g++"]))

    def test_asks_only_for_what_is_missing(self) -> None:
        code, log, _ = self.run_script("clang-18", "ovmf", "xorriso", installed="clang-18", removed="xorriso")
        self.assertEqual((code, log), (0, ["sudo apt-get update", self.INSTALL + "ovmf xorriso"]))

    def test_uses_no_mirror_when_all_is_there(self) -> None:
        code, log, out = self.run_script("clang-18", "python3", installed="python3 clang-18")
        self.assertEqual((code, log), (0, []))
        self.assertIn("already installed: clang-18 python3", out)

    def test_tries_again_with_a_pause(self) -> None:
        code, log, _ = self.run_script("ovmf", update_fails=1, install_fails=3)
        self.assertEqual(code, 0)
        self.assertEqual(log, ["sudo apt-get update", "sleep 5", "sudo apt-get update",
                               self.INSTALL + "ovmf", "sleep 5", self.INSTALL + "ovmf", "sleep 10",
                               self.INSTALL + "ovmf", "sleep 15", self.INSTALL + "ovmf"])

    def test_fails_after_four_tries(self) -> None:
        code, log, out = self.run_script("ovmf", install_fails=4)
        self.assertEqual(code, 1)
        self.assertEqual(log.count(self.INSTALL + "ovmf"), 4)
        self.assertIn("failed after 4 attempts", out)

    def test_an_old_package_list_can_still_do(self) -> None:
        code, log, _ = self.run_script("ovmf", update_fails=9)
        self.assertEqual((code, log.count("sudo apt-get update"), log[-1]), (0, 4, self.INSTALL + "ovmf"))

    def test_refuses_no_packages_and_options(self) -> None:
        for args in ((), ("--install-recommends", "ovmf"), ("ovmf", "-o"), ("",), ("a b",)):
            with self.subTest(args):
                code, log, _ = self.run_script(*args)
                self.assertEqual((code, log), (2, []))


class Workflows(unittest.TestCase):
    def test_every_job(self) -> None:
        errs, users = [], 0
        for path in sorted(lib.WORKFLOWS.glob("*.y*ml")):
            jobs = lib.load_jobs(path)
            self.assertTrue(jobs, path)
            for job, block in jobs.items():
                errs += violations(f"{path.name} {job}", block)
                users += len(calls(block))
        for path in sorted(lib.ACTIONS.rglob("action.y*ml")):
            errs += [e for e in violations(str(path.relative_to(lib.ROOT)), path.read_text(encoding="utf-8"))
                     if "before actions/checkout" not in e]
        self.assertEqual(errs, [], "\n" + "\n".join(errs))
        self.assertGreaterEqual(users, 20, "the workflows install nothing: this test looked at the wrong text")

    def test_the_check_sees_a_bad_step(self) -> None:
        checkout = "      - uses: actions/checkout@v4\n        run: |\n          "
        bad = {
            "sudo apt-get install -y ovmf": "runs apt itself",
            "sudo apt-get install -y --no-install-recommends ovmf": "runs apt itself",
            "sudo timeout 600 apt-get \\\n            -o X=1 \\\n            install ovmf": "runs apt itself",
            "if sudo apt install ovmf; then": "runs apt itself",
            "sudo apt-get update": "runs apt itself",
            CALL: "without packages",
            CALL + " --install-recommends ovmf": "is not a package name",
            CALL + " gcc-mingw-w64-x86-64": "second compiler",
            CALL + " clang-18\n          cmake -S tests/host -B b": "libclang-rt-18-dev",
            CALL + " llvm-18\n          ctest --test-dir build/host-tests -j2": "python3-yaml and llvm-18",
            CALL + " python3-yaml\n          ctest --test-dir build/host-tests -j2": "python3-yaml and llvm-18",
            CALL + " qemu-system-x86": "ovmf",
            CALL + " qemu-system-arm": "ipxe-qemu",
            CALL + " qemu-system-misc qemu-efi-aarch64": "ipxe-qemu",
            'git checkout --detach "${SOURCE_SHA}"\n          ' + CALL + " ovmf": "another commit",
            "true\n        with:\n          ref: ${{ needs.a.outputs.sha }}\n      - run: " + CALL + " ovmf": "another commit",
            CALL + " grub-common \\\n            grub-pc-bin xorriso mtools": "grub-efi-amd64-bin",
        }
        for text, want in bad.items():
            with self.subTest(text):
                self.assertIn(want, "\n".join(violations("job", checkout + text)))
        self.assertIn("before actions/checkout", "\n".join(violations("job", "        run: " + CALL + " ovmf")))
        good = (CALL + " \\\n            ovmf g++ # why",
                CALL + " python3-yaml llvm-18\n          ctest --test-dir build/host-tests", "# sudo apt-get install -y ovmf", "echo 'installs apt packages'",
                CALL + " qemu-system-arm ipxe-qemu", CALL + " qemu-system-x86 qemu-system-arm ovmf",
                CALL + ' ovmf\n          git checkout --detach "${SOURCE_SHA}"',
                CALL + " ovmf\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ needs.a.outputs.sha }}")
        for text in good:
            with self.subTest(text):
                self.assertEqual(violations("job", checkout + text), [])


if __name__ == "__main__":
    unittest.main()
