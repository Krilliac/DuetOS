#!/usr/bin/env python3
"""The Rust/C boundary check runs when it is due, and only then.

Configures a copy of the Rust workspace with the real kernel/rust/CMakeLists.txt,
cmake/DuetOSRust.cmake and check-rust-ffi.py; only cargo is a stand-in. A build
without a change must run no step. A file that appears in a crate, a changed
source and a Cargo configuration outside the repository must still meet the
check before cargo starts.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FILES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml", "cmake/DuetOSRust.cmake",
         "kernel/rust/CMakeLists.txt", "tools/test/check-rust-ffi.py", "tools/test/check-rust-ffi-signatures.py")
PROJECT = '''cmake_minimum_required(VERSION 3.25)
project(rust_check NONE)
add_subdirectory(kernel/rust)
add_custom_target(everything ALL)
add_dependencies(everything duetos-kernel-rust-rust)
'''
FAKE_CARGO = '''#!/bin/sh
echo run >> "$CARGO_LOG"
echo "$CARGO_NET_RETRY" > "$CARGO_LOG.retry"
mkdir -p "$CARGO_TARGET_DIR/x86_64-unknown-none/release"
echo lib > "$CARGO_TARGET_DIR/x86_64-unknown-none/release/libduetos_kernel_rust.a"
'''


@unittest.skipIf(os.name == "nt", "the kernel is built on the Linux build host")
class RustCheckStep(unittest.TestCase):
    def setUp(self) -> None:
        missing = [tool for tool in ("cmake", "ninja") if not shutil.which(tool)]
        self.assertFalse(missing, f"needed on the build host: {missing}")
        self.tmp = Path(tempfile.mkdtemp(prefix="rust-check-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.src = self.tmp / "src"
        members = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["members"]
        for member in members:
            shutil.copytree(ROOT / member, self.src / member, ignore=shutil.ignore_patterns("target", "__pycache__"))
        for name in FILES:
            (self.src / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.src / name)
        self.crate = self.src / next(m for m in members if m != "kernel/rust")
        (self.src / "CMakeLists.txt").write_text(PROJECT)
        (self.tmp / "cargo").write_text(FAKE_CARGO)
        (self.tmp / "cargo").chmod(0o755)
        (self.tmp / "sandbox").mkdir()
        self.log = self.tmp / "cargo.log"
        self.env = {**os.environ, "TMPDIR": str(self.tmp / "sandbox"), "CARGO_LOG": str(self.log)}

    def build(self) -> tuple[int, str, list[str], int]:
        """Exit status, output, steps, number of cargo runs."""
        time.sleep(0.05)
        self.log.write_text("")
        done = subprocess.run(["ninja", "-C", "build"], cwd=self.src, env=self.env, capture_output=True, text=True)
        out = done.stdout + done.stderr
        steps = [s for s in re.findall(r"^\[\d+/\d+\] (.*)$", out, re.MULTILINE) if "globbed" not in s]
        return done.returncode, out, steps, len(self.log.read_text().split())

    def test_the_check_runs_before_cargo_and_not_without_a_change(self) -> None:
        done = subprocess.run(["cmake", "-G", "Ninja", "-S", ".", "-B", "build",
                               f"-DDUETOS_CARGO_EXE={self.tmp / 'cargo'}"],
                              cwd=self.src, env=self.env, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)

        code, out, _, cargo = self.build()
        self.assertEqual((code, cargo), (0, 1), out)
        self.assertIn("check-rust-ffi: PASS", out)
        # Every build downloads the crates anew; cargo's default is 3 retries.
        self.assertEqual((self.tmp / "cargo.log.retry").read_text().strip(), "10")

        code, out, steps, cargo = self.build()
        self.assertEqual((code, cargo, steps), (0, 0, []), "a build without a change runs steps")

        source = self.crate / "src" / "lib.rs"
        with source.open("a", encoding="utf-8") as handle:
            handle.write("// changed\n")
        code, out, _, cargo = self.build()
        self.assertEqual((code, cargo), (0, 1), out)
        self.assertIn("check-rust-ffi: PASS", out)

        # Cargo runs again for another reason than a source: the check still comes first.
        config = self.tmp / "sandbox" / ".cargo" / "config.toml"
        config.parent.mkdir()
        config.write_text("[build]\n")
        next((self.src / "build").rglob("*.duetos-build.stamp")).unlink()
        code, out, _, cargo = self.build()
        self.assertNotEqual(code, 0, out)
        self.assertIn("BUILD041", out)
        self.assertEqual(cargo, 0, "cargo ran with a configuration from outside the repository")
        shutil.rmtree(config.parent)
        self.assertEqual(self.build()[0], 0)

        for name in ("build.rs", "extra/link"):
            path = self.crate / name
            made = not path.parent.exists()
            path.parent.mkdir(exist_ok=True)
            if name.endswith("link"):
                path.symlink_to(self.tmp)
            else:
                path.write_text("fn main() {}\n")
            code, out, _, cargo = self.build()
            self.assertNotEqual(code, 0, f"{name} appeared in a crate and the build went on: {out}")
            self.assertRegex(out, r"BUILD0\d\d", name)
            self.assertEqual(cargo, 0, name)
            path.unlink()
            if made:
                path.parent.rmdir()
        self.assertEqual(self.build()[0], 0)


if __name__ == "__main__":
    sys.exit(unittest.main())
