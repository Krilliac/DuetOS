#!/usr/bin/env python3
"""Pin the fail-closed paths of tools/dev/cargo-host-test.sh.

WHY
    A hosted-test runner that exits 0 after running nothing reads as a pass.
    The script must exit 1 for a stale HOST_TEST_CRATES entry, for a run
    that executed zero crates, and it must export the repo's pinned
    toolchain as RUSTUP_TOOLCHAIN (the cargo scratch dir has no
    rust-toolchain.toml). A scratch repo tree plus stub rustc/cargo on PATH
    make this hermetic: no real Rust toolchain is needed.

USAGE
    python3 tools/test/test-cargo-host-test-failclosed.py   (needs bash)

EXIT CODES
    0  every case behaved
    1  at least one case misbehaved (printed)
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "dev" / "cargo-host-test.sh"

STUB_RUSTC = """#!/bin/sh
# Stub rustc: record the pinned toolchain, write a passing "test binary" to -o.
echo "$RUSTUP_TOOLCHAIN" >> "$STUB_LOG"
while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then out="$2"; fi
  shift
done
printf '#!/bin/sh\\nexit 0\\n' > "$out"
chmod +x "$out"
"""


def run(env_extra: dict[str, str], tree: Path, stubs: Path) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "RUSTUP_TOOLCHAIN"}
    env.update(env_extra)
    env["CARGO_HOST_TEST_REPO_ROOT"] = str(tree)
    env["PATH"] = f"{stubs}{os.pathsep}{env['PATH']}"
    env["STUB_LOG"] = str(stubs / "stub.log")
    return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)


def main() -> int:
    bash = shutil.which("bash")
    if not bash:
        print("[cargo-host-test-failclosed] FAIL: bash not found")
        return 1
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        tree = tmp / "repo"
        (tree / "good" / "src").mkdir(parents=True)
        (tree / "good" / "src" / "lib.rs").write_text("// stub\n")
        (tree / "good" / "Cargo.toml").write_text('[package]\nname = "good"\n')
        (tree / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "9.9.9-pin-test"\n')
        stubs = tmp / "stubs"
        stubs.mkdir()
        rustc = stubs / "rustc"
        rustc.write_text(STUB_RUSTC)
        rustc.chmod(rustc.stat().st_mode | stat.S_IXUSR)

        def check(label: str, proc: subprocess.CompletedProcess, want_rc: int) -> None:
            if proc.returncode != want_rc:
                problems.append(f"{label}: rc={proc.returncode}, want {want_rc}: {proc.stderr.strip()[-200:]}")

        check("one real crate", run({"CARGO_HOST_TEST_CRATES": "good"}, tree, stubs), 0)
        log = (stubs / "stub.log")
        pinned = log.read_text().split() if log.exists() else []
        if pinned != ["9.9.9-pin-test"]:
            problems.append(f"RUSTUP_TOOLCHAIN pin from rust-toolchain.toml not exported: {pinned!r}")

        stale = run({"CARGO_HOST_TEST_CRATES": "good missing"}, tree, stubs)
        check("real + stale entry", stale, 1)
        if "stale" not in stale.stderr:
            problems.append("stale entry did not report 'stale'")

        check("only stale entry", run({"CARGO_HOST_TEST_CRATES": "missing"}, tree, stubs), 1)
        check("zero crates", run({"CARGO_HOST_TEST_CRATES": ""}, tree, stubs), 1)

        keep = run({"CARGO_HOST_TEST_CRATES": "good", "RUSTUP_TOOLCHAIN": "caller-choice"}, tree, stubs)
        check("caller toolchain", keep, 0)
        if "caller-choice" not in (log.read_text().split() if log.exists() else []):
            problems.append("a caller-set RUSTUP_TOOLCHAIN was overridden")

    for p in problems:
        print(f"[cargo-host-test-failclosed] {p}")
    print(f"[cargo-host-test-failclosed] {'PASS' if not problems else 'FAIL'} (7 checks, {len(problems)} problem(s))")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
