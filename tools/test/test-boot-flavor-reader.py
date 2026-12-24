#!/usr/bin/env python3
"""The boot smokes agree on when a build has no boot self-tests.

A flavor banner that is torn or missing says nothing about the build, so it
must not switch the self-test signatures off (release.yml's gate runs
ctest-boot-smoke.sh). Runs the one reader, tools/test/boot-flavor.sh, on whole,
cut and missing banners, and checks that all three drivers use it and fail an
unknown flavor. test-profile-boot-verdict-integration.py runs a whole driver.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
READER = ROOT / "tools/test/boot-flavor.sh"
DRIVERS = ("profile-boot-smoke.sh", "ctest-boot-smoke.sh", "bochs-smoke.sh")

KLOG_TEST = "[t=1.0ms] [C] core/klog : critical-level sanity line"
FULL = "[boot] DuetOS build flavor: debug +asserts +selftests +lockaudit"
CASES = [
    ("whole, with self-tests", FULL, "on"),
    ("whole, without", "[boot] DuetOS build flavor: release", "off"),
    ("whole, without, other knobs", "[boot] DuetOS build flavor: release +asserts", "off"),
    ("missing", "[boot] something else", "unknown"),
    ("empty log", "", "unknown"),
    ("only the prefix", "[boot] DuetOS build flavor: ", "unknown"),
    ("cut inside the word", KLOG_TEST + "\n" + FULL[:49], "unknown"),
    ("cut before the word", KLOG_TEST + "\n" + FULL[:43], "unknown"),
    ("another writer inside", FULL[:43] + "[t=2.0ms] [I] x : y", "unknown"),
    ("a knob that only starts alike", "[boot] DuetOS build flavor: debug +selftests2", "off"),
]


def main() -> int:
    if shutil.which("bash") is None or sys.platform == "win32":
        print("SKIP: needs a POSIX bash")
        return 0
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "serial.log"
        for name, text, want in CASES:
            for end in ("\n", "\r\n"):
                log.write_bytes((text.replace("\n", end) + end).encode())
                got = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c",
                     'source "$1"; read_boot_flavor "$2"; echo "$SELFTESTS"', "_", str(READER), str(log)],
                    capture_output=True, text=True, check=False, timeout=30)
                if got.stdout.strip() != want:
                    bad += 1
                    print(f"FAIL: {name} ({end!r}): {got.stdout.strip()!r} want {want!r} {got.stderr.strip()}")
    for driver in DRIVERS:
        text = (ROOT / "tools/test" / driver).read_text(encoding="utf-8")
        for needle in ('source "${REPO_ROOT}/tools/test/boot-flavor.sh"', 'read_boot_flavor "${SERIAL_LOG}"',
                       '"${SELFTESTS}" == unknown'):
            if needle not in text:
                bad += 1
                print(f"FAIL: {driver} lacks {needle}")
        if "*\"+selftests\"*" in text:
            bad += 1
            print(f"FAIL: {driver} reads the banner itself")
    if bad:
        return 1
    print(f"boot flavor reader: {2 * len(CASES)} logs, {len(DRIVERS)} drivers ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
