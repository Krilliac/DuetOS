#!/usr/bin/env python3
"""Contract: the rolling latest-* publish waits for aarch64, fuzz and the flavor matrix.

The rolling channels used to publish from a main whose build-aarch64, fuzz or
build-flavor-matrix job was red, because those jobs were absent from the
`needs:` of publish-rolling and pre-publish-lifetime-snapshot. Both sets must
contain the REQUIRED jobs, must name only existing jobs, and must be equal
apart from the snapshot job itself (publish-rolling also waits for it).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_workflow_lib as lib  # noqa: E402

REQUIRED = {"build-aarch64", "fuzz", "build-flavor-matrix"}
SNAPSHOT = "pre-publish-lifetime-snapshot"


def check(jobs: dict[str, str]) -> list[str]:
    errs: list[str] = []
    for name in ("publish-rolling", SNAPSHOT):
        if name not in jobs:
            errs.append(f"build.yml has no job {name}")
    if errs:
        return errs
    pub = lib.job_needs(jobs["publish-rolling"])
    snap = lib.job_needs(jobs[SNAPSHOT])
    for label, needs in (("publish-rolling", pub), (SNAPSHOT, snap)):
        for miss in sorted(REQUIRED - needs):
            errs.append(f"{label} needs: is missing {miss}")
        for ghost in sorted(needs - jobs.keys()):
            errs.append(f"{label} needs: names unknown job {ghost}")
    if SNAPSHOT not in pub:
        errs.append(f"publish-rolling must also wait for {SNAPSHOT}")
    if (pub - {SNAPSHOT}) != snap:
        errs.append("publish-rolling and the snapshot job must gate on the same jobs: differ on "
                    + ", ".join(sorted((pub - {SNAPSHOT}) ^ snap)))
    return errs


def self_test() -> None:
    jobs = {"publish-rolling": "    needs: [a, pre-publish-lifetime-snapshot]\n",
            SNAPSHOT: "    needs: [a]\n", "a": "", "build-aarch64": "", "fuzz": "", "build-flavor-matrix": ""}
    errs = check(jobs)
    assert any("missing build-aarch64" in e for e in errs), errs
    jobs[SNAPSHOT] = "    needs: [a, build-aarch64, fuzz, build-flavor-matrix]\n"
    jobs["publish-rolling"] = "    needs: [a, build-aarch64, fuzz, build-flavor-matrix, pre-publish-lifetime-snapshot]\n"
    assert check(jobs) == [], check(jobs)


def main() -> int:
    self_test()
    errs = check(lib.load_jobs(lib.WORKFLOWS / "build.yml"))
    for e in errs:
        print("FAIL: " + e)
    if errs:
        return 1
    print("publish-rolling gate contract: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
