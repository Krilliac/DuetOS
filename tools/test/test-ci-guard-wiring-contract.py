#!/usr/bin/env python3
"""Pin that the CI guards stay wired into .github/workflows/.

WHY
    Several guard scripts and host suites were committed with no caller and
    ran nowhere (check-workflow-contexts.py, vmm-parser-vectors.py,
    test-gpt-image-lfn.py, check-smoke-line-atomicity.py, the hosted Rust
    tests, the Rust 802.11 cargo-fuzz harness, duet-pkg). Each except
    check-workflow-contexts.py now runs in a named build.yml job.
    check-workflow-contexts.py runs in .github/workflows/workflow-lint.yml
    and is not a build.yml job: a context error in build.yml stops build.yml
    from starting, so a build.yml job could never report it. This contract
    fails if a later edit drops one of those invocations (in build.yml or
    workflow-lint.yml), drops a job from the publish gates, or marks a
    guard job continue-on-error.

USAGE
    python3 tools/test/test-ci-guard-wiring-contract.py   (needs PyYAML)

EXIT CODES
    0  every guard is wired
    1  at least one guard is missing (printed)
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    raise SystemExit("PyYAML missing: apt-get install python3-yaml (or pip install pyyaml)")

ROOT = Path(__file__).resolve().parents[2]
BUILD_YML = ROOT / ".github" / "workflows" / "build.yml"

# job id -> substrings that must appear in that job's concatenated `run:` text.
REQUIRED_RUNS: dict[str, tuple[str, ...]] = {
    "ci-guards": (
        "python3 tools/test/test-ci-guard-wiring-contract.py",
        "python3 tools/test/test-cargo-host-test-failclosed.py",
        "python3 tools/test/vmm-parser-vectors.py",
        "python3 tools/test/test-gpt-image-lfn.py",
        "python3 tools/test/check-smoke-line-atomicity.py --self-test",
        "python3 tools/test/check-smoke-line-atomicity.py --gate",
        "python3 tools/test/check-native-syscall-idl.py",
    ),
    "rust-host-tests": (
        "tools/dev/cargo-host-test.sh --check-list",
        "tools/dev/cargo-host-test.sh\n",
        "rustup toolchain install",
    ),
    "pkg-host-tests": (
        "cmake -S tools/pkg",
        "ctest --test-dir build/duet-pkg",
        "--no-tests=error",
        "ALLOWED_SKIPS=",
        "not allow-listed",
        "has the DISABLED property",
        "python3 tar",
    ),
    "msvc-configure": ("tools/build/ci-msvc-configure.ps1",),
    "fuzz": (
        "cargo install cargo-fuzz",
        "tools/test/fuzz-rust-wifi80211.sh",
    ),
}

# Workflow files other than build.yml that must run a guard, pinned the same
# way. The job-level-context lint is its own workflow: an error in build.yml
# (or in lifetime-downloads.yml, which build.yml calls) stops build.yml from
# starting, so a build.yml job could never report it.
LINT_YML = ROOT / ".github" / "workflows" / "workflow-lint.yml"
LINT_RUNS: tuple[str, ...] = (
    "python3 tools/test/check-workflow-contexts.py --self-test",
    "python3 tools/test/check-workflow-contexts.py\n",
)
LINT_PATHS: tuple[str, ...] = (".github/workflows/**", "tools/test/check-workflow-contexts.py")

# tools/test/*.py scripts that no workflow or CMakeLists names, each with the
# reason it is run by hand or only through another script. A script that is
# neither referenced nor listed here is an orphan and fails the contract.
MANUAL: dict[str, str] = {
    "alloc-null-check-audit.py": "manual audit run from the testing skill",
    "untimed-waitqueue-audit.py": "manual audit run from the testing skill",
    "waitqueue-block-lock-audit.py": "manual audit run from the testing skill",
    "capture-bsod.py": "one-off BSOD capture harness",
    "check-spinlock-log-order.py": "run in CI only through test-check-spinlock-log-order.py (build.yml); the tree scan itself is manual",
    "native-syscall-dispatch-bijection.py": "run in CI only through test-native-syscall-dispatch-bijection.py (build.yml)",
    "pe-compat-survey.py": "run in CI only through test-pe-compat-survey.py (build.yml)",
    "verify-boot-verdict.py": "called by tools/test/profile-boot-smoke.sh; unit-tested by test-verify-boot-verdict.py (build.yml)",
    "gen-jpeg-fixtures.py": "fixture generator, output committed",
    "gen-png-fixtures.py": "fixture generator, output committed",
    "gen-rsa4096-vector.py": "vector generator, output committed",
    "pointer_pictures.py": "library used by tools/test/usb-tablet-smoke.sh and test-pointer-pictures-contract.py",
    "gen-wycheproof-header.py": "vector generator, output committed",
    "gen-x509-ext-vectors.py": "vector generator, output committed",
    "x509-embedded-extensions.py": "inventory helper used by gen-x509-ext-vectors.py",
    "tpm-standin.py": "called by tools/test/tpm-shutdown-smoke.sh standin",
    "gen-power-ssdt.py": "called by tools/test/acpi-battery-smoke.sh",
    "hda-wav-analyze.py": "called by tools/test/qemu-hda-audible-smoke.sh",
    "live-os-ux-and-security-suite.py": "live QEMU E2E runner, driven by its contract test",
    "run-contract-tests.py": "wholesale runner rejected in Design-Decisions (B1 entry)",
    "stdin-focus-once.py": "manual QEMU keyboard-focus proof",
    "top-page-verdict.py": "called by tools/test/top-page-syscall-smoke.sh (build.yml tool-smokes); pinned by test-top-page-verdict-contract.py (build.yml)",
    "vmm-live-breakpoints.py": "needs Windows (WHP), gdb and a kernel image; the decisions are proved by tests/host/test_vmm_breakpoints.cpp",
    "msi-lookup-mutants.py": "manual mutation check of msi.dll's lookups (about 50 compiles); run after changing them or their tests",
}

# Jobs that must gate both rolling publication jobs.
PUBLISH_GATES: tuple[str, ...] = ("ci-guards", "rust-host-tests", "msvc-configure", "pkg-host-tests")


def job_run_text(job: dict) -> str:
    return "\n".join(
        str(s.get("run", "")) + "\n" for s in job.get("steps", []) if isinstance(s, dict)
    )


def git_lines(*args: str) -> list[str] | None:
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.splitlines()


def orphan_problems() -> list[str]:
    """Every tools/test/*.py is referenced by a workflow or CMake file, or is in MANUAL."""
    refs = list((ROOT / ".github" / "workflows").glob("*.yml"))
    tracked = git_lines("ls-files", "--", "*CMakeLists.txt", "*.cmake")
    if tracked is None:
        tracked = [str(p.relative_to(ROOT)) for p in ROOT.rglob("CMakeLists.txt")]
    refs += [ROOT / t for t in tracked]
    # Comment lines (YAML and CMake `#`) do not count as wiring, and the
    # reference must carry the tools/test/ prefix, not just the filename.
    blob = "\n".join(
        ln
        for p in refs
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
        if not ln.lstrip().startswith("#")
    )
    problems: list[str] = []
    scripts = sorted(p.name for p in (ROOT / "tools" / "test").glob("*.py"))
    for name in scripts:
        wired = f"tools/test/{name}" in blob
        if not wired and name not in MANUAL:
            problems.append(f"tools/test/{name} is run by no workflow or CMakeLists and is not in MANUAL")
    wired_names = {n: f"tools/test/{n}" in blob for n in MANUAL}
    for name in MANUAL:
        if name not in scripts:
            problems.append(f"MANUAL lists {name}, which does not exist")
        elif wired_names[name]:
            problems.append(f"MANUAL lists {name}, which is now wired; drop the entry")
    return problems


DIRECT_RUN = re.compile(r"^\s*(?:run:\s*)?(?:\./)?((?:tools|scripts)/[\w./-]+\.(?:sh|py))\b")


def exec_bit_problems(jobs: dict) -> list[str]:
    """Scripts a guard job runs directly (no interpreter) must be git mode 100755."""
    direct: set[str] = set()
    for job_id in REQUIRED_RUNS:
        for line in job_run_text(jobs.get(job_id, {})).splitlines():
            m = DIRECT_RUN.match(line)
            if m:
                direct.add(m.group(1))
    modes = git_lines("ls-files", "-s", "--", *sorted(direct)) if direct else []
    if modes is None:
        return ["git is unavailable or this is not a git checkout: cannot verify script modes"]
    mode_of = {ln.split("\t", 1)[1]: ln.split()[0] for ln in modes if "\t" in ln}
    problems: list[str] = []
    for path in sorted(direct):
        mode = mode_of.get(path)
        if mode != "100755":
            problems.append(f"{path} is run directly by a guard job but git mode is {mode}, not 100755")
    return problems


def lint_problems() -> list[str]:
    """workflow-lint.yml runs the contexts checker, on workflow and checker changes."""
    if not LINT_YML.is_file():
        return [f"{LINT_YML.relative_to(ROOT)} is missing"]
    doc = yaml.safe_load(LINT_YML.read_text(encoding="utf-8"))
    problems: list[str] = []
    text = "\n".join(job_run_text(j) for j in doc.get("jobs", {}).values() if isinstance(j, dict))
    for needle in LINT_RUNS:
        if needle not in text:
            problems.append(f"workflow-lint.yml does not run: {needle.strip()!r}")
    triggers = doc.get(True, doc.get("on", {}))  # PyYAML reads the key `on` as True
    for event in ("push", "pull_request"):
        paths = (triggers or {}).get(event, {}).get("paths", [])
        for want in LINT_PATHS:
            if want not in paths:
                problems.append(f"workflow-lint.yml '{event}' trigger has no paths entry {want!r}")
    for job_id, job in doc.get("jobs", {}).items():
        if job.get("continue-on-error"):
            problems.append(f"workflow-lint.yml job '{job_id}' must not set continue-on-error")
        for i, step in enumerate(job.get("steps", [])):
            if isinstance(step, dict) and step.get("continue-on-error"):
                problems.append(f"workflow-lint.yml job '{job_id}' step {i} must not set continue-on-error")
    return problems


def main() -> int:
    jobs = yaml.safe_load(BUILD_YML.read_text(encoding="utf-8"))["jobs"]
    problems: list[str] = []

    for job_id, needles in REQUIRED_RUNS.items():
        job = jobs.get(job_id)
        if job is None:
            problems.append(f"build.yml has no job '{job_id}'")
            continue
        text = job_run_text(job)
        for needle in needles:
            if needle not in text:
                problems.append(f"job '{job_id}' does not run: {needle.strip()!r}")
        if job.get("continue-on-error"):
            problems.append(f"job '{job_id}' must not set continue-on-error")
        for i, step in enumerate(job.get("steps", [])):
            if isinstance(step, dict) and step.get("continue-on-error"):
                problems.append(f"job '{job_id}' step {i} must not set continue-on-error")

    for gate_job in ("publish-rolling", "pre-publish-lifetime-snapshot"):
        needs = jobs.get(gate_job, {}).get("needs", [])
        if isinstance(needs, str):
            needs = [needs]
        for gate in PUBLISH_GATES:
            if gate not in needs:
                problems.append(f"job '{gate_job}' does not list '{gate}' in needs")

    problems += lint_problems()
    problems += orphan_problems()
    problems += exec_bit_problems(jobs)

    bash = shutil.which("bash")
    if bash:
        proc = subprocess.run([bash, "tools/dev/cargo-host-test.sh", "--check-list"],
                              cwd=ROOT, capture_output=True, text=True)
        if proc.returncode != 0:
            problems.append("cargo-host-test.sh --check-list failed: " + (proc.stderr or proc.stdout).strip())

    for p in problems:
        print(f"[ci-guard-wiring] {p}")
    # One check per required run, per publish gate per gate job, the lint
    # workflow's runs and trigger paths (2 events), every tools/test script
    # (orphan check), and the mode and --check-list checks.
    n = (
        sum(len(v) for v in REQUIRED_RUNS.values())
        + len(PUBLISH_GATES) * 2
        + len(LINT_RUNS)
        + 2 * len(LINT_PATHS)
        + len(list((ROOT / "tools" / "test").glob("*.py")))
        + 2
    )
    print(f"[ci-guard-wiring] {'PASS' if not problems else 'FAIL'} ({n} checks, {len(problems)} problem(s))")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
