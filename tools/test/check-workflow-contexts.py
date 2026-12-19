#!/usr/bin/env python3
"""Reject GitHub Actions expressions that use a context unavailable at job level.

WHY
    A job-level key (`env`, `if`, `runs-on`, `name`, `concurrency`,
    `timeout-minutes`) may only reference the contexts GitHub makes
    available before a runner is assigned. `runner.*`, `steps.*`,
    `job.*`, `env.*` and `hashFiles()` are step-scoped; using one at job
    level is not a warning — GitHub refuses to parse the whole workflow
    and the run dies as a 0-second `startup_failure` with no jobs and no
    log, which reads like an infrastructure blip rather than a syntax
    error.

    This bit on 2026-08-03: `release.yml` gained
    `env: CARGO_HOME: ${{ runner.temp }}/...` on two jobs, which silently
    disabled the entire release-channels workflow. PyYAML parses the file
    happily, so no local YAML check catches it. Only a push does — and
    then only if you notice a 0s run among the real failures.

USAGE
    python tools/test/check-workflow-contexts.py
    python tools/test/check-workflow-contexts.py --dir .github/workflows
    python tools/test/check-workflow-contexts.py --self-test

    Run in CI by .github/workflows/workflow-lint.yml, its own workflow and
    not a build.yml job: a context error in build.yml (or in
    lifetime-downloads.yml, which build.yml calls) stops build.yml from
    starting, so a build.yml job could never report it. A bare job-level
    `if:` string is scanned as an expression. Needs PyYAML (apt:
    python3-yaml).

EXIT CODES
    0  every job-level expression uses an allowed context (or self-test passed)
    1  at least one invalid reference (printed with file/job/key), or a
       self-test case mismatch
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

# Contexts legal per job-level key, from GitHub's context-availability
# table. `runner`, `steps`, `job` and `hashFiles` are deliberately absent:
# they are only bound once a runner has picked the job up. `matrix` and
# `secrets` are not legal in `jobs.<id>.if`.
_BASE = {"github", "needs", "strategy", "matrix", "vars", "inputs"}
ALLOWED_CONTEXTS = {
    "if": {"github", "needs", "vars", "inputs"},
    "env": _BASE | {"secrets"},
    "runs-on": _BASE,
    "name": _BASE,
    "concurrency": _BASE,
    "timeout-minutes": _BASE,
    "continue-on-error": _BASE,
}

# Expression functions; names are case-insensitive in GitHub expressions,
# so everything is compared lower-cased.
FUNCTIONS = {
    "always", "success", "failure", "cancelled",
    "contains", "fromjson", "format", "join", "tojson",
    "startswith", "endswith",
}

EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
# Only the HEAD of a property chain names a context: `needs.a.result` and
# `needs.build-release-assets.result` reference `needs`, not `a`/`assets`.
CONTEXT = re.compile(r"(?<![\w.\-])([A-Za-z_][\w-]*)\s*[.(\[]")
# Single-quoted expression string literals ('' escapes a quote); blanked
# before scanning so 'refs/tags/v1.2' is not read as a context named `v1`.
STRING = re.compile(r"'(?:[^']|'')*'")


def expressions(key: str, value) -> list[str]:
    """Expression bodies GitHub evaluates for one job-level key.

    `jobs.<id>.if` is an expression with or without `${{ }}`, so a bare
    string is one whole expression.
    """
    found = EXPR.findall(str(value))
    if key == "if" and not found:
        found = [str(value)]
    return [STRING.sub("''", e) for e in found]


def check_doc(doc, label: str) -> list[str]:
    if not isinstance(doc, dict):
        return []
    problems = []
    for job, body in (doc.get("jobs") or {}).items():
        if not isinstance(body, dict):
            continue
        for key, allowed in ALLOWED_CONTEXTS.items():
            value = body.get(key)
            if value is None:
                continue
            for expr in expressions(key, value):
                for ctx in CONTEXT.findall(expr):
                    if ctx.lower() not in allowed | FUNCTIONS:
                        problems.append(
                            f"{label}: jobs.{job}.{key} references '{ctx}', "
                            f"which is not available at job level"
                        )
    return problems


def check_file(path: Path) -> list[str]:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{path}: YAML did not parse: {exc}"]
    return check_doc(doc, str(path))


def self_test() -> int:
    def job(**kw):
        return {"jobs": {"a": kw}}

    must_flag = [
        job(env={"X": "${{ runner.os }}"}),
        job(**{"if": "matrix.os == 'x'"}),
        job(**{"if": "hashFiles('x') != ''"}),
        job(name="${{ steps.s.outputs.o }}"),
        job(**{"if": "runner['os'] == 'Linux'"}),
        job(**{"if": "secrets.A == 'x'"}),
    ]
    must_pass = [
        job(**{"if": "always() && needs.build-release-assets.result == 'success'"}),
        job(**{"if": "github.ref == 'refs/tags/v1.2'"}),
        job(env={"C": "${{ github.workspace }}/x"}),
        job(name="smoke (${{ matrix.preset }})"),
        job(name="x ${{ needs.a-b.outputs.label }}"),
        job(**{"if": "FromJson('true') && toJSON(github.event) != ''"}),
    ]
    bad = 0
    for i, d in enumerate(must_flag):
        if not check_doc(d, "t"):
            print(f"self-test: case flag#{i} was not flagged: {d}")
            bad += 1
    for i, d in enumerate(must_pass):
        got = check_doc(d, "t")
        if got:
            print(f"self-test: case pass#{i} wrongly flagged: {got}")
            bad += 1
    n = len(must_flag) + len(must_pass)
    if bad:
        print(f"[workflow-contexts] self-test FAIL ({bad} of {n} cases)")
        return 1
    print(f"[workflow-contexts] self-test PASS ({n} cases)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", default=".github/workflows",
                        help="directory of workflow YAML (default .github/workflows)")
    parser.add_argument("--self-test", action="store_true",
                        help="check the checker against synthetic workflows and exit")
    args = parser.parse_args()
    if args.self_test:
        return self_test()

    root = Path(__file__).resolve().parents[2] / args.dir
    files = sorted(list(root.glob("*.yml")) + list(root.glob("*.yaml")))
    if not files:
        print(f"no workflow files under {root}", file=sys.stderr)
        return 1

    problems = [p for f in files for p in check_file(f)]
    for problem in problems:
        print(problem)

    print(f"checked {len(files)} workflow file(s): "
          f"{'OK' if not problems else str(len(problems)) + ' problem(s)'}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
