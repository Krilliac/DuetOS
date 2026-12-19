"""Minimal workflow slicing helpers for the CI contract tests (stdlib only).

No PyYAML: the contract tests run in jobs that do not install it. Jobs are
split by indentation (`jobs:` at column 0, job keys at two spaces), which is
how every workflow in .github/workflows is written.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
ACTIONS = ROOT / ".github" / "actions"

_JOB_KEY = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")


def load_jobs(path: Path) -> dict[str, str]:
    """Return {job_name: block_text} for the top-level jobs of one workflow."""
    jobs: dict[str, str] = {}
    in_jobs = False
    name: str | None = None
    block: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if line and not line.startswith((" ", "#")):
            break  # next top-level key
        m = _JOB_KEY.match(line)
        if m:
            if name is not None:
                jobs[name] = "\n".join(block)
            name, block = m.group(1), []
            continue
        if name is not None:
            block.append(line)
    if name is not None:
        jobs[name] = "\n".join(block)
    return jobs


def job_needs(block: str) -> set[str]:
    """Parse `needs: a` / `needs: [a, b]` / a block list from a job block."""
    lines = block.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^    needs:\s*(.*)$", line)
        if not m:
            continue
        rest = m.group(1).split("#", 1)[0].strip()
        if rest.startswith("["):
            return {x.strip() for x in rest.strip("[]").split(",") if x.strip()}
        if rest:
            return {rest}
        out: set[str] = set()
        for nxt in lines[i + 1:]:
            mm = re.match(r"^      -\s*([A-Za-z0-9_-]+)\s*(#.*)?$", nxt)
            if not mm:
                break
            out.add(mm.group(1))
        return out
    return set()


def workflow_text_all() -> str:
    """Every workflow plus every composite action, concatenated."""
    parts = [p.read_text(encoding="utf-8") for p in sorted(WORKFLOWS.glob("*.yml"))]
    if ACTIONS.is_dir():
        parts += [p.read_text(encoding="utf-8") for p in sorted(ACTIONS.rglob("action.yml"))]
    return "\n".join(parts)
