#!/usr/bin/env python3
"""Contract: kCapDebug is never a total cap.

WHY
    Write access to another process's memory or register file transfers the
    target's whole authority to the debugger, so every cross-process debug
    primitive must re-check the authority-subset rule (core::ProcessMayDebug,
    kernel/proc/debug_access_policy.h) at open AND at every use of a foreign
    process/thread handle. This contract fails when a foreign-handle consumer
    lacks the re-check and an explicit marker
        // debug-access: not-required (<reason>)
    in its enclosing SYS_ case (kernel/syscall/syscall.cpp) or function
    (kernel/subsystems/win32, kernel/core), or when a Linux kCapDebug gate in
    kernel/subsystems/linux has neither the re-check nor the marker nearby.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK = re.compile(r"ProcessMayDebug\(|ThreadOwnerMayBeDebugged\(")
MARKER = "debug-access: not-required"
TRIGGER = re.compile(
    r"ProcessLookupWin32ProcessHandleRetained\(|LookupThreadHandleTid\(|ProcessInstallWin32ProcessHandle\(")
# Each gate must carry its own marker or ProcessMayDebug call within a few lines (same statement / directly
# adjacent comment), not merely somewhere in the surrounding function.
LINUX_WINDOW = 6

REQUIRED_CASES = [
    "SYS_PROCESS_OPEN", "SYS_PROCESS_VM_READ", "SYS_PROCESS_VM_WRITE", "SYS_PROCESS_VM_QUERY",
    "SYS_SECTION_MAP", "SYS_SECTION_UNMAP", "SYS_THREAD_OPEN", "SYS_THREAD_SUSPEND", "SYS_THREAD_RESUME",
    "SYS_THREAD_GET_CONTEXT", "SYS_THREAD_SET_CONTEXT",
]


def is_comment(line: str) -> bool:
    return bool(re.match(r"^\s*(//|\*|/\*)", line))


def case_blocks(lines: list[str]):
    """Yield (labels, start, end) for each top-level `case X: ... { ... }` group."""
    i = 0
    n = len(lines)
    while i < n:
        if re.match(r"^    case \w+:\s*$", lines[i]):
            labels = []
            start = i
            while i < n and re.match(r"^    case (\w+):\s*$", lines[i]):
                labels.append(re.match(r"^    case (\w+):", lines[i]).group(1))
                i += 1
            if i < n and lines[i] == "    {":
                j = i
                while j < n and lines[j] != "    }":
                    j += 1
                yield labels, start, j
                i = j
        i += 1


def functions(lines: list[str]):
    """Yield (name_line, start, end) for col-0 function bodies."""
    n = len(lines)
    i = 0
    while i < n:
        if (lines[i] and not lines[i][0].isspace() and lines[i][0] not in "#}/{" and lines[i].rstrip().endswith(")")
                and i + 1 < n and lines[i + 1] == "{"):
            j = i + 1
            while j < n and lines[j] != "}":
                j += 1
            yield lines[i], i, j
            i = j
        i += 1


def covered(text_lines: list[str]) -> bool:
    body = "\n".join(text_lines)
    return bool(CHECK.search(body)) or MARKER in body


# Every ThreadOwnerMayBeDebugged call site, keyed by the privileged primitive it guards. A new, removed or
# re-targeted call site changes this set and must be reviewed (and this table updated) deliberately.
PRIMITIVES = [
    ("kill", re.compile(r"SchedKillByTid\(")),
    ("suspend/resume", re.compile(r"SchedSuspendByTid\(|SchedResumeByTid\(")),
    ("thread-context", re.compile(r"Sched(?:Read|Write)UserTrapFrameByTid\(")),
    ("handle-mint", re.compile(r"win32_foreign_threads\[\w+\]\.in_use\s*=\s*true")),
]
EXPECTED_SITE_KINDS = ["handle-mint", "kill", "suspend/resume", "thread-context"]
SITE_CALL = re.compile(r"(?<!ThreadOwnerAccess )\bThreadOwnerMayBeDebugged\(")
SITE_DEF = re.compile(r"\bThreadOwnerAccess\s+ThreadOwnerMayBeDebugged\(")
PRIM_WINDOW = 80


def strip_comment(line: str) -> str:
    return re.sub(r"//.*$", "", line)


def check_owner_call_sites(lines: list[str], errors: list[str]) -> None:
    """Every ThreadOwnerMayBeDebugged call must gate its privileged primitive fail-closed.

    The result is three-state, so `== Denied` is a fail-open shape (Gone would slip through). Between the call
    and the primitive there must be a `!= ThreadOwnerAccess::Allowed` test whose block returns.
    """
    code = [strip_comment(l) for l in lines]
    joined = "\n".join(code)
    if re.search(r"==\s*ThreadOwnerAccess::Denied|ThreadOwnerAccess::Denied\s*==", joined):
        errors.append("syscall.cpp: gating on `== ThreadOwnerAccess::Denied` is fail-open; test `!= Allowed`")
    kinds: list[str] = []
    for idx, line in enumerate(code):
        if not SITE_CALL.search(line) or SITE_DEF.search(line):
            continue
        where = f"syscall.cpp:{idx + 1}"
        tail = code[idx:idx + PRIM_WINDOW]
        kind = None
        prim_off = None
        for off, l in enumerate(tail):
            for name, rx in PRIMITIVES:
                if rx.search(l):
                    kind, prim_off = name, off
                    break
            if kind:
                break
        if kind is None:
            errors.append(f"{where}: ThreadOwnerMayBeDebugged call with no known privileged primitive after it")
            continue
        kinds.append(kind)
        region = "\n".join(tail[:prim_off])
        var = re.match(r"\s*(?:const\s+)?ThreadOwnerAccess\s+(\w+)\s*=", line)
        subject = re.escape(var.group(1)) if var else r"ThreadOwnerMayBeDebugged\([^;{}]*?\)"
        refuse = re.compile(subject + r"\s*!=\s*ThreadOwnerAccess::Allowed\s*\)\s*\{[^{}]*\breturn\b")
        if not refuse.search(region):
            errors.append(f"{where} ({kind}): no `!= ThreadOwnerAccess::Allowed` refusing return before the "
                          "privileged primitive (fail-closed required)")
        if var:
            for state in ("Gone", "Denied"):
                for m in re.finditer(subject + r"\s*[!=]=\s*ThreadOwnerAccess::" + state + r"\s*\)\s*\{([^{}]*)\}",
                                     region):
                    if "return" not in m.group(1):
                        errors.append(f"{where} ({kind}): {state} branch does not return")
    if sorted(kinds) != EXPECTED_SITE_KINDS:
        errors.append(f"syscall.cpp: ThreadOwnerMayBeDebugged call sites {sorted(kinds)} != expected "
                      f"{EXPECTED_SITE_KINDS}; review the new/removed site and update this test")


def main() -> int:
    errors: list[str] = []

    sc_path = ROOT / "kernel" / "syscall" / "syscall.cpp"
    for i, a in enumerate(sys.argv[1:]):
        if a == "--source" and i + 2 <= len(sys.argv[1:]):
            sc_path = Path(sys.argv[i + 2])
    if os.environ.get("DUETOS_SYSCALL_CPP"):
        sc_path = Path(os.environ["DUETOS_SYSCALL_CPP"])
    lines = sc_path.read_text(encoding="utf-8").split("\n")
    check_owner_call_sites(lines, errors)
    seen: set[str] = set()
    for labels, a, b in case_blocks(lines):
        body = lines[a:b + 1]
        seen.update(labels)
        code = [l for l in body if not is_comment(l)]
        needs = any(TRIGGER.search(l) for l in code) or any(x in REQUIRED_CASES for x in labels)
        if needs and not covered(body):
            errors.append(f"syscall.cpp case {'/'.join(labels)} resolves a foreign handle without ProcessMayDebug")
    for want in REQUIRED_CASES:
        if want not in seen:
            errors.append(f"syscall.cpp: expected case {want} not found")

    # ThreadOwnerMayBeDebugged is three-state (Allowed / Denied / Gone). An exited thread behind a still-valid
    # handle is Gone, not an authority denial: GET/SET_CONTEXT must report it as STATUS_INVALID_HANDLE (what the
    # scheduler's NotFound/AlreadyDead maps to) while Denied stays STATUS_ACCESS_DENIED. SYS_THREAD_OPEN mints a
    # new handle, so it must stay fail-closed on anything but Allowed (Gone also covers kernel-only tasks).
    for labels, a, b in case_blocks(lines):
        code = "\n".join(l for l in lines[a:b + 1] if not is_comment(l))
        if "SYS_THREAD_GET_CONTEXT" in labels or "SYS_THREAD_SET_CONTEXT" in labels:
            if not re.search(r"ThreadOwnerAccess::Gone\)\s*\{\s*frame->rax\s*=\s*kStatusInvalidHandle;", code):
                errors.append("syscall.cpp case SYS_THREAD_GET/SET_CONTEXT: ThreadOwnerAccess::Gone must map to "
                              "kStatusInvalidHandle")
            if not re.search(r"!=\s*ThreadOwnerAccess::Allowed\)\s*\{\s*frame->rax\s*=\s*kStatusAccessDenied;",
                             code):
                errors.append("syscall.cpp case SYS_THREAD_GET/SET_CONTEXT: a non-Allowed owner must map to "
                              "kStatusAccessDenied")
        if "SYS_THREAD_OPEN" in labels:
            if not re.search(r"ThreadOwnerMayBeDebugged\(caller, target_tid\)\s*!=\s*ThreadOwnerAccess::Allowed",
                             code):
                errors.append("syscall.cpp case SYS_THREAD_OPEN: must refuse every non-Allowed owner (fail closed)")

    for rel in ("kernel/subsystems/win32", "kernel/core"):
        for path in sorted((ROOT / rel).rglob("*.cpp")):
            flines = path.read_text(encoding="utf-8", errors="replace").split("\n")
            for sig, a, b in functions(flines):
                body = flines[a:b + 1]
                code = [l for l in body if not is_comment(l)]
                if any(re.search(r"ProcessLookupWin32ProcessHandleRetained\(", l) for l in code) and not covered(body):
                    errors.append(f"{path.relative_to(ROOT)}: {sig.strip()} resolves a foreign process handle "
                                  "without ProcessMayDebug")

    for path in sorted((ROOT / "kernel" / "subsystems" / "linux").rglob("*.cpp")):
        flines = path.read_text(encoding="utf-8", errors="replace").split("\n")
        for idx, line in enumerate(flines):
            if "kCapDebug" not in line or is_comment(line) or "static_assert" in line or "using " in line:
                continue
            lo, hi = max(0, idx - LINUX_WINDOW), min(len(flines), idx + LINUX_WINDOW + 1)
            if not covered(flines[lo:hi]):
                errors.append(f"{path.relative_to(ROOT)}:{idx + 1}: kCapDebug gate without ProcessMayDebug or marker")

    # Cross-process Win32 thread consumers outside syscall.cpp.
    apc = (ROOT / "kernel" / "subsystems" / "win32" / "apc_syscall.cpp").read_text(encoding="utf-8")
    if "ProcessMayDebug(" not in apc:
        errors.append("apc_syscall.cpp: cross-process APC queue lacks ProcessMayDebug")

    if errors:
        for e in errors:
            print("FAIL:", e)
        return 1
    print("test-debug-handle-authority-contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
