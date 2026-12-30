#!/usr/bin/env python3
"""Generate a unified syscall ownership/status matrix.

Inputs:
  - kernel/syscall/syscall.h
  - kernel/subsystems/linux/linux_syscall_table_generated.h
  - kernel/subsystems/win32/nt_syscall_table_generated.h
  - kernel/subsystems/translation/translate.cpp
  - kernel/subsystems/linux/syscall.cpp (DispatchSyscall arms) plus every
    kernel/subsystems/linux/*.cpp (handler bodies), for Linux owner/status

Outputs:
  - Machine-readable JSON + CSV
  - Markdown report for docs/
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path


def parse_native_syscalls(path: Path):
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(r"\b(SYS_[A-Z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*,")
    out = []
    for name, raw in pattern.findall(text):
        nr = int(raw, 0)
        out.append(
            {
                "abi": "native",
                "number": nr,
                "name": name,
                "status": "implemented",
                "owner": "kernel/syscall/syscall.h::SyscallNumber",
                "fallback": "none (native syscall entry)",
            }
        )
    out.sort(key=lambda r: r["number"])
    return out


def parse_linux_table(path: Path):
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r'\{\s*(\d+)\s*,\s*(\d+)\s*,\s*HandlerState::(Implemented|Dispatched|Unimplemented|Unknown)\s*,\s*"([^"]+)"\s*\},'
    )
    out = {}
    for nr, _args, state, name in pattern.findall(text):
        out[int(nr)] = {"name": name, "state": state.lower()}
    # Fail loudly if a table row uses a HandlerState this parser does not
    # know: a silently dropped row reads as a missing syscall in the matrix.
    table_rows = len(re.findall(r'HandlerState::[A-Za-z]+\s*,\s*"', text))
    if table_rows != len(out):
        raise RuntimeError(
            f"{path}: parsed {len(out)} of {table_rows} syscall rows; "
            "unknown HandlerState value?"
        )
    return out


def strip_cpp_comments(text: str) -> str:
    """Drop // and /* */ comments, keep string/char literals and newlines.

    A `'` right after an alphanumeric is a C++14 digit separator
    (1'000'000), not the start of a char literal.
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            end = n if j < 0 else j + 2
            out.append("\n" * text.count("\n", i, end))
            i = end
            continue
        if c == '"' or (c == "'" and not (i > 0 and text[i - 1].isalnum())):
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\":
                    j += 1
                j += 1
            out.append(text[i : j + 1])
            i = j + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def matching_close(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Index just past the bracket that closes text[open_idx] (comment-free text)."""
    depth = 0
    i = open_idx
    while i < len(text):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


LINUX_FUNC_DEF_RE = re.compile(
    r"^[ \t]*(static[ \t]+)?(?:inline[ \t]+)?i64[ \t]+([A-Za-z_]\w*)[ \t]*\(", re.M
)
ERRNO_CONST_RE = re.compile(r"kE[A-Z0-9]+")
CALL_RE = re.compile(r"\b([A-Za-z_][\w:]*)\s*\(")
NOT_HANDLER_CALLS = {"static_cast", "reinterpret_cast", "const_cast", "sizeof", "i64", "u64", "i32", "u32"}


def index_linux_function_bodies(linux_dir: Path, repo_root: Path):
    """Map every `i64 Name(...) { ... }` definition under linux_dir to
    (repo-relative file, body, is_static). Declarations are skipped."""
    defs = {}
    for cpp in sorted(linux_dir.glob("*.cpp")):
        text = strip_cpp_comments(cpp.read_text(encoding="utf-8"))
        rel = cpp.resolve().relative_to(repo_root).as_posix()
        for m in LINUX_FUNC_DEF_RE.finditer(text):
            after_params = matching_close(text, m.end() - 1, "(", ")")
            j = after_params
            while j < len(text) and text[j].isspace():
                j += 1
            if j >= len(text) or text[j] != "{":
                continue
            body = text[j : matching_close(text, j, "{", "}")]
            defs.setdefault(m.group(2), []).append((rel, body, m.group(1) is not None))
    return defs


def classify_returns(exprs):
    """Split result expressions into handler calls, errno constants and the rest."""
    calls, errnos, other = [], [], []
    for expr in exprs:
        expr = expr.strip()
        if ERRNO_CONST_RE.fullmatch(expr):
            errnos.append(expr)
            continue
        call = next((c for c in CALL_RE.findall(expr) if c not in NOT_HANDLER_CALLS), None)
        if call is not None:
            calls.append(call)
        else:
            other.append(expr)
    return calls, errnos, other


def errno_text(errnos) -> str:
    return " / ".join(f"-{e[1:]}" for e in sorted(set(errnos)))


def errno_only_status(errnos) -> str:
    """Status of a syscall whose every path returns a fixed errno.

    Any -ENOSYS path means the real engine is missing: a cap gate that
    answers -EPERM in front of a -ENOSYS facade (ptrace) is unimplemented,
    not refused. Only an errno set without -ENOSYS is a deliberate refusal.
    """
    return "unimplemented" if "kENOSYS" in errnos else "refused"


def parse_linux_dispatch_arms(dispatcher_cpp: Path):
    """Return (number -> [kSys label], label -> [result expression]).

    Every `case kSysX:` arm in the dispatcher contributes the right-hand
    sides of its `rv = ...;` / `return ...;` statements. A label that appears
    in more than one arm (the socket family has an outer cap gate and an
    inner switch) accumulates the expressions of all of them.
    """
    text = strip_cpp_comments(dispatcher_cpp.read_text(encoding="utf-8"))
    label_numbers = {}
    for m in re.finditer(r"\b(kSys\w+)\s*=\s*(\d+)\s*,", text):
        label_numbers.setdefault(int(m.group(2)), []).append(m.group(1))

    arm_exprs = {}
    # Other switches over kSys labels (which calls restart after a signal) sit
    # before the dispatcher and return no syscall result.
    entry = text.index("void LinuxSyscallDispatch(")
    cases = [m for m in re.finditer(r"\bcase\s+(kSys\w+)\s*:", text) if m.start() > entry]
    pending = []
    for idx, m in enumerate(cases):
        pending.append(m.group(1))
        end = cases[idx + 1].start() if idx + 1 < len(cases) else len(text)
        segment = text[m.end() : end]
        if not segment.strip():
            continue  # stacked label: shares the next arm's body
        # Stop at the arm's own top-level `break;`, a `default:`, or the
        # switch's closing brace, whichever comes first.
        depth = 0
        cut = len(segment)
        for t in re.finditer(r"\{|\}|\bbreak\s*;|\bdefault\s*:", segment):
            tok = t.group(0)
            if tok == "{":
                depth += 1
            elif tok == "}":
                depth -= 1
                if depth < 0:
                    cut = t.start()
                    break
            elif depth == 0:
                cut = t.end() if tok.startswith("break") else t.start()
                break
        segment = segment[:cut]
        exprs = re.findall(r"\brv\s*=\s*([^;]+);", segment)
        exprs += re.findall(r"\breturn\s+([^;]+);", segment)
        for label in pending:
            arm_exprs.setdefault(label, []).extend(exprs)
        pending = []
    return label_numbers, arm_exprs


def classify_linux_row(nr, table_state, label_numbers, arm_exprs, bodies):
    """Return (status, owner, fallback) for one Linux syscall number.

    Status vocabulary:
      implemented   - the dispatcher reaches a handler or inline body that can
                      return something other than a fixed errno.
      refused       - every path returns a fixed errno and none is -ENOSYS
                      (e.g. -EPERM for privileged surfaces).
      unimplemented - every path returns a fixed errno and at least one is
                      -ENOSYS (no dispatcher case at all, a pure -ENOSYS
                      facade, or a cap gate in front of one).
    "Every path" is decided from the source text: a handler whose result is
    another function's return value counts as implemented, and so does one
    that can return -EINTR (pause()/rt_sigsuspend() only ever return that).
    """
    dispatcher = "kernel/subsystems/linux/syscall.cpp::DispatchSyscall"
    labels = [lbl for lbl in label_numbers.get(nr, []) if lbl in arm_exprs]
    if not labels:
        if table_state in ("implemented", "dispatched"):
            raise RuntimeError(f"linux nr {nr}: table says {table_state} but no dispatcher case found")
        return "unimplemented", f"{dispatcher} (no case; default rv = kENOSYS)", "-ENOSYS"

    exprs = [e for lbl in labels for e in arm_exprs[lbl]]
    calls, errnos, other = classify_returns(exprs)
    case_owner = f"{dispatcher} (case {labels[0]})"
    if calls:
        handler = calls[0]
        candidates = bodies.get(handler.split("::")[-1], [])
        non_static = [c for c in candidates if not c[2]]
        chosen = non_static or candidates
        files = {c[0] for c in chosen}
        if len(files) != 1:
            # Overloads in one TU are fine (their bodies are judged together);
            # same-named handlers in different TUs make the owner ambiguous.
            raise RuntimeError(
                f"linux nr {nr}: dispatcher calls {handler}; definitions found in {sorted(files) or 'no file'}"
            )
        rel = files.pop()
        body = "\n".join(c[1] for c in chosen)
        owner = f"{rel}::{handler.split('::')[-1]}"
        body_calls, body_errnos, body_other = classify_returns(re.findall(r"\breturn\b\s*([^;]*);", body))
        all_errnos = body_errnos + errnos
        # -EINTR is the normal result of a blocking call such as pause() or
        # rt_sigsuspend(), whose contract is to return only when interrupted.
        if (
            body_errnos
            and not body_calls
            and not body_other
            and len(calls) == 1
            and not other
            and "kEINTR" not in all_errnos
        ):
            if errno_only_status(all_errnos) == "unimplemented":
                return "unimplemented", owner, f"{errno_text(all_errnos)} (handler is a facade)"
            return "refused", owner, f"{errno_text(all_errnos)} (handler never succeeds)"
        return "implemented", owner, "none (handled in linux dispatcher)"
    if other:
        return "implemented", f"{case_owner}, inline", "none (handled in linux dispatcher)"
    if errnos:
        return errno_only_status(errnos), case_owner, errno_text(errnos)
    raise RuntimeError(f"linux nr {nr}: dispatcher case {labels[0]} sets no result")


def parse_nt_table(path: Path):
    text = path.read_text(encoding="utf-8")
    block_match = re.search(
        r"inline constexpr NtSyscallMapping kAllNtSyscalls\[\]\s*=\s*\{(.*?)\n\};",
        text,
        flags=re.S,
    )
    if not block_match:
        raise RuntimeError("kAllNtSyscalls block not found")
    block = block_match.group(1)
    row_re = re.compile(
        r'\{\s*"([^"]+)"\s*,\s*0x([0-9a-fA-F]+)\s*,\s*([^}]+)\},'
    )
    out = []
    for name, num_hex, mapping in row_re.findall(block):
        mapping = mapping.strip()
        nr = int(num_hex, 16)
        if "kSysNtNotImpl" in mapping:
            status = "unimplemented"
            owner = "kernel/subsystems/win32/thunks.cpp::NtStubCatchAll"
            fallback = "STATUS_NOT_IMPLEMENTED"
        else:
            m = re.search(r"::duetos::core::(SYS_[A-Z0-9_]+)", mapping)
            sys_name = m.group(1) if m else "(unknown)"
            status = "translated"
            owner = f"kernel/subsystems/win32/nt_syscall_table_generated.h::{sys_name}"
            fallback = f"routes to native {sys_name}"
        out.append(
            {
                "abi": "nt",
                "number": nr,
                "name": name,
                "status": status,
                "owner": owner,
                "fallback": fallback,
            }
        )
    out.sort(key=lambda r: r["number"])
    return out


def parse_translation_map(path: Path):
    text = path.read_text(encoding="utf-8")

    const_re = re.compile(r"\b(k(?:Sys|Native)[A-Za-z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*,")
    constants = {name: int(value, 0) for name, value in const_re.findall(text)}

    def parse_gapfill(function_name: str):
        start = text.find(f"Result {function_name}(arch::TrapFrame* frame)")
        if start < 0:
            return {}
        end = text.find("return r;", start)
        if end < 0:
            return {}
        body = text[start:end]

        lines = body.splitlines()
        mapping = {}
        pending = []
        current_target = ""
        current_handler = ""
        for line in lines:
            s = line.strip()
            m_case = re.match(r"case\s+(k[A-Za-z0-9_]+)\s*:", s)
            if m_case:
                pending.append(m_case.group(1))
                continue

            m_log = re.search(r'LogTranslation\("[^"]+",\s*nr,\s*"([^"]+)"\)', s)
            if m_log:
                current_target = m_log.group(1)
                continue

            m_assign = re.search(r"r\s*=\s*\{true,\s*([A-Za-z0-9_]+)\(frame\)\}\s*;", s)
            if m_assign:
                current_handler = m_assign.group(1)
                continue

            if s == "break;" and pending:
                for label in pending:
                    nr = constants.get(label)
                    if nr is None:
                        continue
                    mapping[nr] = {
                        "handler": current_handler or "(unknown)",
                        "behavior": current_target or "(no-log-target)",
                    }
                pending = []
                current_target = ""
                current_handler = ""
        return mapping

    return parse_gapfill("NativeGapFill")


def render_markdown(rows):
    out = []
    out.append("# Syscall ABI Coverage Matrix\n")
    out.append("_Auto-generated by `tools/build/gen-syscall-matrix.py`; do not edit by hand._\n")
    out.append("\n")
    out.append(
        "Status: `implemented` = reaches a handler that can return something other than a fixed errno; "
        "`refused` = every path returns a fixed errno and none is -ENOSYS; "
        "`unimplemented` = every path returns a fixed errno and at least one is -ENOSYS "
        "(a cap gate in front of a -ENOSYS facade included) / STATUS_NOT_IMPLEMENTED; "
        "`translated` = routed to another ABI's handler. Linux status and owner are derived from the "
        "`DispatchSyscall` arm and the handler body it reaches (a handler that returns another "
        "function's result counts as implemented).\n"
    )
    out.append("\n")
    out.append("| ABI | number | name | status | owner file/function | fallback behavior |")
    out.append("| --- | ---: | --- | --- | --- | --- |")
    for r in rows:
        out.append(
            f"| {r['abi']} | {r['number']} | `{r['name']}` | {r['status']} | `{r['owner']}` | {r['fallback']} |"
        )
    out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--syscall-h", type=Path, default=Path("kernel/syscall/syscall.h"))
    ap.add_argument(
        "--linux-table",
        type=Path,
        default=Path("kernel/subsystems/linux/linux_syscall_table_generated.h"),
    )
    ap.add_argument(
        "--linux-dispatcher",
        type=Path,
        default=Path("kernel/subsystems/linux/syscall.cpp"),
        help="Linux DispatchSyscall TU; every *.cpp beside it is scanned for handler bodies",
    )
    ap.add_argument(
        "--nt-table",
        type=Path,
        default=Path("kernel/subsystems/win32/nt_syscall_table_generated.h"),
    )
    ap.add_argument(
        "--translate-cpp",
        type=Path,
        default=Path("kernel/subsystems/translation/translate.cpp"),
    )
    ap.add_argument("--out-json", type=Path, required=True)
    ap.add_argument("--out-csv", type=Path, required=True)
    ap.add_argument("--out-md", type=Path, required=True)
    args = ap.parse_args()

    native_rows = parse_native_syscalls(args.syscall_h)
    linux_by_nr = parse_linux_table(args.linux_table)
    nt_rows = parse_nt_table(args.nt_table)
    native_gapfill = parse_translation_map(args.translate_cpp)

    repo_root = Path(__file__).resolve().parents[2]
    label_numbers, arm_exprs = parse_linux_dispatch_arms(args.linux_dispatcher)
    bodies = index_linux_function_bodies(args.linux_dispatcher.parent, repo_root)

    linux_rows = []
    for nr, entry in sorted(linux_by_nr.items()):
        # The generated table's HandlerState only says whether a Do<Name>
        # body lives in a syscall*.cpp peer; owner and status come from the
        # dispatcher arm and the handler body it actually reaches.
        status, owner, fallback = classify_linux_row(nr, entry["state"], label_numbers, arm_exprs, bodies)

        linux_rows.append(
            {
                "abi": "linux",
                "number": nr,
                "name": entry["name"],
                "status": status,
                "owner": owner,
                "fallback": fallback,
            }
        )

    # Native translator extension pseudo-syscalls (0x200+) are not part
    # of core SyscallNumber. Track them so ownership is explicit.
    native_translation_rows = []
    for nr, entry in sorted(native_gapfill.items()):
        native_translation_rows.append(
            {
                "abi": "native",
                "number": nr,
                "name": f"native_gapfill_{nr:#x}",
                "status": "translated",
                "owner": f"kernel/subsystems/translation/translate.cpp::{entry['handler']}",
                "fallback": entry["behavior"],
            }
        )

    rows = native_rows + native_translation_rows + linux_rows + nt_rows
    rows.sort(key=lambda r: (r["abi"], r["number"], r["name"]))

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_csv.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.parent.mkdir(parents=True, exist_ok=True)

    # newline="\n": the repo forces LF; a Windows host would otherwise write CRLF.
    args.out_json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8", newline="\n")

    with args.out_csv.open("w", encoding="utf-8", newline="") as f:
        # LF, not the csv module's default CRLF: the repo forces LF
        # (.gitattributes), so CRLF output would dirty every regeneration.
        writer = csv.DictWriter(
            f,
            fieldnames=["abi", "number", "name", "status", "owner", "fallback"],
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)

    args.out_md.write_text(render_markdown(rows), encoding="utf-8", newline="\n")

    print(f"wrote {args.out_json}")
    print(f"wrote {args.out_csv}")
    print(f"wrote {args.out_md}")
    print(f"rows: {len(rows)}")


if __name__ == "__main__":
    main()
