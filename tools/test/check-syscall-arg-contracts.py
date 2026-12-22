#!/usr/bin/env python3
"""
check-syscall-arg-contracts.py — verify userland inline-asm syscall wrappers
and multiplexed sub-op register contracts against kernel TrapFrame consumers.

WHAT
    Closes the "right syscall number, wrong argument register" gap left open
    by check-syscall-numbers.py (Roadmap: Syscall argument-contract checker):

    1. Inline-asm `int $0x80` register & operand invariants across userland/libs:
       - FIXED_REG_ALIAS: a fixed-register input ("a"/"D"/"S"/"d"/"b"/"c") is
         also referenced via `%N` / `%[sym]` in the asm template (the classic
         off-by-one from forgetting `"=a"(rv)` is `%0`, moving `rdx` into `r10`).
       - DROPPED_R_INPUT: a general-register input ("r"/"rm"/"ri"/"g") is
         neither a `register ... asm("<reg>")` pinned variable nor referenced
         in the asm template, silently dropping the argument.
       - INVALID_64BIT_CONSTRAINT / BAD_PINNED_REG: 64-bit `int $0x80` sites
         using `"b"` (`rbx`) or `"c"` (`rcx`) or pinning non-ABI registers
         (x86_64 DuetOS `int $0x80` reads only rax/rdi/rsi/rdx/r10/r8/r9).
       - MISSING_CLOBBER: asm template writes `%%r10`/`%%r8`/`%%r9` without
         declaring that register in the clobber list (or output operands).

    2. Trampoline wrapper parameter integrity:
       - DROPPED_WRAPPER_PARAM: a `static` `int $0x80` helper discards one of
         its parameters (`(void)a5;` or unreferenced) instead of binding it to
         the corresponding syscall register slot.

    3. Multiplexed sub-op register contracts against kernel C++ handlers:
       - VK_SUBOP_REG_MISMATCH: parses `enum VkOp` (`syscall.h`) + `DoVkCall`
         handlers (`syscall_vk.cpp`) and verifies every `vk_syscall1..5` call
         supplies every `frame->{rsi,rdx,r10,r8,r9}` slot read by the kernel
         and never strands a live payload in an unread `rsi` slot.
       - SOCK_SUBOP_REG_MISMATCH: parses `kSockOp*` (`syscall.h`) +
         `case SYS_SOCKET_OP:` (`syscall.cpp`) and verifies every socket
         trampoline call (`iphlp_sock_op`, `ws2_op`, `wininet_op`, `ws2op*`)
         binds every `frame->{rsi,rdx,r10,r8,r9}` slot inspected by the kernel.

    4. Path-taking SYS_FILE_* calls through the i386 `duet_syscallN` trampolines:
       - SHORT_FILE_SYSCALL: fewer arguments than the kernel reads (it needs the
         path length next to every path, and the out-buffer + capacity for the
         attribute query), so the handler sees register garbage and fails.

USAGE
    python3 tools/test/check-syscall-arg-contracts.py [--root <repo>]
              [--ratchet] [--baseline] [--json]

    Exit 0 clean (or within per-file BASELINE under --ratchet),
    1 on violation, 2 on missing inputs or vacuous scan.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys

X64_SYSCALL_REGS = ("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9")
I386_SYSCALL_REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")
PAYLOAD_SLOTS = ("rsi", "rdx", "r10", "r8", "r9")

# Per-file ratchet ceiling. All 31 pre-existing findings in
# userland/libs/{ntdll,user32,ws2_32_32} have been resolved, so every file has
# an implicit ceiling of 0 under both strict mode and --ratchet.
BASELINE: dict[str, int] = {}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    code: str
    message: str


@dataclass
class AuditResult:
    asm_sites_checked: int
    wrappers_checked: int
    vk_calls_checked: int
    sock_calls_checked: int
    findings: list[Finding]


def strip_comments_keep_lines(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    state = "code"
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line_comment"
                out.append("  ")
                i += 2
                continue
            if c == "/" and nxt == "*":
                state = "block_comment"
                out.append("  ")
                i += 2
                continue
            if c in ('"', "'"):
                state = c
                out.append(c)
                i += 1
                continue
            out.append(c)
            i += 1
        elif state == "line_comment":
            out.append("\n" if c == "\n" else " ")
            if c == "\n":
                state = "code"
            i += 1
        elif state == "block_comment":
            if c == "*" and nxt == "/":
                state = "code"
                out.append("  ")
                i += 2
            else:
                out.append("\n" if c == "\n" else " ")
                i += 1
        else:
            if c == "\\" and i + 1 < n:
                out.append(c)
                out.append(nxt)
                i += 2
                continue
            if c == state:
                state = "code"
            out.append(c)
            i += 1
    return "".join(out)


def split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str: str | None = None
    i = 0
    while i < len(text):
        c = text[i]
        if in_str is not None:
            cur.append(c)
            if c == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if c == in_str:
                in_str = None
            i += 1
            continue
        if c in ('"', "'"):
            in_str = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth = max(0, depth - 1)
            cur.append(c)
        elif depth == 0 and text.startswith(sep, i):
            parts.append("".join(cur))
            cur = []
            i += len(sep)
            continue
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def find_balanced_end(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    in_str: str | None = None
    i = open_pos
    while i < len(text):
        c = text[i]
        if in_str is not None:
            if c == "\\" and i + 1 < len(text):
                i += 2
                continue
            if c == in_str:
                in_str = None
            i += 1
            continue
        if c in ('"', "'"):
            in_str = c
        elif c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def parse_operands(section: str) -> list[dict[str, str | None]]:
    section = section.strip()
    if not section:
        return []
    ops: list[dict[str, str | None]] = []
    for raw_item in split_top_level(section, ","):
        item = raw_item.strip()
        if not item:
            continue
        m = re.match(r'^(?:\[\s*(\w+)\s*\]\s*)?((?:"[^"]*"\s*)+)\(\s*(.*)\s*\)$', item, re.DOTALL)
        if not m:
            ops.append({"sym": None, "constraint": "?", "expr": item})
            continue
        sym = m.group(1)
        constr = "".join(re.findall(r'"([^"]*)"', m.group(2)))
        ops.append({"sym": sym, "constraint": constr, "expr": m.group(3).strip()})
    return ops


def extract_string_literals(section: str) -> str:
    return "\n".join(re.findall(r'"((?:\\.|[^"\\])*)"', section))


# Syscalls whose handlers read a path length (and more) after the path.
FILE_SYSCALL_ARITY = {
    "SYS_FILE_OPEN": 2,
    "SYS_FILE_CREATE": 4,
    "SYS_FILE_UNLINK": 2,
    "SYS_FILE_RENAME": 4,
    "SYS_FILE_QUERY_ATTRIBUTES": 4,
}
FILE_SYSCALL_NUMBERS = {
    "20": "SYS_FILE_OPEN",
    "44": "SYS_FILE_CREATE",
    "143": "SYS_FILE_UNLINK",
    "144": "SYS_FILE_RENAME",
    "151": "SYS_FILE_QUERY_ATTRIBUTES",
}
_FILE_CALL = re.compile(r"\bduet_syscall([0-6])\s*\(\s*(\d+|SYS_FILE_[A-Z_]+)\b")


def scan_file_syscall_arity(rel: str, clean: str, findings: list[Finding]) -> None:
    for m in _FILE_CALL.finditer(clean):
        supplied = int(m.group(1))
        name = FILE_SYSCALL_NUMBERS.get(m.group(2), m.group(2))
        needed = FILE_SYSCALL_ARITY.get(name)
        if needed is not None and supplied < needed:
            line_no = clean.count("\n", 0, m.start()) + 1
            findings.append(
                Finding(rel, line_no, "SHORT_FILE_SYSCALL", f"{name} needs {needed} argument(s), call passes {supplied}")
            )


_INT80_INSN = re.compile(r"\bint\s*\$0x80\b")
_REG_VAR_DECL = re.compile(
    r'\bregister\b[^;{}]*?\b(\w+)\s*(?:__asm__|asm)\s*\(\s*"([^"]+)"\s*\)',
    re.DOTALL,
)
_ASM_HEAD = re.compile(r"\b(?:__asm__|asm)\b\s*(?:__volatile__|volatile)?\s*\(")
_CTRL_FLOW = re.compile(r"\b(?:if|switch|for|while|do)\s*\(")


def is_zero_literal(expr: str) -> bool:
    e = expr.strip()
    while e.startswith("(") and find_balanced_end(e, 0, "(", ")") == len(e) - 1:
        e = e[1:-1].strip()
    e = re.sub(r"^\(\s*[A-Za-z_][\w\s\*]*\)\s*", "", e).strip()
    return e in ("0", "0L", "0LL", "0U", "0UL", "0ULL", "NULL")


def is_32bit_tu(rel: str) -> bool:
    if rel.endswith("duet32_syscall.h"):
        return True
    return any(seg.endswith("_32") and seg != "ws2_32" for seg in rel.split("/"))


def scan_asm_and_wrappers(rel: str, clean: str, findings: list[Finding]) -> tuple[int, int, dict[str, set[str]]]:
    """Check inline-asm blocks and pure trampoline wrappers in one TU.
    Returns (asm_count, wrapper_count, {wrapper_fn_name: bound_payload_slots})."""
    is_32 = is_32bit_tu(rel)
    asm_count = 0
    wrapper_count = 0
    wrapper_slots: dict[str, set[str]] = {}

    for m in _ASM_HEAD.finditer(clean):
        open_p = m.end() - 1
        close_p = find_balanced_end(clean, open_p, "(", ")")
        if close_p < 0:
            continue
        sections = split_top_level(clean[open_p + 1 : close_p], ":")
        tmpl = extract_string_literals(sections[0])
        if "0x80" not in tmpl:
            continue
        asm_count += 1
        line_no = clean.count("\n", 0, m.start()) + 1

        fn_brace = clean.rfind("{", 0, m.start())
        ctx = clean[max(0, fn_brace) : m.start()]
        pinned_vars = {rm.group(1): rm.group(2).lstrip("%") for rm in _REG_VAR_DECL.finditer(ctx)}

        outs = parse_operands(sections[1]) if len(sections) > 1 else []
        ins = parse_operands(sections[2]) if len(sections) > 2 else []
        clobbers = {c.lstrip("%") for c in re.findall(r'"([^"]+)"', sections[3])} if len(sections) > 3 else set()
        out_syms = {op["sym"] for op in outs if op["sym"]}

        tmpl_no_lit = tmpl.replace("%%", "\x00")
        pos_refs = {int(x) for x in re.findall(r"%(\d+)", tmpl_no_lit)}
        sym_refs = set(re.findall(r"%\[(\w+)\]", tmpl_no_lit))

        for reg in ("r10", "r8", "r9"):
            if re.search(rf",\s*%%{reg}d?\b", tmpl) and reg not in clobbers and reg not in out_syms:
                findings.append(Finding(rel, line_no, "MISSING_CLOBBER", f"writes %%{reg} without '{reg}' in clobbers"))

        for idx_in, op in enumerate(ins):
            op_idx = len(outs) + idx_in
            cstr = op["constraint"] or ""
            expr = op["expr"] or ""
            sym = op["sym"]
            referenced = (op_idx in pos_refs) or (sym is not None and sym in sym_refs)

            if cstr in ("a", "D", "S", "d", "b", "c") and referenced:
                findings.append(
                    Finding(
                        rel,
                        line_no,
                        "FIXED_REG_ALIAS",
                        f"operand %{op_idx} ('{cstr}'({expr})) is fixed-register yet referenced in asm template",
                    )
                )

            if cstr in ("r", "rm", "ri", "g"):
                ident_m = re.match(r"^([A-Za-z_]\w*)$", expr)
                ident = ident_m.group(1) if ident_m else None
                if ident in pinned_vars:
                    preg = pinned_vars[ident]
                    legal = I386_SYSCALL_REGS if is_32 else X64_SYSCALL_REGS
                    if preg not in legal:
                        findings.append(
                            Finding(rel, line_no, "BAD_PINNED_REG", f"pinned var '{ident}' names non-ABI reg '{preg}'")
                        )
                elif not referenced:
                    findings.append(
                        Finding(
                            rel,
                            line_no,
                            "DROPPED_R_INPUT",
                            f"operand %{op_idx} ('{cstr}'({expr})) is neither register-pinned nor referenced in asm",
                        )
                    )

            if not is_32 and any(ch in cstr for ch in ("b", "c")):
                findings.append(
                    Finding(
                        rel,
                        line_no,
                        "INVALID_64BIT_CONSTRAINT",
                        f"operand %{op_idx} uses '{cstr}'({expr}) on x86_64 int $0x80 (rbx/rcx are not 64-bit arg slots)",
                    )
                )

    # Pure trampoline helper check: static ... name(params) { ... int $0x80 ... }
    # The body must contain an `int $0x80` instruction, not merely the
    # substring "0x80": a constant such as 0x8000u (MEM_RELEASE) in an
    # ordinary helper is not a syscall trampoline.
    fn_pat = re.compile(r"\bstatic\b[^;{()]*?\b([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{")
    for fm in fn_pat.finditer(clean):
        fn_name = fm.group(1)
        param_str = fm.group(2).strip()
        open_b = fm.end() - 1
        close_b = find_balanced_end(clean, open_b, "{", "}")
        if close_b < 0:
            continue
        body = clean[open_b + 1 : close_b]
        if not _INT80_INSN.search(body) or _CTRL_FLOW.search(body):
            continue
        wrapper_count += 1
        fn_line = clean.count("\n", 0, fm.start()) + 1
        params: list[str] = []
        if param_str and param_str != "void":
            for p_item in split_top_level(param_str, ","):
                pm = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p_item.strip())
                if pm:
                    params.append(pm.group(1))
        # Strip `(void)param;` statements before checking whether each parameter reaches asm/locals
        body_no_void = re.sub(r"\(\s*void\s*\)\s*[A-Za-z_]\w*\s*;", "", body)
        for pname in params:
            if not re.search(rf"\b{re.escape(pname)}\b", body_no_void):
                findings.append(
                    Finding(
                        rel,
                        fn_line,
                        "DROPPED_WRAPPER_PARAM",
                        f"syscall trampoline '{fn_name}' discards parameter '{pname}' instead of binding a register slot",
                    )
                )

        # Record which kernel payload slots (rsi..r9) this trampoline binds for sub-op checks
        slots: set[str] = set()
        if is_32:
            c_map = {'"c"': "rsi", '"d"': "rdx", '"S"': "r10", '"D"': "r8"}
            for k, slot in c_map.items():
                if k in body:
                    slots.add(slot)
            if "%%ebp" in body:
                slots.add("r9")
        else:
            if '"S"' in body:
                slots.add("rsi")
            if '"d"' in body:
                slots.add("rdx")
            for slot in ("r10", "r8", "r9"):
                if f'"{slot}"' in body or f"%%{slot}" in body:
                    slots.add(slot)
        wrapper_slots[fn_name] = slots

    return asm_count, wrapper_count, wrapper_slots


def parse_vk_kernel_contracts(syscall_h: str, syscall_vk: str) -> dict[int, tuple[str, set[str]]]:
    vk_enum_m = re.search(r"enum\s+VkOp\s*:\s*\w+\s*\{(.*?)\};", syscall_h, re.DOTALL)
    if not vk_enum_m:
        return {}
    vk_ops = {m.group(1): int(m.group(2)) for m in re.finditer(r"\b(kVkOp\w+)\s*=\s*(\d+)", vk_enum_m.group(1))}
    case_map = {
        m.group(1): m.group(2)
        for m in re.finditer(r"case\s+(kVkOp\w+)\s*:\s*frame->rax\s*=\s*(Op\w+)\(frame\)", syscall_vk)
    }
    fn_regs: dict[str, set[str]] = {}
    for m in re.finditer(r"u64\s+(Op\w+)\s*\(\s*arch::TrapFrame\*\s*(\w*)\s*\)\s*\{", syscall_vk):
        fn_name, param = m.group(1), m.group(2)
        end_b = find_balanced_end(syscall_vk, m.end() - 1, "{", "}")
        body = syscall_vk[m.end() - 1 : end_b + 1] if end_b >= 0 else ""
        regs = {r for r in PAYLOAD_SLOTS if param and re.search(rf"\b{re.escape(param)}->{r}\b", body)}
        fn_regs[fn_name] = regs
    return {num: (kname, fn_regs.get(case_map.get(kname, ""), set())) for kname, num in vk_ops.items()}


def parse_sock_kernel_contracts(syscall_h: str, syscall_cpp: str) -> dict[int, tuple[str, set[str], bool]]:
    """Return {op_num: (kSockOpName, unconditional_regs, r9_when_r8_nonzero)}."""
    sock_ops = {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"\binline\s+constexpr\s+u64\s+(kSockOp\w+)\s*=\s*(\d+)\s*;", syscall_h)
    }
    m_sock = re.search(r"case\s+SYS_SOCKET_OP\s*:\s*\{", syscall_cpp)
    if not m_sock or not sock_ops:
        return {}
    end_sock = find_balanced_end(syscall_cpp, m_sock.end() - 1, "{", "}")
    block = syscall_cpp[m_sock.end() - 1 : end_sock + 1] if end_sock >= 0 else ""

    case_matches = list(re.finditer(r"\bcase\s+(kSockOp\w+)\s*:", block))
    contracts: dict[int, tuple[str, set[str], bool]] = {}
    for idx, cm in enumerate(case_matches):
        kname = cm.group(1)
        if kname not in sock_ops:
            continue
        seg_end = case_matches[idx + 1].start() if idx + 1 < len(case_matches) else len(block)
        seg = block[cm.end() : seg_end]
        regs = {r for r in PAYLOAD_SLOTS if re.search(rf"\bframe->{r}\b", seg)}
        r9_cond = False
        if "r9" in regs and (
            re.search(r"if\s*\(\s*frame->r8\s*!=\s*0\s*\)", seg)
            or re.search(r"write_sa\s*\(\s*frame->r8\s*,\s*frame->r9\b", seg)
        ):
            regs.discard("r9")
            r9_cond = True
        contracts[sock_ops[kname]] = (kname, regs, r9_cond)
    return contracts


def collect_local_int_constants(clean: str) -> dict[str, int]:
    consts: dict[str, int] = {}
    for m in re.finditer(r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+\(?(\d+)\)?\b", clean, re.MULTILINE):
        consts[m.group(1)] = int(m.group(2))
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*(\d+)\b", clean):
        consts.setdefault(m.group(1), int(m.group(2)))
    return consts


def scan_subop_calls(
    rel: str,
    clean: str,
    wrapper_slots: dict[str, set[str]],
    vk_contracts: dict[int, tuple[str, set[str]]],
    sock_contracts: dict[int, tuple[str, set[str], bool]],
    findings: list[Finding],
) -> tuple[int, int]:
    consts = collect_local_int_constants(clean)
    vk_checked = 0
    sock_checked = 0

    for m in re.finditer(r"\b(vk_syscall[1-5]|iphlp_sock_op|ws2_op|wininet_op|ws2op[1-6])\s*\(", clean):
        fn = m.group(1)
        open_p = m.end() - 1
        close_p = find_balanced_end(clean, open_p, "(", ")")
        if close_p < 0:
            continue
        # Skip the function definition header `static ... fn(...) {`
        after = clean[close_p + 1 :].lstrip()
        if after.startswith("{"):
            continue
        args = [a.strip() for a in split_top_level(clean[open_p + 1 : close_p], ",") if a.strip()]
        if not args:
            continue
        op_tok = args[0]
        op_num = int(op_tok) if op_tok.isdigit() else consts.get(op_tok)
        if op_num is None:
            continue
        line_no = clean.count("\n", 0, m.start()) + 1
        bound = wrapper_slots.get(fn)
        if bound is None:
            if fn.startswith("vk_syscall"):
                bound = set(PAYLOAD_SLOTS[: int(fn[-1])])
            else:
                continue

        if fn.startswith("vk_syscall"):
            if op_num not in vk_contracts:
                continue
            vk_checked += 1
            kname, req_regs = vk_contracts[op_num]
            missing = sorted(req_regs - bound, key=PAYLOAD_SLOTS.index)
            a1_expr = args[1] if len(args) > 1 else ""
            rsi_stranded = ("rsi" not in req_regs) and bool(a1_expr) and not is_zero_literal(a1_expr)
            if missing or rsi_stranded:
                detail = []
                if missing:
                    detail.append(f"missing kernel-read slot(s) {missing}")
                if rsi_stranded:
                    detail.append(f"passes non-zero '{a1_expr}' in unread rsi slot")
                findings.append(
                    Finding(rel, line_no, "VK_SUBOP_REG_MISMATCH", f"{fn}({op_tok} -> {kname}): " + "; ".join(detail))
                )
        else:
            if op_num not in sock_contracts:
                continue
            sock_checked += 1
            kname, req_regs, r9_cond = sock_contracts[op_num]
            needed = set(req_regs)
            # args[1..] correspond to rsi, rdx, r10, r8, r9 in order
            r8_arg = args[4] if len(args) > 4 else ""
            if r9_cond and r8_arg and not is_zero_literal(r8_arg):
                needed.add("r9")
            missing = sorted(needed - bound, key=PAYLOAD_SLOTS.index)
            if missing:
                findings.append(
                    Finding(
                        rel,
                        line_no,
                        "SOCK_SUBOP_REG_MISMATCH",
                        f"{fn}({op_tok} -> {kname}): wrapper binds {sorted(bound, key=PAYLOAD_SLOTS.index)} "
                        f"but kernel reads {sorted(needed, key=PAYLOAD_SLOTS.index)} (missing {missing})",
                    )
                )

    return vk_checked, sock_checked


def audit_repo(root: Path) -> AuditResult:
    syscall_h_p = root / "kernel/syscall/syscall.h"
    syscall_vk_p = root / "kernel/syscall/syscall_vk.cpp"
    syscall_cpp_p = root / "kernel/syscall/syscall.cpp"
    libs_root = root / "userland/libs"
    for req in (syscall_h_p, syscall_vk_p, syscall_cpp_p, libs_root):
        if not req.exists():
            raise FileNotFoundError(f"missing required path: {req}")

    syscall_h = syscall_h_p.read_text(encoding="utf-8", errors="replace")
    syscall_vk = strip_comments_keep_lines(syscall_vk_p.read_text(encoding="utf-8", errors="replace"))
    syscall_cpp = strip_comments_keep_lines(syscall_cpp_p.read_text(encoding="utf-8", errors="replace"))

    vk_contracts = parse_vk_kernel_contracts(syscall_h, syscall_vk)
    sock_contracts = parse_sock_kernel_contracts(syscall_h, syscall_cpp)
    if not vk_contracts or not sock_contracts:
        raise RuntimeError("failed to parse kernel VkOp or SocketOp register contracts")

    findings: list[Finding] = []
    asm_total = 0
    wrap_total = 0
    vk_total = 0
    sock_total = 0

    all_wrappers: dict[str, set[str]] = {}
    cleaned_files: list[tuple[str, str, dict[str, set[str]]]] = []
    for p in sorted(libs_root.rglob("*")):
        if p.suffix not in (".c", ".h"):
            continue
        rel = p.relative_to(root).as_posix()
        clean = strip_comments_keep_lines(p.read_text(encoding="utf-8", errors="replace"))
        a_n, w_n, w_slots = scan_asm_and_wrappers(rel, clean, findings)
        asm_total += a_n
        wrap_total += w_n
        if rel.endswith(".h"):
            all_wrappers.update(w_slots)
        cleaned_files.append((rel, clean, w_slots))
        scan_file_syscall_arity(rel, clean, findings)

    for rel, clean, local_slots in cleaned_files:
        merged_slots = dict(all_wrappers)
        merged_slots.update(local_slots)
        vk_n, sock_n = scan_subop_calls(rel, clean, merged_slots, vk_contracts, sock_contracts, findings)
        vk_total += vk_n
        sock_total += sock_n

    findings.sort(key=lambda f: (f.file, f.line, f.code))
    return AuditResult(asm_total, wrap_total, vk_total, sock_total, findings)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--ratchet", action="store_true", help="gate on per-file BASELINE ceiling instead of zero")
    ap.add_argument("--baseline", action="store_true", help="emit BASELINE dict for current findings")
    ap.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = ap.parse_args()

    try:
        res = audit_repo(args.root.resolve())
    except (OSError, RuntimeError) as exc:
        print(f"check-syscall-arg-contracts: {exc}", file=sys.stderr)
        return 2

    if res.asm_sites_checked == 0:
        print("check-syscall-arg-contracts: scanned 0 asm sites — refusing vacuous pass", file=sys.stderr)
        return 2

    by_file: dict[str, int] = {}
    for f in res.findings:
        by_file[f.file] = by_file.get(f.file, 0) + 1

    if args.baseline:
        print("BASELINE: dict[str, int] = {")
        for k, v in sorted(by_file.items()):
            print(f'    "{k}": {v},')
        print("}")
        return 0

    if args.json:
        print(json.dumps([f.__dict__ for f in res.findings], indent=2))
    else:
        for f in res.findings:
            print(f"{f.code} {f.file}:{f.line}: {f.message}")

    exceeded: list[str] = []
    if args.ratchet:
        for rel, count in sorted(by_file.items()):
            cap = BASELINE.get(rel, 0)
            if count > cap:
                exceeded.append(f"{rel} ({count} > ceiling {cap})")
        if not args.json:
            status = "RATCHET-FAIL" if exceeded else "RATCHET-OK"
            print(
                f"check-syscall-arg-contracts [{status}]: {res.asm_sites_checked} asm site(s), "
                f"{res.wrappers_checked} trampoline(s), {res.vk_calls_checked} VkOp call(s), "
                f"{res.sock_calls_checked} SockOp call(s), {len(res.findings)} finding(s) "
                f"(ceiling {sum(BASELINE.values())}; exceeded: {exceeded or 'none'})"
            )
        return 1 if exceeded else 0

    if not args.json:
        print(
            f"check-syscall-arg-contracts: {res.asm_sites_checked} asm site(s), "
            f"{res.wrappers_checked} trampoline(s), {res.vk_calls_checked} VkOp call(s), "
            f"{res.sock_calls_checked} SockOp call(s), {len(res.findings)} error(s)"
        )
    return 1 if res.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
