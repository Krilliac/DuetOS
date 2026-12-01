#!/usr/bin/env python3
"""Guard the SYS_VK_CALL (211) register contract across userland and kernel."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

REG_SLOTS = ("rdx", "r10", "r8", "r9")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def strip_c_comments(text: str) -> str:
    """Remove /* ... */ and // ... comments while preserving line count."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    quote = ""
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def extract_brace_block(text: str, open_brace_idx: int) -> str:
    depth = 0
    i = open_brace_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx : i + 1]
        i += 1
    raise AssertionError("unterminated brace block")


def split_call_args(text: str, open_paren_idx: int) -> tuple[list[str], int]:
    """Parse balanced arguments starting at '(' and return (args, end_idx)."""
    depth = 0
    in_str = False
    quote = ""
    args: list[str] = []
    cur: list[str] = []
    i = open_paren_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            quote = ch
            cur.append(ch)
            i += 1
            continue
        if ch == "(":
            depth += 1
            if depth > 1:
                cur.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                arg = "".join(cur).strip()
                if arg or args:
                    args.append(arg)
                return args, i + 1
            cur.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    raise AssertionError("unterminated call expression")


def parse_enum_values(text: str, header_re: str) -> dict[str, int]:
    m = re.search(header_re, text)
    require(m is not None, f"missing enum matching {header_re}")
    brace = text.find("{", m.start())
    body = extract_brace_block(strip_c_comments(text[brace:]), 0)
    entries: dict[str, int] = {}
    for em in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*,", body):
        name, val = em.group(1), int(em.group(2))
        require(name not in entries, f"duplicate enum entry {name}")
        entries[name] = val
    return entries


def check_trampolines(source_name: str, raw_text: str) -> None:
    text = strip_c_comments(raw_text)
    require("vk_syscall1" not in text, f"{source_name} must not define or call 1-arg vk_syscall1 (rsi trap)")
    expected = {
        2: ('"a"((long long)211)', '"D"(op)', '"S"(a1)', '"d"(a2)'),
        3: ('"a"((long long)211)', '"D"(op)', '"S"(a1)', '"d"(a2)', 'r10 __asm__("r10") = a3', '"r"(r10)'),
        4: (
            '"a"((long long)211)',
            '"D"(op)',
            '"S"(a1)',
            '"d"(a2)',
            'r10 __asm__("r10") = a3',
            'r8 __asm__("r8") = a4',
            '"r"(r10)',
            '"r"(r8)',
        ),
        5: (
            '"a"((long long)211)',
            '"D"(op)',
            '"S"(a1)',
            '"d"(a2)',
            'r10 __asm__("r10") = a3',
            'r8 __asm__("r8") = a4',
            'r9 __asm__("r9") = a5',
            '"r"(r10)',
            '"r"(r8)',
            '"r"(r9)',
        ),
    }
    for arity, tokens in expected.items():
        m = re.search(rf"static\b[^\n]*\bvk_syscall{arity}\s*\(", text)
        require(m is not None, f"{source_name} missing vk_syscall{arity}")
        brace = text.find("{", m.end())
        fn_body = extract_brace_block(text, brace)
        for tok in tokens:
            require(tok in fn_body, f"{source_name} vk_syscall{arity} missing asm mapping {tok}")


def parse_kernel_vk_ops(syscall_vk_cpp: str, kernel_ops: dict[str, int]) -> dict[int, set[str]]:
    # Guard against stale `rsi =` documentation inside syscall_vk.cpp.
    require(
        re.search(r"\brsi\s*=", syscall_vk_cpp) is None,
        "kernel/syscall/syscall_vk.cpp still contains a stale `rsi =` comment",
    )
    clean = strip_c_comments(syscall_vk_cpp)
    require("frame->rsi" not in clean, "DoVkCall must never read frame->rsi")

    handlers: dict[str, set[str]] = {}
    for hm in re.finditer(r"\bu64\s+(Op[A-Za-z0-9_]+)\s*\(\s*arch::TrapFrame\*\s*frame\s*\)", clean):
        fn_name = hm.group(1)
        brace = clean.find("{", hm.end())
        body = extract_brace_block(clean, brace)
        regs = set(re.findall(r"\bframe->(rdx|r10|r8|r9)\b", body))
        require(
            re.search(r"\bframe->rsi\b", body) is None,
            f"kernel handler {fn_name} unexpectedly reads frame->rsi",
        )
        handlers[fn_name] = regs

    dvk = re.search(r"\bvoid\s+DoVkCall\s*\(\s*arch::TrapFrame\*\s*frame\s*\)", clean)
    require(dvk is not None, "DoVkCall missing from syscall_vk.cpp")
    dvk_body = extract_brace_block(clean, clean.find("{", dvk.end()))

    op_regs: dict[int, set[str]] = {}
    for cm in re.finditer(
        r"\bcase\s+(kVkOp[A-Za-z0-9_]+)\s*:\s*frame->rax\s*=\s*(Op[A-Za-z0-9_]+)\s*\(\s*frame\s*\)\s*;",
        dvk_body,
    ):
        op_name, fn_name = cm.group(1), cm.group(2)
        require(op_name in kernel_ops, f"DoVkCall dispatches unknown {op_name}")
        require(fn_name in handlers, f"DoVkCall references missing handler {fn_name}")
        op_id = kernel_ops[op_name]
        require(op_id not in op_regs, f"duplicate DoVkCall case for op {op_id}")
        op_regs[op_id] = handlers[fn_name]

    require(len(op_regs) == len(kernel_ops), "DoVkCall dispatch switch does not cover all enum VkOp entries")
    return op_regs


def check_userland_calls(
    source_name: str,
    raw_text: str,
    enum_map: dict[str, int],
    op_regs: dict[int, set[str]],
    seen_ops: set[int],
) -> int:
    clean = strip_c_comments(raw_text)
    count = 0
    for m in re.finditer(r"\bvk_syscall([0-9]+)\s*\(", clean):
        # Skip the function definitions themselves (`vk_syscallN(long long op, ...`).
        prefix = clean[max(0, m.start() - 40) : m.start()]
        if "inline long long" in prefix:
            continue
        arity = int(m.group(1))
        require(arity in (2, 3, 4, 5), f"{source_name}: unexpected vk_syscall{arity} call")
        args, _ = split_call_args(clean, m.end() - 1)
        require(
            len(args) == arity + 1,
            f"{source_name}: vk_syscall{arity}({args}) expected {arity + 1} args, got {len(args)}",
        )
        op_sym = args[0]
        require(op_sym in enum_map, f"{source_name}: unknown op symbol {op_sym}")
        op_id = enum_map[op_sym]
        seen_ops.add(op_id)

        # a1 lands in rsi, which DoVkCall ignores — it MUST be literal 0.
        a1_norm = re.sub(r"^\(\s*long\s+long\s*\)\s*", "", args[1]).strip()
        require(a1_norm == "0", f"{source_name}: {op_sym} passes non-zero a1={args[1]!r} in ignored rsi slot")

        provided_slots = set(REG_SLOTS[: arity - 1])
        expected_slots = op_regs[op_id]
        missing = expected_slots - provided_slots
        require(
            not missing,
            f"{source_name}: {op_sym} (op {op_id}) missing register slots {sorted(missing)} "
            f"(provided={sorted(provided_slots)}, kernel_reads={sorted(expected_slots)})",
        )
        # Ensure we didn't over-shift a 0-padding arg into a register the kernel actually reads
        # or pass fewer real arguments than the kernel expects.
        for reg in expected_slots:
            slot_idx = REG_SLOTS.index(reg) + 2  # args[2]=rdx, args[3]=r10, args[4]=r8, args[5]=r9
            require(
                slot_idx < len(args) and args[slot_idx] != "",
                f"{source_name}: {op_sym} missing operand for {reg}",
            )
        count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    root = args.root.resolve()

    syscall_h = (root / "kernel/syscall/syscall.h").read_text(encoding="utf-8")
    syscall_vk = (root / "kernel/syscall/syscall_vk.cpp").read_text(encoding="utf-8")
    vulkan_1 = (root / "userland/libs/vulkan_1/vulkan_1.c").read_text(encoding="utf-8")
    dx_vk = (root / "userland/libs/dx_vk.h").read_text(encoding="utf-8")
    d3d11_smoke = (root / "userland/apps/d3d11_smoke/d3d11_smoke.c").read_text(encoding="utf-8")

    kernel_ops = parse_enum_values(syscall_h, r"enum\s+VkOp\s*:\s*u64")
    require(len(kernel_ops) >= 53, f"expected >=53 VkOp entries, saw {len(kernel_ops)}")
    require(
        sorted(kernel_ops.values()) == list(range(len(kernel_ops))),
        "VkOp enum values must remain contiguous 0..N",
    )

    # Check no stale `rsi =` comments remain inside enum VkOp.
    vkop_start = syscall_h.find("enum VkOp")
    vkop_block = extract_brace_block(syscall_h, syscall_h.find("{", vkop_start))
    require(
        re.search(r"\brsi\s*=", vkop_block) is None,
        "kernel/syscall/syscall.h enum VkOp still contains a stale `rsi =` comment",
    )

    kernel_stats = parse_enum_values(syscall_h, r"enum\s+VkStatsCounter\s*:\s*u64")
    vulkan_ops = parse_enum_values(vulkan_1, r"enum\s*\n\s*\{\s*\n\s*VkOp_CreateInstance")
    dx_ops = parse_enum_values(dx_vk, r"enum\s*\n\s*\{\s*\n\s*DxVkOp_CreateInstance")
    dx_stats = parse_enum_values(dx_vk, r"enum\s*\n\s*\{\s*\n\s*DxVkStat_TrianglesDrawn")

    for name, val in vulkan_ops.items():
        kname = "k" + name.replace("_", "")
        require(kname in kernel_ops, f"vulkan_1.c enum {name} has no matching {kname} in syscall.h")
        require(
            kernel_ops[kname] == val,
            f"vulkan_1.c {name}={val} disagrees with syscall.h {kname}={kernel_ops[kname]}",
        )
    for name, val in dx_ops.items():
        kname = "k" + name[2:].replace("_", "")
        require(kname in kernel_ops, f"dx_vk.h enum {name} has no matching {kname} in syscall.h")
        require(
            kernel_ops[kname] == val,
            f"dx_vk.h {name}={val} disagrees with syscall.h {kname}={kernel_ops[kname]}",
        )
    for name, val in dx_stats.items():
        kname = "kVkStats" + name.split("_", 1)[1]
        require(kname in kernel_stats, f"dx_vk.h stat {name} has no matching {kname} in syscall.h")
        require(
            kernel_stats[kname] == val,
            f"dx_vk.h {name}={val} disagrees with syscall.h {kname}={kernel_stats[kname]}",
        )

    op_regs = parse_kernel_vk_ops(syscall_vk, kernel_ops)
    check_trampolines("userland/libs/vulkan_1/vulkan_1.c", vulkan_1)
    check_trampolines("userland/libs/dx_vk.h", dx_vk)

    seen_ops: set[int] = set()
    vk_calls = check_userland_calls("userland/libs/vulkan_1/vulkan_1.c", vulkan_1, vulkan_ops, op_regs, seen_ops)
    dx_calls = check_userland_calls("userland/libs/dx_vk.h", dx_vk, dx_ops, op_regs, seen_ops)
    require(vk_calls >= 50, f"expected >=50 vk_syscall calls in vulkan_1.c, saw {vk_calls}")
    require(dx_calls >= 18, f"expected >=18 vk_syscall calls in dx_vk.h, saw {dx_calls}")
    require(
        len(seen_ops) == len(kernel_ops),
        f"uncovered VkOps across vulkan_1.c + dx_vk.h: {sorted(set(kernel_ops.values()) - seen_ops)}",
    )

    # Also verify d3d11_smoke's inline VkStat probe passes 0 in rsi and counter_id in rdx.
    vkstat_m = re.search(r"VkStat\s*\(.*?^}", d3d11_smoke, flags=re.DOTALL | re.MULTILINE)
    require(vkstat_m is not None, "d3d11_smoke.c VkStat missing")
    vkstat_text = strip_c_comments(vkstat_m.group(0))
    for tok in ('"a"((long long)211)', '"D"((long long)9)', '"S"((long long)0)', '"d"((long long)counter_id)'):
        require(tok in vkstat_text, f"d3d11_smoke VkStat asm mapping missing {tok}")

    print(
        f"[vulkan-vk-abi] PASS ({len(kernel_ops)} VkOps, {vk_calls} vulkan_1.c calls, "
        f"{dx_calls} dx_vk.h calls, all rdx/r10/r8/r9 aligned, rsi=0)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, OSError) as exc:
        print(f"[vulkan-vk-abi] FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
