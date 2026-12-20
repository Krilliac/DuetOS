#!/usr/bin/env python3
"""Contract: Win32 DLLs and native userland never execute `syscall` / `sysenter`.

WHY
    MSR_LSTAR holds `linux_syscall_entry` on every CPU and is never
    retargeted, so the SYSCALL instruction is the Linux-ABI gate.
    LinuxSyscallDispatch asks `arch::SyscallInstrAbiPermitted` first and
    answers -ENOSYS to every process whose abi_flavor is not kAbiLinux
    (wiki/reference/Design-Decisions.md "SYSCALL is a Linux-ABI-only gate").
    Native DuetOS code and the Win32 DLLs must enter the kernel through the
    DPL3 `int $0x80` gate.

    Before the gate, a native-numbered `syscall` silently ran a Linux
    handler (x64 user32.dll's SYS_GDI_SET_CURSOR = 174 hit Linux create_module,
    SYS_GDI_CREATE_CURSOR = 175 hit init_module). With the gate it returns
    -ENOSYS, so LoadIcon from .rsrc, SetCursor and DuetOsCreateCursor broke
    quietly. Nothing guarded the invariant; this test does.

    Scanned: every C/C++ asm template and every assembly file under
    userland/libs (the Win32 DLLs), userland/libc, userland/native-apps and
    userland/shell (native ABI). Not scanned: userland/apps, whose Linux
    ELF smokes may use `syscall` legitimately.

    Forbidden: the `syscall` and `sysenter` mnemonics and their raw
    encodings (`.byte 0x0f, 0x05` / `.byte 0x0f, 0x34`). Comments and
    ordinary string literals (log text, identifiers such as
    `syscall_entry`) are ignored.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SCAN_ROOTS = (
    "userland/libs",
    "userland/libc",
    "userland/native-apps",
    "userland/shell",
)

C_SUFFIXES = {".c", ".cc", ".cpp", ".h", ".hpp", ".inc"}
ASM_SUFFIXES = {".S", ".s", ".asm"}

FORBIDDEN_MNEMONICS = {"syscall", "sysenter"}
# Second opcode byte after 0x0F: 0x05 = SYSCALL, 0x34 = SYSENTER.
FORBIDDEN_SECOND_BYTES = {0x05: "syscall", 0x34: "sysenter"}

ASM_KEYWORD_RE = re.compile(r"\b(?:__asm__|__asm|asm)\b")
ASM_QUALIFIER_RE = re.compile(r"\s*(?:volatile|__volatile__|__volatile|goto|inline)\b")
LABEL_RE = re.compile(r"^[A-Za-z_.$][\w.$]*:\s*")
NUMERIC_LABEL_RE = re.compile(r"^\d+:\s*")


def strip_c_comments(text: str) -> str:
    """Drop // and /* */ comments; keep string and char literals intact.

    Comments become a single space (newlines inside block comments are kept)
    so a comment that mentions `syscall` can never reach the asm parser.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = text.find("\n", i)
            i = n if end < 0 else end
            out.append(" ")
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            body = text[i : (n if end < 0 else end + 2)]
            out.append(" " + "\n" * body.count("\n"))
            i = n if end < 0 else end + 2
            continue
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch:
                if text[j] == "\\":
                    j += 1
                elif text[j] == "\n":
                    break
                j += 1
            out.append(text[i : j + 1])
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_string_literal(text: str, i: int) -> tuple[str, int] | None:
    """Parse one "..." literal at text[i]; return (raw body, index after)."""
    if i >= len(text) or text[i] != '"':
        return None
    j = i + 1
    while j < len(text) and text[j] != '"':
        if text[j] == "\\":
            j += 1
        j += 1
    return text[i + 1 : j], j + 1


def asm_templates(c_text: str) -> list[tuple[int, str]]:
    """Return (line, template) for every asm statement in comment-free C."""
    found: list[tuple[int, str]] = []
    for m in ASM_KEYWORD_RE.finditer(c_text):
        i = m.end()
        while True:
            q = ASM_QUALIFIER_RE.match(c_text, i)
            if not q:
                break
            i = q.end()
        while i < len(c_text) and c_text[i].isspace():
            i += 1
        if i >= len(c_text) or c_text[i] != "(":
            continue
        i += 1
        parts: list[str] = []
        while True:
            while i < len(c_text) and c_text[i].isspace():
                i += 1
            lit = read_string_literal(c_text, i)
            if lit is None:
                break
            parts.append(lit[0])
            i = lit[1]
        if parts:
            line = c_text.count("\n", 0, m.start()) + 1
            found.append((line, "".join(parts)))
    return found


def template_statements(template: str) -> list[str]:
    """Split a C asm template (escapes still raw) into statements."""
    text = template.replace("\\n", "\n").replace("\\t", " ").replace("\\r", "\n")
    return [s for chunk in text.split("\n") for s in chunk.split(";")]


def strip_asm_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    # GAS x86: '#' starts a comment; preprocessor lines start with it too.
    return re.sub(r"#[^\n]*", "", text)


def parse_byte_values(args: str) -> list[int] | None:
    values: list[int] = []
    for item in args.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            values.append(int(item, 0))
        except ValueError:
            return None
    return values


def forbidden_in_statement(stmt: str) -> str | None:
    """Return the forbidden instruction a single statement encodes, if any."""
    s = stmt.strip()
    while True:
        m = LABEL_RE.match(s) or NUMERIC_LABEL_RE.match(s)
        if not m:
            break
        s = s[m.end() :]
    if not s:
        return None
    words = s.split(None, 1)
    mnemonic = words[0].lower()
    # Prefixes such as `rep` or `lock` never precede these, but a bare
    # mnemonic with a size suffix (`syscallq`) is not valid GAS either.
    if mnemonic in FORBIDDEN_MNEMONICS:
        return mnemonic
    if mnemonic == ".byte" and len(words) == 2:
        values = parse_byte_values(words[1])
        if values:
            for a, b in zip(values, values[1:]):
                if a == 0x0F and b in FORBIDDEN_SECOND_BYTES:
                    return FORBIDDEN_SECOND_BYTES[b] + " (raw .byte encoding)"
    return None


def scan_c_text(text: str) -> tuple[list[tuple[int, str]], int]:
    """Return (violations as (line, instr), asm statements seen)."""
    hits: list[tuple[int, str]] = []
    templates = asm_templates(strip_c_comments(text))
    for line, template in templates:
        for stmt in template_statements(template):
            bad = forbidden_in_statement(stmt)
            if bad:
                hits.append((line, bad))
    return hits, len(templates)


def scan_asm_text(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(strip_asm_comments(text).splitlines(), start=1):
        for stmt in line.split(";"):
            bad = forbidden_in_statement(stmt)
            if bad:
                hits.append((lineno, bad))
    return hits


def scan_tree() -> tuple[list[str], int, dict[str, int]]:
    """Scan every source under SCAN_ROOTS.

    Returns (violations, files scanned, asm-statement count per file)."""
    violations: list[str] = []
    files = 0
    asm_counts: dict[str, int] = {}
    for root in SCAN_ROOTS:
        base = ROOT / root
        if not base.is_dir():
            violations.append(f"{root}: scan root missing")
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(ROOT).as_posix()
            if path.suffix in C_SUFFIXES:
                text = path.read_text(encoding="utf-8", errors="replace")
                hits, n_asm = scan_c_text(text)
                asm_counts[rel] = n_asm
            elif path.suffix in ASM_SUFFIXES:
                text = path.read_text(encoding="utf-8", errors="replace")
                hits = scan_asm_text(text)
            else:
                continue
            files += 1
            for line, instr in hits:
                violations.append(f"{rel}:{line}: `{instr}` (use the DPL3 `int $0x80` gate)")
    return violations, files, asm_counts


class DetectorSelfTest(unittest.TestCase):
    """The scanner must still detect; a scanner that sees nothing passes."""

    def test_detects_c_asm_forms(self) -> None:
        positives = [
            'void f(void){ long r; asm volatile("syscall" : "=a"(r) : "a"(1) : "rcx", "r11"); }',
            'void f(void){ __asm__ __volatile__("mov $1, %%eax\\n\\tsyscall\\n\\t" ::: "memory"); }',
            'void f(void){ __asm__("sysenter"); }',
            'void f(void){ asm volatile(".byte 0x0f, 0x05"); }',
            'void f(void){ asm volatile("nop; syscall"); }',
            'void f(void){ asm volatile("1: syscall"); }',
            'void f(void){ asm volatile("mov %0, %%rdi\\n"\n  "syscall" :: "r"(x)); }',
        ]
        for src in positives:
            hits, _ = scan_c_text(src)
            self.assertTrue(hits, f"detector missed: {src!r}")

    def test_ignores_non_instruction_mentions(self) -> None:
        negatives = [
            "/* issues the syscall itself */ int x;",
            "// asm volatile(\"syscall\")\nint y;",
            'void f(void){ log("syscall failed"); }',
            'void f(void){ asm volatile("int $0x80" : "=a"(r) : "a"(1) : "memory"); }',
            'void f(void){ asm volatile("call syscall_wrapper"); }',
            'void f(void){ asm volatile(".byte 0x0f, 0x0b"); }',
        ]
        for src in negatives:
            hits, _ = scan_c_text(src)
            self.assertFalse(hits, f"false positive on: {src!r} -> {hits}")

    def test_asm_file_forms(self) -> None:
        self.assertTrue(scan_asm_text("    syscall\n"))
        self.assertTrue(scan_asm_text("entry:\n    sysenter\n"))
        self.assertTrue(scan_asm_text("    .byte 0x0F, 0x05\n"))
        self.assertFalse(scan_asm_text("/* syscall */\n# syscall\n// syscall\nlinux_syscall_entry:\n    ret\n"))


class NoSyscallInstrContract(unittest.TestCase):
    def test_no_syscall_instruction_outside_linux_elf_apps(self) -> None:
        violations, files, asm_counts = scan_tree()
        # A scan that reads nothing must not pass.
        self.assertGreaterEqual(files, 100, f"only {files} source files scanned")
        user32 = "userland/libs/user32/user32.c"
        self.assertIn(user32, asm_counts, "user32.c was not scanned")
        # user32.c issues ~80 native calls; the asm extractor must see them.
        self.assertGreaterEqual(asm_counts[user32], 50, f"asm extractor saw {asm_counts[user32]} templates in user32.c")
        self.assertEqual(violations, [], "SYSCALL/SYSENTER outside the Linux ABI:\n  " + "\n  ".join(violations))


if __name__ == "__main__":
    unittest.main(verbosity=2)
