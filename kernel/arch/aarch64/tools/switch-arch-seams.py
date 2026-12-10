#!/usr/bin/env python3
"""Mechanically switch arch-neutral kernel code from x86_64 helpers to the
arch seams in kernel/arch/arch_cpu.h and kernel/arch/arch_serial.h.

Scope: every *.cpp / *.h under kernel/ except kernel/arch/x86_64/,
kernel/arch/aarch64/ and the seam headers themselves (kernel/arch/*.h).

Rewrites (each one is a no-op on x86_64: the seams compile to the same
instructions there):

  serial-include   #include "arch/x86_64/serial.h" -> "arch/arch_serial.h"
  cli              arch::Cli()        -> arch::InterruptsDisable()
  sti              arch::Sti()        -> arch::InterruptsEnable()
  halt             arch::Halt()       -> arch::HaltForever()
  if-test          (arch::ReadRflags() & <IF mask>) != 0  -> arch::InterruptsEnabled()
                   (arch::ReadRflags() & <IF mask>) == 0  -> !arch::InterruptsEnabled()
                   <IF mask> is (1ULL << 9), 0x200, or a k-constant whose
                   definition anywhere under kernel/ is 1<<9 / 0x200
                   (kRflagsIf, kRflagsIfBit, kRflagsInterruptEnable, ...).
  cpu-include      files that gained a seam call get #include
                   "arch/arch_cpu.h"; "arch/x86_64/cpu.h" is dropped when no
                   identifier declared in it is referenced any more.

Everything else that still ties a file to x86_64 is reported, not touched
(other ReadRflags() uses, TimerTicks, port I/O, ud2, timer.h includes),
together with the extra seams those call sites need (--propose).

Usage:
  switch-arch-seams.py --dry-run              # default: report only
  switch-arch-seams.py --dry-run --verbose    # per-file details
  switch-arch-seams.py --propose              # proposed seam header code
  switch-arch-seams.py --apply                # rewrite files in place (LF kept)

After --apply: run clang-format -i on the changed files (inserted includes
are placed next to the old x86 include, not sorted; removed constants can
leave a double blank line), then build x86_64 and aarch64.

Exit code: 0 on success (dry-run or apply), 2 on bad arguments / layout.
"""

from __future__ import annotations

import argparse
import collections
import pathlib
import re
import sys

PFX = r"(?P<pfx>(?:::)?(?:duetos::)?arch::)"
SEAM_HEADER = '#include "arch/arch_cpu.h"'
X86_CPU_INCLUDE = '#include "arch/x86_64/cpu.h"'

SIMPLE_RULES = [
    ("serial-include", re.compile(r'#include\s+"arch/x86_64/serial\.h"'), lambda m: '#include "arch/arch_serial.h"'),
    ("cli", re.compile(PFX + r"Cli\(\)"), lambda m: m.group("pfx") + "InterruptsDisable()"),
    ("sti", re.compile(PFX + r"Sti\(\)"), lambda m: m.group("pfx") + "InterruptsEnable()"),
    ("halt", re.compile(PFX + r"Halt\(\)"), lambda m: m.group("pfx") + "HaltForever()"),
]

INT_SUFFIX = r"(?:ULL|ull|UL|ul|U|u|LL|ll|L|l)?"
IF_TEST = re.compile(
    r"\(\s*" + PFX + r"ReadRflags\(\)\s*&\s*(?P<mask>\(\s*1" + INT_SUFFIX + r"\s*<<\s*9\s*\)|0x200" + INT_SUFFIX
    + r"|(?:\w+::)*k\w+)\s*\)\s*(?P<op>!=|==)\s*0" + INT_SUFFIX + r"\b"
)
CONST_DEF = re.compile(
    r"\b(?P<name>k\w+)\s*=\s*(?:\(\s*)?(?:1" + INT_SUFFIX + r"\s*<<\s*(?P<shift>\d+)|(?P<hex>0x[0-9A-Fa-f]+)" + INT_SUFFIX + r")"
)

# Reported only (need a seam that does not exist yet, or a human).
RESIDUAL = [
    ("ReadRflags (other uses)", re.compile(r"\bReadRflags\(\)")),
    ("TimerTicks", re.compile(r"\barch::TimerTicks\(\)")),
    ("port I/O (In*/Out*)", re.compile(r"\barch::(?:In|Out)[bwl]\(")),
    ("ud2", re.compile(r"\bud2\b")),
    ('"arch/x86_64/timer.h" include', re.compile(r'#include\s+"arch/x86_64/timer\.h"')),
    ('"arch/x86_64/cpu.h" include (kept)', re.compile(r'#include\s+"arch/x86_64/cpu\.h"')),
]

PROPOSALS = r'''
Proposed seams still needed before sync/, sched/, mm/, log/ and time/ build
for aarch64 (header code; x86_64 side forwards to what exists today):

1. kernel/arch/arch_timer.h  -- tick counter (arch::TimerTicks, 22 files)

    #pragma once
    #include "util/types.h"
    namespace duetos::arch
    {
    /// Scheduler ticks since boot at time::kTickHz.
    /// x86_64: arch/x86_64/timer.cpp (LAPIC/PIT tick).
    /// aarch64: arch/aarch64/hw/timer.cpp (generic-timer IRQ count on CPU 0;
    ///          already defined there as duetos::arch::TimerTicks).
    u64 TimerTicks();
    } // namespace duetos::arch

2. kernel/arch/arch_cpu.h  -- trap for DEBUG_UNREACHABLE (util/debug_assert.h
   hard-codes `ud2`) and the raw interrupt-state read that the remaining
   ReadRflags() callers (panic/minidump/sched diagnostics) use:

    #if defined(__x86_64__)
    [[noreturn]] inline void TrapUnreachable()
    {
        asm volatile("ud2" ::: "memory");
        __builtin_unreachable();
    }
    inline InterruptState InterruptsSave()  // read only, no mask change
    {
        u64 flags = 0;
        asm volatile("pushfq; pop %0" : "=r"(flags));
        return flags;
    }
    inline bool InterruptStateEnabled(InterruptState s) { return (s & kInterruptStateIfBit) != 0; }
    #elif defined(__aarch64__)
    [[noreturn]] inline void TrapUnreachable()
    {
        asm volatile("brk #0x3e8" ::: "memory"); // EC 0x3C, imm16 0x3E8
        __builtin_unreachable();
    }
    inline InterruptState InterruptsSave()
    {
        u64 daif = 0;
        asm volatile("mrs %0, daif" : "=r"(daif));
        return daif;
    }
    inline bool InterruptStateEnabled(InterruptState s) { return (s & kInterruptStateIBit) == 0; }
    #endif

   and in util/debug_assert.h DEBUG_UNREACHABLE:
        asm volatile("ud2" ::: "memory"); __builtin_unreachable();
   ->   ::duetos::arch::TrapUnreachable();

3. Idle-with-interrupts (x86 arch::IdleLoop, sti;hlt loop) -> arch_cpu.h:

    [[noreturn]] inline void IdleForever()
    {
        InterruptsEnable();
        for (;;)
        {
            WaitForInterrupt();
        }
    }

4. Port I/O (arch::Inb/Outb/...): no seam on purpose. The call sites are
   x86 device drivers (PS/2, PIT, CMOS, legacy PCI config, pcspk); they
   stay in the x86_64 build and get aarch64 counterparts (PL031 RTC, ECAM
   PCI, virtio) rather than an I/O-port shim.
'''


def find_repo_root(start: pathlib.Path) -> pathlib.Path:
    for p in [start, *start.parents]:
        if (p / "kernel" / "arch" / "arch_cpu.h").is_file():
            return p
    raise SystemExit("switch-arch-seams: cannot find the repo root (kernel/arch/arch_cpu.h)")


def neutral_files(root: pathlib.Path):
    kernel = root / "kernel"
    for path in sorted(kernel.rglob("*")):
        if path.suffix not in (".cpp", ".h") or not path.is_file():
            continue
        rel = path.relative_to(kernel).as_posix()
        if rel.startswith("arch/x86_64/") or rel.startswith("arch/aarch64/"):
            continue
        if rel.startswith("arch/") and rel.count("/") == 1:
            continue  # the seam headers themselves
        yield path


def if_mask_constants(root: pathlib.Path) -> set[str]:
    """k-constants whose every definition under kernel/ is bit 9 (0x200)."""
    good: set[str] = set()
    bad: set[str] = set()
    for path in (root / "kernel").rglob("*"):
        if path.suffix not in (".cpp", ".h") or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in CONST_DEF.finditer(text):
            if m.group("shift") == "9" or (m.group("hex") and int(m.group("hex"), 16) == 0x200):
                good.add(m.group("name"))
            else:
                bad.add(m.group("name"))
    return good - bad


def drop_unused_mask_defs(text: str, names: set[str]) -> tuple[str, int]:
    """Remove single-line constexpr definitions of IF-mask constants that the
    rewrite left unreferenced (clang -Wunused-* is fatal under -Werror)."""
    removed = 0
    for name in names:
        rx = re.compile(r"^[ \t]*(?:inline[ \t]+)?(?:static[ \t]+)?constexpr[ \t]+u64[ \t]+" + re.escape(name)
                        + r"[ \t]*=[^;\n]*;[ \t]*\n", re.M)
        # Drop the definitions only when nothing but the definitions names
        # the constant any more (a file can define it once per function;
        # ns::name is a different constant).
        defs = len(rx.findall(text))
        if defs == 0 or len(re.findall(r"(?<!::)\b" + re.escape(name) + r"\b", text)) != defs:
            continue
        text, n = rx.subn("", text)
        removed += n
    return text, removed


def x86_cpu_identifiers(root: pathlib.Path) -> set[str]:
    text = (root / "kernel" / "arch" / "x86_64" / "cpu.h").read_text(encoding="utf-8", errors="replace")
    names = set(re.findall(r"^\s*(?:\[\[noreturn\]\]\s*)?inline\s+[\w:<>\s\*&]+?\b(\w+)\s*\(", text, re.M))
    names |= set(re.findall(r"^\s*[\w:<>\*&]+(?:\s+[\w:<>\*&]+)*\s+(\w+)\s*\([^;{]*\)\s*;", text, re.M))
    names |= set(re.findall(r"\bconstexpr\s+[\w:]+\s+(k\w+)\b", text))
    names |= set(re.findall(r"^\s*(?:struct|class|enum(?:\s+class)?)\s+(\w+)", text, re.M))
    return {n for n in names if n not in {"if", "for", "while", "switch", "return", "asm"}}


def add_seam_include(text: str) -> str:
    if SEAM_HEADER in text:
        return text
    lines = text.split("\n")
    anchor = None
    for i, line in enumerate(lines):
        if line.strip() == X86_CPU_INCLUDE:
            anchor = i
            break
    if anchor is None:
        for i, line in enumerate(lines):
            if line.startswith("#include"):
                anchor = i
    if anchor is None:
        # No include at all: after #pragma once, else at the top.
        anchor = next((i for i, line in enumerate(lines) if line.strip() == "#pragma once"), -1)
    lines.insert(anchor + 1, SEAM_HEADER)
    return "\n".join(lines)


def still_uses_x86_cpu(text: str, identifiers: set[str]) -> list[str]:
    body = "\n".join(line for line in text.split("\n") if line.strip() != X86_CPU_INCLUDE)
    return sorted(n for n in identifiers if re.search(r"\b" + re.escape(n) + r"\b", body))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="report only (default)")
    mode.add_argument("--apply", action="store_true", help="rewrite files in place")
    ap.add_argument("--propose", action="store_true", help="print the proposed extra seams")
    ap.add_argument("--verbose", action="store_true", help="per-file details")
    ap.add_argument("--root", type=pathlib.Path, help="repo root (default: found from this script)")
    args = ap.parse_args()

    root = (args.root or find_repo_root(pathlib.Path(__file__).resolve().parent)).resolve()
    if not (root / "kernel" / "arch" / "arch_cpu.h").is_file():
        print(f"switch-arch-seams: {root} has no kernel/arch/arch_cpu.h", file=sys.stderr)
        return 2
    apply = bool(args.apply)
    masks = if_mask_constants(root)
    cpu_ids = x86_cpu_identifiers(root)

    counts: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0])  # rule -> [occurrences, files]
    residual: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0])
    residual_files: dict[str, list[str]] = collections.defaultdict(list)
    unverified_masks: collections.Counter[str] = collections.Counter()
    matched_masks: collections.Counter[str] = collections.Counter()
    kept_cpu: dict[str, list[str]] = {}
    scanned = changed = 0

    for path in neutral_files(root):
        scanned += 1
        raw = path.read_bytes()
        text = raw.decode("utf-8", errors="surrogateescape")
        crlf = "\r\n" in text
        if crlf:
            text = text.replace("\r\n", "\n")
        new = text
        rel = path.relative_to(root).as_posix()
        file_hits: list[str] = []

        for name, rx, repl in SIMPLE_RULES:
            new, n = rx.subn(repl, new)
            if n:
                counts[name][0] += n
                counts[name][1] += 1
                file_hits.append(f"{name}x{n}")

        def if_repl(m: re.Match) -> str:
            mask = m.group("mask")
            bare = mask.split("::")[-1]
            literal = not bare.startswith("k")
            if not literal and bare not in masks:
                unverified_masks[mask] += 1
                return m.group(0)
            matched_masks[mask] += 1
            call = m.group("pfx") + "InterruptsEnabled()"
            return call if m.group("op") == "!=" else "!" + call

        file_masks: set[str] = set()

        def note_mask(m: re.Match) -> str:
            mask = m.group("mask")
            if mask.split("::")[-1].startswith("k") and "::" not in mask:
                file_masks.add(mask)
            return if_repl(m)

        new, n_if = IF_TEST.subn(note_mask, new)
        n_if_done = n_if - sum(1 for _ in IF_TEST.finditer(new))
        if n_if_done:
            counts["if-test"][0] += n_if_done
            counts["if-test"][1] += 1
            file_hits.append(f"if-testx{n_if_done}")
            if path.suffix == ".cpp":
                new, n_drop = drop_unused_mask_defs(new, {m for m in file_masks if m in masks})
                if n_drop:
                    counts["unused IF-mask const removed"][0] += n_drop
                    counts["unused IF-mask const removed"][1] += 1

        uses_seam = re.search(r"\barch::(?:InterruptsDisable|InterruptsEnable|InterruptsEnabled|HaltForever)\(", new)
        if uses_seam and new != text and SEAM_HEADER not in new:
            new = add_seam_include(new)
            counts["cpu-include added"][0] += 1
            counts["cpu-include added"][1] += 1
        if new != text and X86_CPU_INCLUDE in new:
            still = still_uses_x86_cpu(new, cpu_ids)
            if not still:
                new = "\n".join(line for line in new.split("\n") if line.strip() != X86_CPU_INCLUDE)
                counts["cpu.h include dropped"][0] += 1
                counts["cpu.h include dropped"][1] += 1
            else:
                kept_cpu[rel] = still

        for name, rx in RESIDUAL:
            hits = len(rx.findall(new))
            if hits:
                residual[name][0] += hits
                residual[name][1] += 1
                residual_files[name].append(rel)

        if new != text:
            changed += 1
            if args.verbose:
                print(f"  {rel}: {', '.join(file_hits) or 'includes'}")
            if apply:
                out = new.replace("\n", "\r\n") if crlf else new
                path.write_bytes(out.encode("utf-8", errors="surrogateescape"))

    print(f"switch-arch-seams: {'APPLIED' if apply else 'dry run'} over {scanned} arch-neutral files under kernel/")
    print(f"  files that {'were' if apply else 'would be'} changed: {changed}")
    print("  rewrites (occurrences / files):")
    for name in ("serial-include", "cli", "sti", "halt", "if-test", "unused IF-mask const removed",
                 "cpu-include added", "cpu.h include dropped"):
        occ, files = counts[name]
        print(f"    {name:24s} {occ:5d} / {files}")
    if matched_masks:
        print("  IF masks rewritten: " + ", ".join(f"{k} x{v}" for k, v in sorted(matched_masks.items())))
    if unverified_masks:
        print("  IF masks NOT verified as bit 9 (left alone): " + ", ".join(f"{k} x{v}" for k, v in sorted(unverified_masks.items())))
    print("  still x86-bound after the rewrite (occurrences / files) -- needs a seam or a human:")
    for name, _ in RESIDUAL:
        occ, files = residual[name]
        print(f"    {name:34s} {occ:5d} / {files}")
        if args.verbose and residual_files[name]:
            for f in residual_files[name][:40]:
                print(f"        {f}")
    if args.verbose and kept_cpu:
        print("  arch/x86_64/cpu.h kept because the file still uses:")
        for f, names in sorted(kept_cpu.items()):
            print(f"    {f}: {', '.join(names[:8])}")
    if args.propose:
        print(PROPOSALS)
    else:
        print("  (--propose prints the header code for the missing seams)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
