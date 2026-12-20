#!/usr/bin/env python3
"""DP-25 contract: the runaway trap-recursion detector in
kernel/arch/x86_64/traps.cpp is per CPU and counts only nested traps.

The host test (tests/host/test_trap_tight_descent_dp25.cpp) pins the step
semantics in trap_recursion.h but never compiles traps.cpp, so this script is
the wiring guard:
  1. no machine-wide scalar detector state (g_last_trap_frame /
     g_tight_recursion) and no private copy of the constants;
  2. a `TightDescentState g_tight_descent[acpi::kMaxCpus]` array;
  3. TightDescentObserve is called on g_tight_descent[<index>] with the index
     derived from CurrentCpuIdOrBsp(), never a constant;
  4. TightDescentForget runs from a destructor (the normal-return path of
     TrapDispatch), so sequential traps that returned cannot build a run;
  5. the IST vectors (NMI 2, #DF 8, #MC 18) neither observe nor forget.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
TRAPS = ROOT / "kernel" / "arch" / "x86_64" / "traps.cpp"
HEADER = ROOT / "kernel" / "arch" / "x86_64" / "trap_recursion.h"


def strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def main() -> int:
    errors = []
    if not HEADER.is_file():
        errors.append("kernel/arch/x86_64/trap_recursion.h is missing")
    src = strip_comments(TRAPS.read_text(encoding="utf-8"))

    for name in ("g_last_trap_frame", "g_tight_recursion"):
        if re.search(r"\b%s\b" % name, src):
            errors.append(f"scalar detector global '{name}' is back (state must be per CPU)")
    if re.search(r"constexpr[^;\n]*\bkTightDescentBytes\s*=", src) or re.search(
        r"constexpr[^;\n]*\bkMaxTightRecursion\s*=", src
    ):
        errors.append("traps.cpp redefines the detector constants (they live in trap_recursion.h)")
    if '#include "arch/x86_64/trap_recursion.h"' not in src:
        errors.append("traps.cpp does not include arch/x86_64/trap_recursion.h")

    if not re.search(r"TightDescentState\s+g_tight_descent\s*\[\s*acpi::kMaxCpus\s*\]", src):
        errors.append("missing 'TightDescentState g_tight_descent[acpi::kMaxCpus]'")

    observe = re.search(r"TightDescentState\s*&\s*(\w+)\s*=\s*g_tight_descent\s*\[([^\]]*)\]", src)
    if observe is None:
        errors.append("TrapDispatch does not bind a TightDescentState& to g_tight_descent[<cpu index>]")
    else:
        ref, index = observe.group(1), observe.group(2)
        idx_ids = set(re.findall(r"[A-Za-z_]\w*", index))
        derived = "CurrentCpuIdOrBsp" in index or any(
            re.search(r"\b%s\b\s*=\s*[^;]*CurrentCpuIdOrBsp\(\)" % re.escape(i), src) for i in idx_ids
        )
        if not derived:
            errors.append(f"detector index '{index.strip()}' is not derived from CurrentCpuIdOrBsp()")
        if not re.search(r"TightDescentObserve\(\s*%s\s*," % re.escape(ref), src):
            errors.append(f"TightDescentObserve is not called on the per-CPU slot '{ref}'")

    # 4. Forget from a destructor that re-resolves the CPU.
    dtor = re.search(r"~\s*TightDescentReturnScope\s*\(\s*\)\s*\{(?P<body>.*?)\n\s*\}\s*\n\s*\}", src, flags=re.S)
    if dtor is None:
        errors.append("no TightDescentReturnScope destructor (forget-on-return) in traps.cpp")
    else:
        body = dtor.group("body")
        if not re.search(r"TightDescentForget\(\s*g_tight_descent\s*\[", body):
            errors.append("TightDescentReturnScope destructor does not call TightDescentForget(g_tight_descent[...])")
        if "CurrentCpuIdOrBsp" not in body:
            errors.append("TightDescentReturnScope destructor does not re-resolve the CPU id")

    # 5. IST vectors skip both halves: a `const bool <name> = ...vector == 2
    #    ... 8 ... 18;` must gate the observe (`if (!<name>)`) and disarm the
    #    forget scope (`descent_return{!<name>}`).
    ist_ok = False
    for m in re.finditer(r"const\s+bool\s+(\w+)\s*=\s*([^;]*);", src):
        name, expr = m.group(1), m.group(2)
        if not all(re.search(r"vector\s*==\s*%s\b" % v, expr) for v in ("2", "8", "18")):
            continue
        if re.search(r"if\s*\(\s*!\s*%s\s*\)" % re.escape(name), src) and re.search(
            r"descent_return\s*\{\s*!\s*%s\s*\}" % re.escape(name), src
        ):
            ist_ok = True
            break
    if not ist_ok:
        errors.append("IST vectors 2/8/18 must neither observe (if (!ist)) nor arm the forget scope")

    for e in errors:
        print(f"FAIL: {e}")
    if errors:
        return 1
    print("OK: trap recursion detector is per CPU and nested-only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
