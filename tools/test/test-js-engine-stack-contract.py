#!/usr/bin/env python3
"""Contract: the debug kernel builds the JavaScript engine optimised.

WHY
    Page scripts re-enter the engine from native code on a 128 KiB kernel
    stack. The stack checks leave kJsStackGuardMargin (24 KiB) of headroom, and
    at -O0 the interpreter loop and the builtin dispatcher alone take 22 and
    16 KiB between two checks, so an unoptimised engine can pass the check and
    still run off the end. kernel/CMakeLists.txt therefore gives every engine
    source -O2 in Debug builds.

    tests/host/test_web_js_native_stack.cpp measures the real stack use, built
    with the same -O2. A new engine source that is missing from the kernel's
    list would be measured optimised and shipped unoptimised; this check
    catches that. selftest.cpp runs on the boot stack only.

USAGE
    python3 tools/test/test-js-engine-stack-contract.py [--root DIR]

EXIT
    0 when both checks hold, 1 otherwise (each failure is printed).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

NOT_ON_A_TASK_STACK = {"selftest.cpp"}


def code(path: Path) -> str:
    """The CMake file without its comments."""
    return re.sub(r"#[^\n]*", "", path.read_text(encoding="utf-8"))


def optimised_sources(cmake: str) -> set[str]:
    """Sources that a Debug build gets an extra -O2 for."""
    found: set[str] = set()
    for block in re.findall(r'if\(CMAKE_BUILD_TYPE STREQUAL "Debug"\)(.*?)\nendif\(\)', cmake, re.S):
        for sources in re.findall(r"set_property\(SOURCE\s+(.*?)\s+APPEND PROPERTY COMPILE_OPTIONS -O2\s*\)", block, re.S):
            found.update(sources.split())
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="JavaScript engine stack contract")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    root = parser.parse_args().root
    failures: list[str] = []

    engine = {p.name for p in (root / "kernel/web/js").glob("*.cpp")} - NOT_ON_A_TASK_STACK
    if not engine:
        failures.append("no engine sources found under kernel/web/js")
    listed = optimised_sources(code(root / "kernel/CMakeLists.txt"))
    for name in sorted(engine):
        if f"web/js/{name}" not in listed:
            failures.append(f"kernel/CMakeLists.txt: web/js/{name} is not built with -O2 in Debug")

    host = code(root / "tests/host/CMakeLists.txt")
    options = re.search(r"target_compile_options\(\s*test_web_js_native_stack\s+PRIVATE([^)]*)\)", host)
    if options is None or "-O2" not in options.group(1).split():
        failures.append("tests/host/CMakeLists.txt: test_web_js_native_stack is not built with -O2")

    for line in failures:
        print(f"FAIL: {line}")
    if not failures:
        print(f"PASS: {len(engine)} engine sources are built with -O2 in Debug, as the stack test measures them")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
