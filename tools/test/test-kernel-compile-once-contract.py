#!/usr/bin/env python3
"""Every kernel source is compiled by one target, and both link stages use its flags.

The kernel is linked twice (stage 1 with a stub symbol table, stage 2 with the
real one). The objects of the two links are the same, so they belong to one
OBJECT library; compiling them once per stage doubles the build. The flags of
that library come from one INTERFACE library, which both executables and the
library with the build time use for the files of their own. An option set on one
of these directly would reach only those files and build a different kernel
without an error, so that fails too.

Usage:
    test-kernel-compile-once-contract.py
    test-kernel-compile-once-contract.py --compile-commands build/x86_64-debug/compile_commands.json
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL_CMAKE = ROOT / "kernel" / "CMakeLists.txt"
# These compile only files of their own: the build time and what differs between the stages.
OWN_FILES = ("duetos-kernel-build-date", "duetos-kernel-stage1", "duetos-kernel")
FLAG_COMMANDS = ("target_compile_definitions", "target_compile_options", "target_include_directories")
CALL = re.compile(r"^[ \t]*(\w+)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)", re.MULTILINE)


def calls(text: str) -> list[tuple[str, list[str]]]:
    """(command, words) of every CMake call; comments dropped, foreach over literals expanded."""
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    loop = re.compile(r"foreach\((\w+) IN ITEMS ([^)]*)\)(.*?)endforeach\(\)", re.DOTALL)
    text = loop.sub(lambda m: "\n".join(m.group(3).replace("${%s}" % m.group(1), item) for item in m.group(2).split()),
                    text)
    return [(m.group(1), m.group(2).split()) for m in CALL.finditer(text)]


def check_cmake(text: str) -> list[str]:
    errors = []
    found = calls(text)
    owners = [words[0] for command, words in found
              if command in ("add_executable", "add_library") and "${DUETOS_KERNEL_SHARED_SOURCES}" in words]
    if len(owners) != 1:
        errors.append(f"the shared kernel sources are compiled by {len(owners)} targets: {', '.join(owners)}")
    for command, words in found:
        if command in FLAG_COMMANDS and words and words[0] in OWN_FILES:
            errors.append(f"{command}({' '.join(words)[:90]}) reaches only the files of that target; "
                          "set it on duetos-kernel-config")
    linked = {words[0] for command, words in found
              if command == "target_link_libraries" and "duetos-kernel-config" in words}
    for target in (*owners, *OWN_FILES):
        if target not in linked:
            errors.append(f"{target} does not use the flags of duetos-kernel-config")
    return errors


def check_compile_commands(path: Path) -> list[str]:
    counts = collections.Counter(entry["file"] for entry in json.loads(path.read_text(encoding="utf-8")))
    kernel = {name: n for name, n in counts.items() if "/kernel/" in name}
    if len(kernel) < 500:
        return [f"{path}: only {len(kernel)} kernel sources found, so this check would prove nothing"]
    twice = sorted(name for name, n in kernel.items() if n > 1)
    print(f"{path}: {len(kernel)} kernel sources, {len(twice)} of them compiled more than once")
    return [f"{len(twice)} kernel sources are compiled more than once, for example {twice[0]}"] if twice else []


def self_test() -> list[str]:
    good = """
        add_library(duetos-kernel-config INTERFACE)
        add_library(duetos-kernel-objects OBJECT ${DUETOS_KERNEL_SHARED_SOURCES})
        target_link_libraries(duetos-kernel-objects PRIVATE duetos-kernel-config)
        target_link_libraries(duetos-kernel-build-date PRIVATE duetos-kernel-config)
        add_executable(duetos-kernel-stage1 $<TARGET_OBJECTS:duetos-kernel-objects> util/symbols_stub.cpp)
        target_link_libraries(duetos-kernel-stage1 PRIVATE duetos-kernel-config)
        add_executable(duetos-kernel $<TARGET_OBJECTS:duetos-kernel-objects> generated.cpp)
        target_link_libraries(duetos-kernel PRIVATE duetos-kernel-config)
    """
    bad = {
        "sources in two targets": good.replace("$<TARGET_OBJECTS:duetos-kernel-objects> generated.cpp",
                                               "${DUETOS_KERNEL_SHARED_SOURCES} generated.cpp"),
        "definition on one executable": good + "target_compile_definitions(duetos-kernel PRIVATE A=1)\n",
        "definition in a loop": good + "foreach(t IN ITEMS duetos-kernel)\n"
                                       "target_compile_options(${t} PRIVATE $<$<CONFIG:Debug>:-g>)\nendforeach()\n",
        "stage without the flags": good.replace("target_link_libraries(duetos-kernel PRIVATE", "# x("),
    }
    errors = [f"self-test: clean input reported: {e}" for e in check_cmake(good)]
    return errors + [f"self-test: '{name}' not reported" for name, text in bad.items() if not check_cmake(text)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--compile-commands", type=Path, help="also check a configured build tree")
    args = parser.parse_args()
    errors = self_test() + check_cmake(KERNEL_CMAKE.read_text(encoding="utf-8"))
    if args.compile_commands:
        errors += check_compile_commands(args.compile_commands)
    for error in errors:
        print(f"FAIL: {error}")
    print(f"kernel compile-once contract: {'FAIL' if errors else 'PASS'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
