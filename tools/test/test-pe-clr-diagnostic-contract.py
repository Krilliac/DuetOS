#!/usr/bin/env python3
"""Contract: a managed (.NET) PE executable is refused by name at spawn.

A non-empty COM descriptor (data directory 14, the CLR header) marks a managed
image. DuetOS hosts no CLR, so the executable-validation entry points
(PeValidate, PeStreamValidate) must report PeStatus::ManagedClrImage, the
status must have a printable name, and the spawn reject block must print the
CLR diagnostic line. Every other ParseHeaders caller (import bind, TLS, import
walks, DllLoad / SxS / preload) keeps the native classification
(reject_managed=false). tests/host/test_pe_clr_diagnostic.cpp covers
ClassifyPeDataDirs itself; this pins the call sites that make the diagnostic
user-visible.

DUETOS_CONTRACT_ROOT overrides the tree under test.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path


ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def function_body(source: str, signature: str) -> str:
    start = source.find(signature)
    if start < 0:
        raise AssertionError(f"missing {signature!r}")
    brace = source.find("{", start)
    depth = 0
    for i in range(brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[brace : i + 1]
    raise AssertionError(f"unterminated {signature!r}")


def block_after(source: str, anchor: str) -> str:
    """The brace block that follows `anchor` (an if-condition)."""
    start = source.find(anchor)
    if start < 0:
        raise AssertionError(f"missing {anchor!r}")
    return function_body(source[start:], anchor)


PE_LOADER = strip_comments(read("kernel/loader/pe_loader.cpp"))
PE_LOADER_H = strip_comments(read("kernel/loader/pe_loader.h"))
SPAWN = strip_comments(read("kernel/proc/spawn.cpp"))
EXEC_META_RS = read("kernel/loader/exec_meta_rust/src/lib.rs")


def pe_status_values() -> dict[str, int]:
    m = re.search(r"enum\s+class\s+PeStatus\s*:\s*u8\s*\{(.*?)\};", PE_LOADER_H, re.S)
    if m is None:
        raise AssertionError("missing enum class PeStatus")
    values: dict[str, int] = {}
    nxt = 0
    for item in m.group(1).split(","):
        item = item.strip()
        if not item:
            continue
        name, _, value = item.partition("=")
        name = name.strip()
        if value.strip():
            nxt = int(value.strip(), 0)
        values[name] = nxt
        nxt += 1
    return values


def rust_status_values() -> set[int]:
    src = strip_comments(EXEC_META_RS)
    m = re.search(r"pub\s+enum\s+DuetosPeImageStatus\s*\{(.*?)\}", src, re.S)
    if m is None:
        raise AssertionError("missing pub enum DuetosPeImageStatus")
    body = re.sub(r"#\[[^\]]*\]", "", m.group(1))
    values: set[int] = set()
    nxt = 0
    for item in body.split(","):
        item = item.strip()
        if not item:
            continue
        name, eq, value = item.partition("=")
        name = name.strip()
        if not name:
            continue
        if eq:
            nxt = int(value.strip().replace("_", ""), 0)
        values.add(nxt)
        nxt += 1
    return values


def split_top_level_args(arg_text: str) -> list[str]:
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in arg_text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def find_calls(source: str, func_name: str) -> list[tuple[int, list[str]]]:
    """Return (offset, args) for every non-definition call to func_name(...)."""
    calls: list[tuple[int, list[str]]] = []
    pat = re.compile(rf"\b{re.escape(func_name)}\s*\(")
    for m in pat.finditer(source):
        # Skip function definitions/declarations ("PeStatus ParseHeaders(").
        prefix = source[max(0, m.start() - 32) : m.start()]
        if re.search(r"\bPeStatus\s+$", prefix):
            continue
        i = m.end()
        depth = 1
        while i < len(source) and depth > 0:
            if source[i] == "(":
                depth += 1
            elif source[i] == ")":
                depth -= 1
            i += 1
        if depth != 0:
            raise AssertionError(f"unterminated call to {func_name}")
        calls.append((m.start(), split_top_level_args(source[m.end() : i - 1])))
    return calls


class PeClrDiagnosticContract(unittest.TestCase):
    def test_exe_validators_request_the_managed_reject(self) -> None:
        validate = function_body(PE_LOADER, "PeStatus PeValidate(const u8* file, u64 file_len)")
        self.assertRegex(validate, r"\breturn\s+ParseHeaders\(\s*file\s*,\s*file_len\s*,\s*h\s*,\s*true\s*\)\s*;")
        stream = function_body(PE_LOADER, "PeStatus PeStreamValidate(const u8* hdr, u64 hdr_len, u64 total_file_len)")
        self.assertRegex(
            stream,
            r"\breturn\s+ParseHeadersWithLen\(\s*hdr\s*,\s*hdr_len\s*,\s*total_file_len\s*,\s*h\s*,\s*true\s*\)\s*;",
        )

    def test_flag_reaches_the_classifier(self) -> None:
        parse = function_body(PE_LOADER, "PeStatus ParseHeaders(const u8* file, u64 file_len, PeHeaders& out,")
        self.assertRegex(parse, r"\breturn\s+ClassifyPeDataDirs\(\s*file\s*,\s*out\s*,\s*reject_managed\s*\)\s*;")
        parse_len = function_body(PE_LOADER, "PeStatus ParseHeadersWithLen(const u8* hdr, u64 hdr_len,")
        self.assertRegex(parse_len, r"\breturn\s+ClassifyPeDataDirs\(\s*hdr\s*,\s*out\s*,\s*reject_managed\s*\)\s*;")

    def test_only_exe_validators_reject_managed(self) -> None:
        # The default stays native, and no helper path opts in: every call
        # outside PeValidate / PeStreamValidate must omit reject_managed or pass
        # literal false.
        self.assertRegex(PE_LOADER, r"PeStatus ParseHeaders\([^)]*bool\s+reject_managed\s*=\s*false\s*\)")
        self.assertRegex(PE_LOADER, r"PeStatus ParseHeadersWithLen\([^)]*bool\s+reject_managed\s*=\s*false\s*\)")

        ph_calls = find_calls(PE_LOADER, "ParseHeaders")
        ph_true = []
        for _, args in ph_calls:
            if len(args) == 3:
                continue
            self.assertEqual(len(args), 4, f"unexpected ParseHeaders arg count: {args}")
            if args[3] == "true":
                ph_true.append(args)
            else:
                self.assertEqual(args[3], "false", f"non-validator ParseHeaders must omit or pass false: {args}")
        self.assertEqual(len(ph_true), 1, ph_true)

        phl_calls = find_calls(PE_LOADER, "ParseHeadersWithLen")
        phl_true = []
        for _, args in phl_calls:
            if len(args) == 4:
                continue
            self.assertEqual(len(args), 5, f"unexpected ParseHeadersWithLen arg count: {args}")
            if args[4] == "true":
                phl_true.append(args)
            else:
                self.assertEqual(args[4], "false", f"non-validator ParseHeadersWithLen must omit or pass false: {args}")
        self.assertEqual(len(phl_true), 1, phl_true)

        for _, args in find_calls(PE_LOADER, "ClassifyPeDataDirs"):
            self.assertEqual(len(args), 3, args)
            self.assertIn(args[2], ("reject_managed", "false"), f"unexpected ClassifyPeDataDirs arg: {args}")

    def test_managed_check_precedes_import_classification(self) -> None:
        # Pin the production constant so test_pe_clr_diagnostic.cpp (which
        # compiles only the extracted ClassifyPeDataDirs body) cannot pass if
        # pe_loader.cpp changes kDirEntryComDescriptor away from directory 14.
        self.assertRegex(PE_LOADER, r"\bconstexpr\s+u64\s+kDirEntryComDescriptor\s*=\s*14u?\s*;")
        body = function_body(PE_LOADER, "PeStatus ClassifyPeDataDirs(const u8* hdr, PeHeaders& out, bool reject_managed)")
        managed = body.find("return PeStatus::ManagedClrImage;")
        imports = body.find("return PeStatus::ImportsPresent;")
        self.assertGreaterEqual(managed, 0)
        self.assertGreaterEqual(imports, 0)
        self.assertLess(managed, imports)
        self.assertRegex(body, r"if\s*\(\s*reject_managed\s*&&[^)]*kDirEntryComDescriptor")

    def test_status_has_a_printable_name(self) -> None:
        body = function_body(PE_LOADER, "const char* PeStatusName(PeStatus s)")
        self.assertRegex(body, r'case\s+PeStatus::ManagedClrImage\s*:\s*return\s+"ManagedClrImage"\s*;')

    def test_status_value_does_not_collide_with_rust_validator(self) -> None:
        # ParseHeaders casts the Rust validator's u32 status straight to
        # PeStatus, so the C++-only ManagedClrImage must not share a value.
        values = pe_status_values()
        self.assertIn("ManagedClrImage", values)
        self.assertNotIn(values["ManagedClrImage"], rust_status_values())

    def test_spawn_reject_prints_clr_diagnostic(self) -> None:
        body = function_body(SPAWN, "u64 SpawnPeCommon(const char* name, const u8* pe_bytes, u64 pe_len,")
        self.assertRegex(
            body,
            r"PeStreamValidate\(\s*pe_bytes\s*,\s*pe_len\s*,\s*total_file_len\s*\)\s*:\s*PeValidate\(\s*pe_bytes\s*,\s*pe_len\s*\)",
        )
        anchor = "if (vs != PeStatus::Ok && vs != PeStatus::ImportsPresent && vs != PeStatus::TlsPresent)"
        reject = block_after(body, anchor)
        # Both the [ring3] pe reject line and the CLR diagnostic line must sit
        # inside the inner arch::SerialLineGuard scope.
        inner_start = reject.find("{", 1)
        self.assertGreater(inner_start, 0, "missing inner SerialLineGuard block in spawn reject")
        guarded = function_body(reject[inner_start:], "{")
        guard_pos = guarded.find("arch::SerialLineGuard guard;")
        reject_pos = guarded.find('SerialWrite("[ring3] pe reject')
        status_pos = guarded.find("SerialWrite(PeStatusName(vs));")
        self.assertGreaterEqual(guard_pos, 0, "missing arch::SerialLineGuard guard; in inner block")
        self.assertGreater(reject_pos, guard_pos, "[ring3] pe reject write must follow SerialLineGuard")
        self.assertGreater(status_pos, reject_pos, "PeStatusName write must follow [ring3] pe reject")
        m = re.search(r'if\s*\(\s*vs\s*==\s*PeStatus::ManagedClrImage\s*\)\s*SerialWrite\("([^"]*)"\)\s*;', guarded)
        self.assertIsNotNone(m, "spawn reject guarded block lacks the ManagedClrImage serial line")
        self.assertGreater(m.start(), status_pos, "CLR serial line must follow [ring3] pe reject status write")
        line = m.group(1)
        self.assertIn("managed .NET image", line)
        self.assertIn("no CLR is hosted", line)
        self.assertTrue(line.endswith("\\n"), line)
        self.assertRegex(reject, r"\breturn\s+0\s*;")


if __name__ == "__main__":
    unittest.main()
