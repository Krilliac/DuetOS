#!/usr/bin/env python3
"""Contract: exact discriminant bijection between C++ PeStatus and Rust exec_meta_rust.

WHY
    `kernel/loader/exec_meta_rust/src/lib.rs` validates PE/COFF headers in Rust
    and returns a u32 status code across the C FFI boundary to
    `kernel/loader/pe_loader.cpp`. Previously `DuetosPeImageStatus::ImageBaseOutOfRange`
    had discriminant 17 while C++ `PeStatus::ImageBaseOutOfRange` was 16 and
    `PeStatus::Pe32ExecutionNotReady` was 17, silently turning kernel-half
    ImageBase rejections into Pe32ExecutionNotReady (FL-pe-status-enum-mismatch).

WHAT THIS PINS
    1. Every enumerator in Rust `DuetosPePrefixStatus` and `DuetosPeImageStatus`
       exists in C++ `duetos::core::PeStatus` with the EXACT SAME name and integer
       discriminant.
    2. Every enumerator in host-test `PeContractStatus` (`test_pe_parser_contract.cpp`)
       matches C++ `PeStatus` by exact name and integer discriminant.
    3. `exec_meta_rust/include/exec_meta_rust.h` documents the live discriminant
       for `ImageBaseOutOfRange` (16, not 17).
    4. `ParseHeaders` and `ParseHeadersWithLen` in `kernel/loader/pe_loader.cpp`
       translate wire statuses through `PeStatusFromExecMeta` (never raw
       `static_cast<PeStatus>(status)`), `PeStatusFromExecMeta` maps every
       `DuetosPeImageStatus` discriminant to the same `PeStatus::<Name>` and never
       aliases C++-only statuses (`Pe32ExecutionNotReady`, `ManagedClrImage`), and
       `PeStatusName` covers every `PeStatus` enumerator.

DUETOS_CONTRACT_ROOT overrides the tree under test.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def parse_enum_map(source: str, pattern: str) -> dict[str, int]:
    cleaned = strip_comments(source)
    m = re.search(pattern, cleaned, re.S)
    if m is None:
        raise AssertionError(f"missing enum matching {pattern!r}")
    body = re.sub(r"#\[[^\]]*\]", "", m.group(1))
    result: dict[str, int] = {}
    nxt = 0
    for raw_item in body.split(","):
        item = raw_item.strip()
        if not item:
            continue
        name, eq, value = item.partition("=")
        name = name.strip()
        if not name:
            continue
        if eq:
            nxt = int(value.strip().replace("_", "").rstrip("uUlL"), 0)
        if name in result:
            raise AssertionError(f"duplicate enumerator {name!r}")
        result[name] = nxt
        nxt += 1
    return result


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


PE_LOADER_H = read("kernel/loader/pe_loader.h")
PE_LOADER_CPP = strip_comments(read("kernel/loader/pe_loader.cpp"))
EXEC_META_RS = read("kernel/loader/exec_meta_rust/src/lib.rs")
EXEC_META_H = read("kernel/loader/exec_meta_rust/include/exec_meta_rust.h")
PE_CONTRACT_CPP = read("tests/host/test_pe_parser_contract.cpp")


class PeStatusEnumBijectionContract(unittest.TestCase):
    def test_rust_prefix_and_image_enums_match_cpp_pe_status(self) -> None:
        cpp = parse_enum_map(PE_LOADER_H, r"enum\s+class\s+PeStatus\s*:\s*u8\s*\{(.*?)\};")
        rust_prefix = parse_enum_map(EXEC_META_RS, r"pub\s+enum\s+DuetosPePrefixStatus\s*\{(.*?)\}")
        rust_image = parse_enum_map(EXEC_META_RS, r"pub\s+enum\s+DuetosPeImageStatus\s*\{(.*?)\}")

        self.assertGreaterEqual(len(cpp), 19, f"unexpected PeStatus size: {cpp}")
        self.assertGreaterEqual(len(rust_prefix), 6, f"unexpected DuetosPePrefixStatus size: {rust_prefix}")
        self.assertGreaterEqual(len(rust_image), 13, f"unexpected DuetosPeImageStatus size: {rust_image}")

        for name, val in rust_prefix.items():
            self.assertIn(name, cpp, f"DuetosPePrefixStatus::{name} missing in PeStatus")
            self.assertEqual(
                val,
                cpp[name],
                f"discriminant mismatch for {name}: Rust DuetosPePrefixStatus={val}, C++ PeStatus={cpp[name]}",
            )

        for name, val in rust_image.items():
            self.assertIn(name, cpp, f"DuetosPeImageStatus::{name} missing in PeStatus")
            self.assertEqual(
                val,
                cpp[name],
                f"discriminant mismatch for {name}: Rust DuetosPeImageStatus={val}, C++ PeStatus={cpp[name]}",
            )

        # Explicitly pin ImageBaseOutOfRange vs Pe32ExecutionNotReady separation.
        self.assertEqual(cpp["ImageBaseOutOfRange"], rust_image["ImageBaseOutOfRange"])
        self.assertNotEqual(rust_image["ImageBaseOutOfRange"], cpp["Pe32ExecutionNotReady"])
        self.assertNotIn("Pe32ExecutionNotReady", rust_image)
        self.assertNotIn("ManagedClrImage", rust_image)

    def test_host_contract_enum_matches_cpp_pe_status(self) -> None:
        cpp = parse_enum_map(PE_LOADER_H, r"enum\s+class\s+PeStatus\s*:\s*u8\s*\{(.*?)\};")
        host = parse_enum_map(PE_CONTRACT_CPP, r"enum\s+class\s+PeContractStatus\s*:\s*u8\s*\{(.*?)\};")
        self.assertGreaterEqual(len(host), 13)
        for name, val in host.items():
            self.assertIn(name, cpp, f"PeContractStatus::{name} missing in PeStatus")
            self.assertEqual(
                val,
                cpp[name],
                f"discriminant mismatch for {name}: PeContractStatus={val}, C++ PeStatus={cpp[name]}",
            )

    def test_ffi_header_doc_matches_image_base_discriminant(self) -> None:
        cpp = parse_enum_map(PE_LOADER_H, r"enum\s+class\s+PeStatus\s*:\s*u8\s*\{(.*?)\};")
        want = cpp["ImageBaseOutOfRange"]
        self.assertRegex(
            EXEC_META_H,
            rf"\b{want}\s*=\s*ImageBaseOutOfRange\b",
            f"exec_meta_rust.h must document {want} = ImageBaseOutOfRange",
        )
        self.assertNotRegex(
            EXEC_META_H,
            r"\b17\s*=\s*ImageBaseOutOfRange\b",
            "stale 17 = ImageBaseOutOfRange comment in exec_meta_rust.h",
        )

    def test_pe_loader_translates_via_explicit_mapper_and_names_every_status(self) -> None:
        cpp = parse_enum_map(PE_LOADER_H, r"enum\s+class\s+PeStatus\s*:\s*u8\s*\{(.*?)\};")
        rust_image = parse_enum_map(EXEC_META_RS, r"pub\s+enum\s+DuetosPeImageStatus\s*\{(.*?)\}")

        mapper = function_body(PE_LOADER_CPP, "PeStatus PeStatusFromExecMeta(u32 status)")
        for name, val in rust_image.items():
            self.assertRegex(
                mapper,
                rf"\bcase\s+{val}u?\s*:\s*return\s+PeStatus::{re.escape(name)}\s*;",
                f"PeStatusFromExecMeta missing exact mapping {val} -> PeStatus::{name}",
            )
        self.assertNotIn("PeStatus::Pe32ExecutionNotReady", mapper)
        self.assertNotIn("PeStatus::ManagedClrImage", mapper)
        self.assertRegex(mapper, r"\bdefault\s*:\s*return\s+PeStatus::")

        for sig in (
            "PeStatus ParseHeaders(const u8* file, u64 file_len, PeHeaders& out,",
            "PeStatus ParseHeadersWithLen(const u8* hdr, u64 hdr_len, u64 total_file_len, PeHeaders& out,",
        ):
            body = function_body(PE_LOADER_CPP, sig)
            self.assertIn("PeStatusFromExecMeta(status)", body)
            self.assertNotIn("static_cast<PeStatus>(status)", body)

        names_fn = function_body(PE_LOADER_CPP, "const char* PeStatusName(PeStatus s)")
        for name in cpp:
            self.assertRegex(
                names_fn,
                rf'case\s+PeStatus::{re.escape(name)}\s*:\s*return\s+"{re.escape(name)}"\s*;',
                f"PeStatusName missing case for PeStatus::{name}",
            )


if __name__ == "__main__":
    unittest.main()
