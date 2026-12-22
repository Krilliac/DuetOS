#!/usr/bin/env python3
"""Contract: a JS String value always has a string behind it.

WHY
    js::MakeString returns nullptr when the page's script memory is full.
    `JsValue::Str(js::MakeString(...))` turned that null into a value of type
    String and reported success, so the next consumer that trusts the type
    (parseInt did) read through address 0 in kernel context. js::MakeStrVal
    does the same copy and returns ErrorCode::OutOfMemory instead.

CHECKS (comments stripped)
    - no file under kernel/web (self-tests aside) wraps a MakeString call directly in
      JsValue::Str;
    - js::MakeStrVal has callers in the DOM bindings (a scan that finds
      nothing to look at proves nothing).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WRAPPED = re.compile(r"\bJsValue::Str\s*\(\s*(?:\w+\s*::\s*)*MakeString\s*\(")
CHECKED = re.compile(r"\bMakeStrVal\s*\(")


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


class JsStringProducerContract(unittest.TestCase):
    def setUp(self) -> None:
        self.sources = {
            p.relative_to(ROOT).as_posix(): strip_comments(p.read_text(encoding="utf-8"))
            for p in sorted((ROOT / "kernel" / "web").rglob("*"))
            if p.suffix in {".cpp", ".h"} and "selftest" not in p.name
        }

    def test_no_unchecked_string_value(self) -> None:
        hits = [
            f"{name}:{text.count(chr(10), 0, m.start()) + 1}"
            for name, text in self.sources.items()
            for m in WRAPPED.finditer(text)
        ]
        self.assertEqual(hits, [], "use js::MakeStrVal: MakeString is null when the arena is full")

    def test_bindings_use_the_checked_helper(self) -> None:
        for name in ("kernel/web/js_dom.cpp", "kernel/web/js_dom_cssom.cpp"):
            self.assertGreaterEqual(len(CHECKED.findall(self.sources[name])), 5, name)

    def test_pattern_catches_the_defect(self) -> None:
        self.assertRegex("return JsValue::Str(js::MakeString(I.arena, v, n));", WRAPPED)
        self.assertRegex("x = JsValue::Str(\n    MakeString(a, s, n));", WRAPPED)


if __name__ == "__main__":
    unittest.main()
