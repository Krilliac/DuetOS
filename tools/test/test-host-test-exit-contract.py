#!/usr/bin/env python3
"""Every tests/host test that uses the counting EXPECT_* helpers must exit through them.

WHY
    host_test_helper.h's EXPECT_* macros only bump failure_count(); the
    process exit code (the only thing CTest reads) comes from
    duetos_host_test::finish_main() or an ASSERT_* that returns it. A test
    whose main() ends in a bare `return 0;` exits 0 with failed
    expectations, so CTest and CI stay green on a regression. Six tests did
    exactly that (ECDSA KAT, HPET overflow, SMBIOS Type 17, telemetry math,
    Files rename, redteam/purple).

RULE
    Fail any tests/host/test_*.c[pp] that pulls in host_test_helper.h
    (directly or via a tests/host header that includes it), uses EXPECT_*,
    and whose main() body neither RETURNS finish_main(...) nor reads
    failure_count(). Only main() counts: a helper function that returns
    finish_main, or a failure_count() read elsewhere in the TU, does not
    reach the exit code when main() ends in `return 0;`. A helper-using
    TU with EXPECT_* and no main() at all is a violation too.

KNOWN LIMITS
    Only top-level tests/host/test_*.c[pp] and tests/host/*.h are scanned.
    assert()-only tests are out of scope for this gate. A main() that reads
    failure_count() but still returns 0 regardless passes (the read is
    taken as the exit decision).

USAGE
    python3 tools/test/test-host-test-exit-contract.py [--root <repo>]

EXIT
    0  every helper-using test exits through finish_main/failure_count
    1  a violation, a vacuous scan, or the built-in fixture self-check failed
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

HELPER = "host_test_helper.h"
INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)
EXPECT_RE = re.compile(r"\bEXPECT_(?:TRUE|FALSE|EQ|NE|STREQ)\s*\(")
# Searched in main()'s body only. finish_main must be RETURNED (a discarded
# call still exits 0); failure_count() is accepted for hand-rolled exits such
# as `return failure_count() ? 1 : 0;` or `if (failure_count() == 0) return 0;`.
EXIT_RE = re.compile(r"\breturn\b[^;]*\bfinish_main\s*\(|\bfailure_count\s*\(")
MAIN_RE = re.compile(r"\bint\s+main\s*\(")
NUMBER_TOKEN_RE = re.compile(r"[0-9A-Za-z_'.]*$")
RAW_STRING_RE = re.compile(r'R"([^()\\\s]{0,16})\(')


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def code_only(text: str) -> str:
    """Drop comments and blank out string/char literal contents, so braces,
    quotes and identifiers inside them cannot move main()'s boundaries."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            out.append(" ")
            continue
        ch = text[i]
        if ch == "R" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            raw = RAW_STRING_RE.match(text, i)
            if raw:
                close = ")" + raw.group(1) + '"'
                end = text.find(close, raw.end())
                i = n if end < 0 else end + len(close)
                out.append('""')
                continue
        if ch == "'":
            # C++14 digit separator (1'000, 0xFF'FF): the token before it is a number.
            token = NUMBER_TOKEN_RE.search(text[max(0, i - 64) : i]).group(0)
            if token[:1].isdigit():
                out.append(ch)
                i += 1
                continue
        if ch in ("\"", "'"):
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(ch + ch)
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def main_body(code: str) -> str | None:
    """The brace-balanced body of `int main(...)` in literal-free code, or None."""
    match = MAIN_RE.search(code)
    if match is None:
        return None
    depth = 1
    i = match.end()
    while i < len(code) and depth > 0:  # skip the parameter list
        depth += {"(": 1, ")": -1}.get(code[i], 0)
        i += 1
    open_brace = code.find("{", i)
    if open_brace < 0 or code[i:open_brace].strip():
        return None  # a declaration, not a definition
    depth = 0
    for j in range(open_brace, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return code[open_brace : j + 1]
    return None


def included_names(text: str) -> set[str]:
    return {Path(inc).name for inc in INCLUDE_RE.findall(strip_comments(text))}


def helper_headers(host_dir: Path) -> set[str]:
    """tests/host headers that (transitively) include host_test_helper.h."""
    headers = {p.name: p.read_text(encoding="utf-8", errors="replace") for p in host_dir.glob("*.h")}
    reach = {HELPER}
    changed = True
    while changed:
        changed = False
        for name, text in headers.items():
            if name not in reach and included_names(text) & reach:
                reach.add(name)
                changed = True
    return reach


def uses_helper(text: str, reach: set[str]) -> bool:
    return bool(included_names(text) & reach)


def violates(text: str, reach: set[str]) -> bool:
    if not uses_helper(text, reach):
        return False
    code = code_only(text)
    if not EXPECT_RE.search(code):
        return False  # ASSERT_* alone already returns finish_main on failure
    body = main_body(code)
    return body is None or not EXIT_RE.search(body)


FIXTURES = (
    ('#include "host_test_helper.h"\nint main(){ EXPECT_TRUE(1 == 2); return 0; }\n', True),
    ('#include "host_test_helper.h"\n// finish_main( only in a comment\nint main(){ EXPECT_EQ(1, 2); return 0; }\n', True),
    ('#include "wrapper.h"\nint main(){ EXPECT_NE(1, 1); return 0; }\n', True),
    ('#include "host_test_helper.h"\nint main(){ EXPECT_TRUE(1); return ::duetos_host_test::finish_main("x"); }\n', False),
    ('#include "host_test_helper.h"\nint main(){ EXPECT_TRUE(1); return ::duetos_host_test::failure_count() ? 1 : 0; }\n', False),
    ('#include "host_test_helper.h"\nint main(){ ASSERT_TRUE(1); return 0; }\n', False),
    ('#include <cassert>\nint main(){ return 0; }\n', False),
    # A convenience EXPECT_ macro does not exempt the file.
    ('#include "host_test_helper.h"\n#define EXPECT_OWN(x) EXPECT_TRUE(x)\nint main(){ EXPECT_OWN(1); return 0; }\n', True),
    # A discarded finish_main result still exits 0.
    ('#include "host_test_helper.h"\nint main(){ EXPECT_TRUE(0); ::duetos_host_test::finish_main("x"); return 0; }\n', True),
    # The exit must be main()'s own: a helper that returns finish_main does not
    # reach the exit code when main() discards it and returns 0.
    ('#include "host_test_helper.h"\nstatic int run(){ EXPECT_TRUE(0); return ::duetos_host_test::finish_main("x"); }\n'
     'int main(){ run(); return 0; }\n', True),
    # Nor does main() returning such a helper's value count: the gate reads main() only.
    ('#include "host_test_helper.h"\nstatic int run(){ EXPECT_TRUE(0); return ::duetos_host_test::finish_main("x"); }\n'
     'int main(){ return run(); }\n', True),
    # failure_count() read outside main() does not change main()'s exit code.
    ('#include "host_test_helper.h"\nstatic void report(){ std::printf("%d", ::duetos_host_test::failure_count()); }\n'
     'int main(){ EXPECT_TRUE(0); report(); return 0; }\n', True),
    # No main() in the TU: nothing proves the exit, so it is a violation.
    ('#include "host_test_helper.h"\nstatic void check(){ EXPECT_TRUE(0); }\n', True),
    # A hand-rolled main()-scoped failure_count() exit is accepted.
    ('#include "host_test_helper.h"\nint main(){ EXPECT_TRUE(1);\n'
     '  if (::duetos_host_test::failure_count() == 0) { return 0; }\n  return 1; }\n', False),
    # Braces and quotes inside literals do not end main() early.
    ('#include "host_test_helper.h"\nint main(int argc, char** argv){ (void)argc; (void)argv; EXPECT_TRUE(1);\n'
     '  std::puts("}"); char c = \'}\'; (void)c; int k = 1\'000; (void)k;\n'
     '  return ::duetos_host_test::finish_main("x"); }\n', False),
)


def self_check() -> list[str]:
    reach = {HELPER, "wrapper.h"}
    errors = []
    for index, (text, expected) in enumerate(FIXTURES):
        if violates(text, reach) != expected:
            errors.append(f"fixture {index}: expected violates={expected}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()

    errors = self_check()
    if errors:
        for err in errors:
            print(f"FAIL (self-check): {err}")
        return 1

    host_dir = args.root / "tests" / "host"
    reach = helper_headers(host_dir)
    sources = sorted(list(host_dir.glob("test_*.cpp")) + list(host_dir.glob("test_*.c")))
    helper_users = 0
    bad = []
    for src in sources:
        text = src.read_text(encoding="utf-8", errors="replace")
        if uses_helper(text, reach):
            helper_users += 1
        if violates(text, reach):
            bad.append(src.relative_to(args.root).as_posix())

    if helper_users == 0:
        print(f"FAIL: no tests/host source includes {HELPER}; the scan is vacuous (wrong --root?)")
        return 1
    for path in bad:
        print(f"FAIL: {path}: uses EXPECT_* but its main() never returns finish_main() or reads "
              "failure_count(); failed expectations cannot change its exit code")
    if bad:
        return 1
    print(f"PASS: {helper_users} helper-using host tests all exit from main() through finish_main/failure_count")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
