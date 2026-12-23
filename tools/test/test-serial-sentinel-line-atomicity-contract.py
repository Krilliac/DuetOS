#!/usr/bin/env python3
"""Contract: CI-grepped serial lines are emitted atomically.

CI run 49286388108 (PR #495, ring3 4 vCPU) failed with
"missing_completion" although the kernel reached the end of the smoke
profile. The BSP timer IRQ wrote "[tick-irq] g_ticks=" with one lock
acquisition, a peer CPU then printed the whole boot report, and the
BSP's hex tail landed in front of the completion sentinel:
"0x0000000000000dac[smoke] profile=ring3 complete". The strict verifier
matches the sentinel anchored, so the boot was rejected.

This test pins the three halves of the fix:
  * the [tick-irq] heartbeat is one SerialLineGuard scope;
  * the smoke progress lines are guarded too;
  * the completion sentinel starts with "\\n" inside its guard, so a
    partial line from any other unguarded writer cannot prefix it.

It also pins the [net/tcp-selftest] verdict lines (three writes each) as
guarded: CI job 156111096176 logged
"[net/tcp-selftest] PASS ([env/sci] PWRBTN_STS latched", the SCI handler's
power-button sentinel written into the middle of an unguarded verdict line,
and env-powerbtn-smoke.sh (then anchored at line start) missed it.

Checks run on a C++ token stream (comments stripped; braces and newlines
inside comments or literals never confuse lexical scopes). Each pinned line
must have a live SerialLineGuard variable declaration open before its first
write, no early exit or scope close before completion, and an unconditional
newline-terminated write call before the guard closes. The aarch64 table pins
the multi-write lines qemu-aarch64-smoke.sh greps across write boundaries
(e.g. "[smp] ${SMP} CPUs online"). Lines printed after SerialEnterPanicMode
(hw/panic.cpp) are not pinned: the console lock is bypassed in panic mode, so
a guard there is a no-op.
"""

from __future__ import annotations

import re
import unittest
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
# A guard further above than this is some other block, not this line's.
MAX_GUARD_DISTANCE = 400
WRITE_FN_NAMES = frozenset({"SerialWrite", "ConsoleWrite"})
PUTC_FN_NAMES = frozenset({"SerialWriteByte", "SerialPutc", "ConsolePutc"})
STRING_PREFIXES = ("u8", "u", "U", "L")
IOMMU_REFUSAL_LITERALS = (
    '"[iommu] domain create FAILED bdf="',
    '"[iommu] alias domain create FAILED bdf="',
    '"[iommu] domain REFUSED (PCI rescan in flight) bdf="',
    '"[iommu] domain REFUSED (untrusted bridge topology) bdf="',
    '"[iommu] domain REFUSED (requester id shared with another function) bdf="',
)


@dataclass(frozen=True)
class Token:
    kind: str  # IDENT, STR, CHAR, NUM, PUNCT, PREPROC
    text: str
    start: int
    end: int
    disabled: bool = False  # True inside #if 0


def _read_quoted(text: str, start: int, quote: str) -> int:
    """Return index just past the closing quote, skipping backslash escapes."""
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        if ch == "\n":
            raise ValueError(f"unterminated {quote} literal at offset {start}")
        i += 1
    raise ValueError(f"unterminated {quote} literal at offset {start}")


def _read_raw_string(text: str, r_pos: int) -> int:
    """Return index just past R\"delim(...)delim\" starting at 'R'."""
    assert text[r_pos : r_pos + 2] == 'R"'
    delim_end = text.find("(", r_pos + 2)
    if delim_end == -1:
        raise ValueError(f"unterminated raw string delimiter at offset {r_pos}")
    delim = text[r_pos + 2 : delim_end]
    closing = f'){delim}"'
    end_pos = text.find(closing, delim_end + 1)
    if end_pos == -1:
        raise ValueError(f"unterminated raw string literal at offset {r_pos}")
    return end_pos + len(closing)


def _skip_line_comment(text: str, start: int) -> int:
    """Return index just past a `//` comment, following trailing `\\` line splices."""
    n = len(text)
    pos = start + 2
    while pos < n:
        nl = text.find("\n", pos)
        if nl == -1:
            return n
        line_end = nl - 1 if (nl > pos and text[nl - 1] == "\r") else nl
        if line_end > pos and text[line_end - 1] == "\\":
            pos = nl + 1
            continue
        return nl + 1
    return n


def _scan_directive(text: str, start: int) -> tuple[int, str]:
    """Scan a preprocessor directive starting at `#`, returning `(end_idx, clean_text)`."""
    n = len(text)
    j = start
    out: list[str] = []
    while j < n:
        ch = text[j]
        if ch == "\\" and j + 1 < n and text[j + 1] in "\r\n":
            j += 2 if text[j + 1] == "\n" else (3 if j + 2 < n and text[j + 2] == "\n" else 2)
            out.append(" ")
            continue
        if ch.isdigit():
            k = j + 1
            while k < n and (text[k].isalnum() or text[k] in "._'"):
                k += 1
            out.append(text[j:k])
            j = k
            continue
        if ch == "R" and j + 1 < n and text[j + 1] == '"':
            # Raw string `R"..."` or prefixed `u8R"..."` / `uR"..."` / `UR"..."` / `LR"..."`.
            ok = j == start or not (text[j - 1].isalnum() or text[j - 1] == "_")
            if not ok:
                for pref in STRING_PREFIXES:
                    plen = len(pref)
                    if j >= plen and text[j - plen : j] == pref and (
                        j - plen == start or not (text[j - plen - 1].isalnum() or text[j - plen - 1] == "_")
                    ):
                        ok = True
                        break
            if ok:
                end = _read_raw_string(text, j)
                out.append(text[j:end])
                j = end
                continue
        if ch in ('"', "'"):
            end = _read_quoted(text, j, ch)
            out.append(text[j:end])
            j = end
            continue
        if text[j : j + 2] == "/*":
            end = text.find("*/", j + 2)
            if end == -1:
                raise ValueError(f"unterminated block comment in directive at offset {j}")
            out.append(" ")
            j = end + 2
            continue
        if text[j : j + 2] == "//":
            j = _skip_line_comment(text, j)
            if j > start and text[j - 1] == "\n":
                j -= 1
            break
        if ch == "\n":
            break
        out.append(ch)
        j += 1
    return (j, " ".join("".join(out).split()))


def _eval_trivial_pp_const(expr: str) -> bool | None:
    """Evaluate constant #if/#elif conditions (`0`, `1`, `false`, `true`, `!0`, `!1`), else None."""
    def strip_parens(s: str) -> str:
        s = s.strip()
        while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
            depth = 0
            for idx, c in enumerate(s):
                depth += (1 if c == "(" else -1 if c == ")" else 0)
                if depth == 0:
                    if idx == len(s) - 1:
                        s = s[1:-1].strip()
                    else:
                        return s
                    break
            else:
                return s
        return s

    s = strip_parens(expr)
    negate = False
    while s.startswith("!"):
        negate = not negate
        s = strip_parens(s[1:])
    val: bool | None = None
    if s in ("false", "true"):
        val = s == "true"
    elif re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+)[uUlL]*", s):
        val = int(s.rstrip("uUlL"), 0) != 0
    return None if val is None else ((not val) if negate else val)


def _directive_keyword_and_rest(clean: str) -> tuple[str, str]:
    body = clean.lstrip()
    if body.startswith("#"):
        body = body[1:].lstrip()
    m = re.match(r"([A-Za-z_]\w*)(.*)", body, re.DOTALL)
    if not m:
        return ("", "")
    return (m.group(1), m.group(2).strip())


def tokenize_cpp(text: str) -> list[Token]:
    """Tokenize C++ source, stripping comments and tracking constant #if 0 / #if 1 branches."""
    tokens: list[Token] = []
    # Stack entries: (branch_taken_in_chain, current_branch_disabled)
    pp_stack: list[tuple[bool, bool]] = []
    i = 0
    n = len(text)
    line_start = True

    while i < n:
        ch = text[i]

        if ch in " \t\r\f\v":
            i += 1
            continue
        if ch == "\n":
            i += 1
            line_start = True
            continue

        # Line comment (follows trailing `\` line splices)
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i = _skip_line_comment(text, i)
            line_start = True
            continue

        # Block comment
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise ValueError(f"unterminated block comment at offset {i}")
            i = end + 2
            continue

        # Preprocessor directive at start of line
        if ch == "#" and line_start:
            start = i
            j, clean = _scan_directive(text, start)
            kw, rest = _directive_keyword_and_rest(clean)
            if kw == "if":
                cond = _eval_trivial_pp_const(rest)
                if cond is False:
                    pp_stack.append((False, True))
                elif cond is True:
                    pp_stack.append((True, False))
                else:
                    pp_stack.append((False, False))
            elif kw in ("ifdef", "ifndef"):
                pp_stack.append((False, False))
            elif kw == "elif":
                if pp_stack:
                    taken, _ = pp_stack[-1]
                    if taken:
                        pp_stack[-1] = (True, True)
                    else:
                        cond = _eval_trivial_pp_const(rest)
                        if cond is False:
                            pp_stack[-1] = (False, True)
                        elif cond is True:
                            pp_stack[-1] = (True, False)
                        else:
                            pp_stack[-1] = (False, False)
            elif kw == "else":
                if pp_stack:
                    taken, _ = pp_stack[-1]
                    pp_stack[-1] = (True, taken)
            elif kw == "endif":
                if pp_stack:
                    pp_stack.pop()
            disabled = any(frame_disabled for _, frame_disabled in pp_stack)
            tokens.append(Token("PREPROC", clean, start, j, disabled=disabled))
            i = j + 1 if j < n and text[j] == "\n" else j
            line_start = True
            continue

        line_start = False
        disabled = any(frame_disabled for _, frame_disabled in pp_stack)

        # Prefixed raw string literal or string/char literal
        matched_lit = False
        for pref in STRING_PREFIXES:
            plen = len(pref)
            if text.startswith(pref, i):
                if i + plen + 1 < n and text[i + plen : i + plen + 2] == 'R"':
                    end = _read_raw_string(text, i + plen)
                    tokens.append(Token("STR", text[i:end], i, end, disabled=disabled))
                    i = end
                    matched_lit = True
                    break
                if i + plen < n and text[i + plen] == '"':
                    end = _read_quoted(text, i + plen, '"')
                    tokens.append(Token("STR", text[i:end], i, end, disabled=disabled))
                    i = end
                    matched_lit = True
                    break
                if i + plen < n and text[i + plen] == "'":
                    end = _read_quoted(text, i + plen, "'")
                    tokens.append(Token("CHAR", text[i:end], i, end, disabled=disabled))
                    i = end
                    matched_lit = True
                    break
        if matched_lit:
            continue

        # Unprefixed raw string literal
        if ch == "R" and i + 1 < n and text[i + 1] == '"':
            end = _read_raw_string(text, i)
            tokens.append(Token("STR", text[i:end], i, end, disabled=disabled))
            i = end
            continue

        # Ordinary string literal
        if ch == '"':
            end = _read_quoted(text, i, '"')
            tokens.append(Token("STR", text[i:end], i, end, disabled=disabled))
            i = end
            continue

        # Char literal
        if ch == "'":
            end = _read_quoted(text, i, "'")
            tokens.append(Token("CHAR", text[i:end], i, end, disabled=disabled))
            i = end
            continue

        # Identifier
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append(Token("IDENT", text[i:j], i, j, disabled=disabled))
            i = j
            continue

        # Numeric literal (handles hex/bin/oct/float/digit separators/suffixes)
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "._'"):
                j += 1
            tokens.append(Token("NUM", text[i:j], i, j, disabled=disabled))
            i = j
            continue

        # Two-character punctuators relevant to C++ parsing
        if i + 1 < n and text[i : i + 2] in ("::", "->", "&&", "||", "==", "!=", "<=", ">=", "<<", ">>", "++", "--"):
            tokens.append(Token("PUNCT", text[i : i + 2], i, i + 2, disabled=disabled))
            i += 2
            continue

        tokens.append(Token("PUNCT", ch, i, i + 1, disabled=disabled))
        i += 1

    return tokens


def _decode_escape(inner: str, pos: int) -> tuple[str, int]:
    """Decode one C++ escape sequence starting after the backslash at `pos`."""
    if pos >= len(inner):
        return ("\\", pos)
    esc = inner[pos]
    simple = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "'": "'",
        "a": "\a",
        "b": "\b",
        "f": "\f",
        "v": "\v",
        "?": "?",
    }
    if esc in simple:
        return (simple[esc], pos + 1)
    if esc == "x":
        j = pos + 1
        while j < len(inner) and inner[j] in "0123456789abcdefABCDEF":
            j += 1
        if j > pos + 1:
            return (chr(int(inner[pos + 1 : j], 16) & 0xFF), j)
        return ("x", pos + 1)
    if esc in "01234567":
        j = pos
        while j < len(inner) and j < pos + 3 and inner[j] in "01234567":
            j += 1
        return (chr(int(inner[pos:j], 8) & 0xFF), j)
    return (esc, pos + 1)


def decode_cpp_string_literal(raw: str) -> str:
    """Decode a C++ string literal token into its runtime character sequence."""
    s = raw
    for pref in STRING_PREFIXES:
        if s.startswith(pref) and (s[len(pref) :].startswith('"') or s[len(pref) :].startswith('R"')):
            s = s[len(pref) :]
            break
    if s.startswith('R"'):
        open_paren = s.index("(")
        delim = s[2:open_paren]
        return s[open_paren + 1 : len(s) - len(delim) - 2]
    assert s.startswith('"') and s.endswith('"')
    inner = s[1:-1]
    out: list[str] = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\":
            ch, i = _decode_escape(inner, i + 1)
            out.append(ch)
        else:
            out.append(inner[i])
            i += 1
    return "".join(out)


def decode_cpp_char_literal(raw: str) -> str:
    """Decode a C++ character literal token."""
    s = raw
    for pref in STRING_PREFIXES:
        if s.startswith(pref) and s[len(pref) :].startswith("'"):
            s = s[len(pref) :]
            break
    assert s.startswith("'") and s.endswith("'")
    inner = s[1:-1]
    if inner.startswith("\\"):
        ch, _ = _decode_escape(inner, 1)
        return ch
    return inner


def _build_delimiter_maps(
    tokens: list[Token],
) -> tuple[dict[int, int], dict[int, int], list[tuple[int, int]]]:
    """Build balanced {} and () maps and each token's innermost enclosing block."""
    brace_map: dict[int, int] = {}
    paren_map: dict[int, int] = {}
    brace_stack: list[int] = []
    paren_stack: list[int] = []
    enclosing_open: list[int] = [-1] * len(tokens)

    for idx, tok in enumerate(tokens):
        if tok.disabled:
            continue
        if tok.kind == "PUNCT" and tok.text == "{":
            enclosing_open[idx] = brace_stack[-1] if brace_stack else -1
            brace_stack.append(idx)
        elif tok.kind == "PUNCT" and tok.text == "}":
            if brace_stack:
                open_idx = brace_stack.pop()
                brace_map[open_idx] = idx
                enclosing_open[idx] = open_idx
        elif tok.kind == "PUNCT" and tok.text == "(":
            enclosing_open[idx] = brace_stack[-1] if brace_stack else -1
            paren_stack.append(idx)
        elif tok.kind == "PUNCT" and tok.text == ")":
            enclosing_open[idx] = brace_stack[-1] if brace_stack else -1
            if paren_stack:
                paren_map[paren_stack.pop()] = idx
        else:
            enclosing_open[idx] = brace_stack[-1] if brace_stack else -1

    enclosing_block: list[tuple[int, int]] = []
    n = len(tokens)
    for open_idx in enclosing_open:
        if open_idx == -1:
            enclosing_block.append((-1, n))
        else:
            enclosing_block.append((open_idx, brace_map.get(open_idx, n)))
    return brace_map, paren_map, enclosing_block


def _enclosing_blocks(idx: int, enclosing_block: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return enclosing (open, close) blocks from innermost to file scope."""
    chain: list[tuple[int, int]] = []
    cur = idx
    while True:
        blk = enclosing_block[cur]
        chain.append(blk)
        if blk[0] == -1:
            break
        cur = blk[0]
    return chain


def _is_non_statement_block(tokens: list[Token], open_brace_idx: int) -> bool:
    """True if `{` at `open_brace_idx` opens a namespace/class/struct/union/enum/extern body."""
    if open_brace_idx <= 0:
        return True
    i = open_brace_idx - 1
    # Walk backwards over qualifiers, names, base lists, `extern "C"`, etc. up to a statement/decl boundary.
    while i >= 0:
        tok = tokens[i]
        if tok.kind == "PREPROC":
            i -= 1
            continue
        if tok.kind == "PUNCT" and tok.text in (";", "{", "}"):
            return False
        if tok.kind == "PUNCT" and tok.text == ")":
            # Likely a function/control/lambda header, not namespace/class.
            return False
        if tok.kind == "IDENT" and tok.text in ("namespace", "class", "struct", "union", "enum", "extern"):
            return True
        i -= 1
    return False


def _skip_trailing_attribute_backward(tokens: list[Token], i: int) -> int:
    """If `tokens` ends a C++11 `[[...]]` attribute at `i`, return index before `[[`, else `i`."""
    if (
        i < 3
        or tokens[i].kind != "PUNCT"
        or tokens[i].text != "]"
        or tokens[i - 1].kind != "PUNCT"
        or tokens[i - 1].text != "]"
    ):
        return i
    depth = 0
    j = i
    while j >= 0:
        if tokens[j].kind == "PUNCT" and tokens[j].text == "]":
            depth += 1
        elif tokens[j].kind == "PUNCT" and tokens[j].text == "[":
            depth -= 1
            if depth == 0:
                if j + 1 < i and tokens[j + 1].kind == "PUNCT" and tokens[j + 1].text == "[":
                    return j - 1
                return i
        j -= 1
    return i


def _is_function_or_lambda_body(tokens: list[Token], open_brace_idx: int, paren_map: dict[int, int]) -> bool:
    """True if `{` at `open_brace_idx` is a function or lambda body (not an if/for/while/switch/plain block)."""
    if open_brace_idx <= 0:
        return False
    close_to_open_paren = {cp: op for op, cp in paren_map.items()}

    def skip_qualifiers(idx: int) -> int:
        while idx >= 0:
            if tokens[idx].kind == "PREPROC":
                idx -= 1
                continue
            if tokens[idx].kind == "IDENT" and tokens[idx].text in (
                "const",
                "volatile",
                "noexcept",
                "override",
                "final",
                "mutable",
                "constexpr",
                "consteval",
                "static",
            ):
                idx -= 1
                continue
            if tokens[idx].kind == "PUNCT" and tokens[idx].text in ("&", "&&"):
                idx -= 1
                continue
            new_idx = _skip_trailing_attribute_backward(tokens, idx)
            if new_idx != idx:
                idx = new_idx
                continue
            if tokens[idx].kind == "PUNCT" and tokens[idx].text == ")" and idx in close_to_open_paren:
                op = close_to_open_paren[idx]
                prev = op - 1
                while prev >= 0 and tokens[prev].kind == "PREPROC":
                    prev -= 1
                if prev >= 0 and tokens[prev].kind == "IDENT" and tokens[prev].text in ("noexcept", "requires"):
                    idx = prev - 1
                    continue
            break
        return idx

    i = skip_qualifiers(open_brace_idx - 1)
    # Handle trailing return type `-> T {` for lambdas/functions.
    if i >= 0 and not (tokens[i].kind == "PUNCT" and tokens[i].text in (";", "{", "}", ")", "]")):
        j = i
        nest = 0
        while j >= 0:
            if tokens[j].kind == "PUNCT" and tokens[j].text in (")", "]"):
                nest += 1
            elif tokens[j].kind == "PUNCT" and tokens[j].text in ("(", "["):
                if nest == 0:
                    break
                nest -= 1
            elif nest == 0 and tokens[j].kind == "PUNCT" and tokens[j].text in (";", "{", "}", "->"):
                break
            j -= 1
        if j >= 0 and tokens[j].kind == "PUNCT" and tokens[j].text == "->":
            i = skip_qualifiers(j - 1)
    if i < 0:
        return False
    # Parameterless lambda: `[captures] [qualifiers/attrs] [-> T] { ... }`
    if tokens[i].kind == "PUNCT" and tokens[i].text == "]":
        return True
    # C++20 generic parameterless lambda: `[captures]<typename T> [qualifiers/attrs] { ... }`
    if tokens[i].kind == "PUNCT" and tokens[i].text == ">":
        depth = 0
        j = i
        while j >= 0:
            if tokens[j].kind == "PUNCT" and tokens[j].text == ">":
                depth += 1
            elif tokens[j].kind == "PUNCT" and tokens[j].text == "<":
                depth -= 1
                if depth == 0:
                    k = j - 1
                    while k >= 0 and tokens[k].kind == "PREPROC":
                        k -= 1
                    if k >= 0 and tokens[k].kind == "PUNCT" and tokens[k].text == "]":
                        return True
                    break
            j -= 1
    if tokens[i].kind != "PUNCT" or tokens[i].text != ")":
        return False
    open_paren = close_to_open_paren.get(i)
    if open_paren is None:
        return False
    k = open_paren - 1
    while k >= 0 and tokens[k].kind == "PREPROC":
        k -= 1
    if k >= 0 and tokens[k].kind == "IDENT" and tokens[k].text == "constexpr":
        k -= 1
    if k >= 0 and tokens[k].kind == "IDENT" and tokens[k].text in ("if", "for", "while", "switch", "catch"):
        return False
    return True


def _guard_encloses_site_in_same_function(
    tokens: list[Token],
    paren_map: dict[int, int],
    guard_block: tuple[int, int],
    site_blocks: list[tuple[int, int]],
) -> bool:
    """True iff `guard_block` is a real statement/function block enclosing the site without crossing a function boundary."""
    g_open, _g_close = guard_block
    if g_open == -1 or _is_non_statement_block(tokens, g_open):
        return False
    if guard_block not in site_blocks:
        return False
    # Walk from innermost site block out to `guard_block`; none of the strictly inner blocks may be a function/lambda body.
    for blk in site_blocks:
        if blk == guard_block:
            return True
        if _is_function_or_lambda_body(tokens, blk[0], paren_map):
            return False
    return False


def _is_statement_boundary(tokens: list[Token], idx: int) -> bool:
    """Return True if token `idx` can start a standalone statement."""
    if idx == 0:
        return True
    prev = tokens[idx - 1]
    if prev.kind == "PREPROC":
        return True
    if prev.kind == "PUNCT" and prev.text in ("{", "}", ";", ":"):
        return True
    return False


def _skip_leading_attributes(tokens: list[Token], idx: int, limit: int) -> int:
    """Advance past zero or more leading C++11 `[[...]]` attribute specifiers."""
    while (
        idx + 1 < limit
        and tokens[idx].kind == "PUNCT"
        and tokens[idx].text == "["
        and tokens[idx + 1].kind == "PUNCT"
        and tokens[idx + 1].text == "["
    ):
        depth = 0
        j = idx
        closed = False
        while j < limit:
            if tokens[j].kind == "PUNCT" and tokens[j].text == "[":
                depth += 1
            elif tokens[j].kind == "PUNCT" and tokens[j].text == "]":
                depth -= 1
                if depth == 0:
                    j += 1
                    closed = True
                    break
            j += 1
        if not closed:
            break
        idx = j
    return idx


def _find_guard_declarations(tokens: list[Token]) -> list[tuple[int, int]]:
    """Return (decl_start_idx, decl_semi_idx) for every live SerialLineGuard variable."""
    guards: list[tuple[int, int]] = []
    n = len(tokens)
    i = 0
    while i < n:
        tok = tokens[i]
        if tok.disabled or not _is_statement_boundary(tokens, i):
            i += 1
            continue
        j = _skip_leading_attributes(tokens, i, n)
        if j < n and tokens[j].kind == "PUNCT" and tokens[j].text == "::":
            j += 1
        while (
            j + 1 < n
            and tokens[j].kind == "IDENT"
            and tokens[j + 1].kind == "PUNCT"
            and tokens[j + 1].text == "::"
        ):
            j += 2
        if j + 2 < n and tokens[j].kind == "IDENT" and tokens[j].text == "SerialLineGuard":
            var_tok = tokens[j + 1]
            if var_tok.kind == "IDENT" and not var_tok.disabled:
                k = j + 2
                # Accept `SerialLineGuard line;` or `SerialLineGuard line{};`
                if (
                    k + 2 < n
                    and tokens[k].kind == "PUNCT"
                    and tokens[k].text == "{"
                    and tokens[k + 1].kind == "PUNCT"
                    and tokens[k + 1].text == "}"
                    and tokens[k + 2].kind == "PUNCT"
                    and tokens[k + 2].text == ";"
                ):
                    guards.append((i, k + 2))
                    i = k + 3
                    continue
                if k < n and tokens[k].kind == "PUNCT" and tokens[k].text == ";":
                    guards.append((i, k))
                    i = k + 1
                    continue
        i += 1
    return guards


def _find_token_sequence(tokens: list[Token], needle_tokens: list[Token], start: int = 0, end: int | None = None) -> list[int]:
    """Find every live occurrence of `needle_tokens` in `tokens[start:end]`."""
    assert needle_tokens, "empty needle"
    sig = [(t.kind, t.text) for t in needle_tokens]
    m = len(sig)
    limit = len(tokens) if end is None else end
    hits: list[int] = []
    for i in range(start, limit - m + 1):
        window = tokens[i : i + m]
        if any(t.disabled for t in window):
            continue
        if [(t.kind, t.text) for t in window] == sig:
            hits.append(i)
    return hits


def _assert_no_pp_branch_split(case: unittest.TestCase, tokens: list[Token], start: int, end: int, what: str) -> None:
    """No #else/#elif/#endif exits the preprocessor branch opened before `start`."""
    pp_depth = 0
    for tok in tokens[start:end]:
        if tok.kind != "PREPROC":
            continue
        kw, _ = _directive_keyword_and_rest(tok.text)
        if kw in ("if", "ifdef", "ifndef"):
            pp_depth += 1
        elif kw in ("else", "elif"):
            case.assertGreater(pp_depth, 0, f"preprocessor {kw} splits guard before {what}")
        elif kw == "endif":
            case.assertGreater(pp_depth, 0, f"preprocessor endif splits guard before {what}")
            pp_depth -= 1


def _strip_outer_parens(expr: list[Token]) -> list[Token]:
    while len(expr) >= 2 and expr[0].kind == "PUNCT" and expr[0].text == "(" and expr[-1].kind == "PUNCT" and expr[-1].text == ")":
        depth = 0
        wraps_all = True
        for idx, tok in enumerate(expr):
            if tok.kind == "PUNCT" and tok.text == "(":
                depth += 1
            elif tok.kind == "PUNCT" and tok.text == ")":
                depth -= 1
                if depth == 0 and idx < len(expr) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            expr = expr[1:-1]
        else:
            break
    return expr


def _split_top_level_ternary(expr: list[Token]) -> tuple[list[Token], list[Token], list[Token]] | None:
    """Split `cond ? then_expr : else_expr` at nesting depth 0, or return None."""
    depth = 0
    q_idx = -1
    ternary_depth = 0
    for idx, tok in enumerate(expr):
        if tok.kind == "PUNCT" and tok.text in ("(", "[", "{"):
            depth += 1
        elif tok.kind == "PUNCT" and tok.text in (")", "]", "}"):
            depth -= 1
        elif depth == 0 and tok.kind == "PUNCT" and tok.text == "?":
            if q_idx == -1:
                q_idx = idx
            else:
                ternary_depth += 1
        elif depth == 0 and tok.kind == "PUNCT" and tok.text == ":" and q_idx != -1:
            if ternary_depth == 0:
                return (expr[:q_idx], expr[q_idx + 1 : idx], expr[idx + 1 :])
            ternary_depth -= 1
    return None


def _expr_unconditionally_ends_with_newline(expr: list[Token], is_putc: bool) -> bool:
    """True iff every evaluation path of `expr` is a literal ending in '\\n'."""
    expr = _strip_outer_parens(expr)
    if not expr:
        return False
    ternary = _split_top_level_ternary(expr)
    if ternary is not None:
        _, then_expr, else_expr = ternary
        return _expr_unconditionally_ends_with_newline(then_expr, is_putc) and _expr_unconditionally_ends_with_newline(
            else_expr, is_putc
        )
    if is_putc:
        return len(expr) == 1 and expr[0].kind == "CHAR" and decode_cpp_char_literal(expr[0].text) == "\n"
    if all(t.kind == "STR" for t in expr):
        combined = "".join(decode_cpp_string_literal(t.text) for t in expr)
        nul = combined.find("\x00")
        if nul != -1:
            combined = combined[:nul]
        return combined.endswith("\n")
    return False


def _is_unconditional_newline_write(stmt_tokens: list[Token]) -> bool:
    """True iff `stmt_tokens` is a direct SerialWrite/ConsoleWrite/Putc call ending in '\\n'."""
    if not stmt_tokens or stmt_tokens[-1].kind != "PUNCT" or stmt_tokens[-1].text != ";":
        return False
    body = stmt_tokens[:-1]
    i = 0
    n = len(body)
    if i < n and body[i].kind == "PUNCT" and body[i].text == "::":
        i += 1
    while i + 1 < n and body[i].kind == "IDENT" and body[i + 1].kind == "PUNCT" and body[i + 1].text == "::":
        i += 2
    if i >= n or body[i].kind != "IDENT":
        return False
    fn_name = body[i].text
    if fn_name in WRITE_FN_NAMES:
        is_putc = False
    elif fn_name in PUTC_FN_NAMES:
        is_putc = True
    else:
        return False
    if i + 2 >= n or body[i + 1].kind != "PUNCT" or body[i + 1].text != "(":
        return False
    if body[-1].kind != "PUNCT" or body[-1].text != ")":
        return False
    # Verify the opening '(' matches the final ')' so `SerialWrite("a"), SerialWrite("\n")` is not misparsed.
    depth = 0
    for idx in range(i + 1, n):
        if body[idx].kind == "PUNCT" and body[idx].text == "(":
            depth += 1
        elif body[idx].kind == "PUNCT" and body[idx].text == ")":
            depth -= 1
            if depth == 0:
                if idx != n - 1:
                    return False
                break
    arg_tokens = body[i + 2 : n - 1]
    return _expr_unconditionally_ends_with_newline(arg_tokens, is_putc)


def _advance_to_semicolon(tokens: list[Token], start: int, limit: int, paren_map: dict[int, int], brace_map: dict[int, int]) -> int:
    """Return index of the statement-terminating ';' at or after `start`, or `limit`."""
    i = start
    while i < limit:
        tok = tokens[i]
        if tok.kind == "PUNCT":
            if tok.text == ";":
                return i
            if tok.text == "(" and i in paren_map:
                i = paren_map[i] + 1
                continue
            if tok.text == "{" and i in brace_map:
                i = brace_map[i] + 1
                continue
        i += 1
    return limit


def _stmt_equals(stmt_tokens: list[Token], expected_tokens: list[Token]) -> bool:
    return [(t.kind, t.text) for t in stmt_tokens] == [(t.kind, t.text) for t in expected_tokens]


def _parse_statement(
    tokens: list[Token],
    start: int,
    limit: int,
    paren_map: dict[int, int],
    brace_map: dict[int, int],
    inner_loop_depth: int,
    inner_switch_depth: int,
    on_stmt: Callable[[int, int], None] | None = None,
) -> tuple[int, str, list[Token], str | None]:
    """Parse one C++ statement starting at `start` within `[start, limit)`.

    Returns `(next_idx, kind, stmt_tokens, forbidden_exit_reason)`.
    `kind` is one of: PREPROC, DISABLED, EMPTY, BLOCK, CONTROL, EXIT, LABEL, STMT.
    `stmt_tokens` has any leading `[[...]]` C++11 attributes stripped.
    When `on_stmt` is given, invokes `on_stmt(eff, semi)` for each reachable STMT.
    """
    tok = tokens[start]
    if tok.kind == "PREPROC":
        return (start + 1, "PREPROC", [tok], None)
    if tok.disabled:
        return (start + 1, "DISABLED", [tok], None)
    eff = _skip_leading_attributes(tokens, start, limit)
    if eff >= limit:
        return (limit, "STMT", tokens[start:limit], None)
    tok = tokens[eff]
    if tok.kind == "PUNCT" and tok.text == ";":
        return (eff + 1, "EMPTY", [tok], None)
    if tok.kind == "PUNCT" and tok.text == "{":
        close = brace_map.get(eff, limit)
        inner_end = min(close, limit)
        j = eff + 1
        exit_reason: str | None = None
        reachable = True
        local_pp_depth = 0
        while j < inner_end:
            j, sub_kind, sub_toks, sub_exit = _parse_statement(
                tokens,
                j,
                inner_end,
                paren_map,
                brace_map,
                inner_loop_depth,
                inner_switch_depth,
                on_stmt=on_stmt if reachable else None,
            )
            if sub_kind == "PREPROC":
                pkw, _ = _directive_keyword_and_rest(sub_toks[0].text)
                if pkw in ("if", "ifdef", "ifndef"):
                    local_pp_depth += 1
                elif pkw == "endif" and local_pp_depth > 0:
                    local_pp_depth -= 1
            elif sub_kind == "LABEL":
                reachable = True
            elif sub_kind == "EXIT" and local_pp_depth == 0:
                reachable = False
            if sub_exit is not None and exit_reason is None:
                exit_reason = sub_exit
        next_idx = close + 1 if close < limit else limit
        return (next_idx, "BLOCK", tokens[eff:next_idx], exit_reason)

    if tok.kind == "IDENT":
        kw = tok.text
        if kw in ("return", "goto"):
            semi = _advance_to_semicolon(tokens, eff + 1, limit, paren_map, brace_map)
            next_idx = min(semi + 1, limit)
            return (next_idx, "EXIT", tokens[eff:next_idx], f"early '{kw}'")
        if kw == "break":
            semi = _advance_to_semicolon(tokens, eff + 1, limit, paren_map, brace_map)
            next_idx = min(semi + 1, limit)
            reason = "early 'break'" if (inner_loop_depth == 0 and inner_switch_depth == 0) else None
            return (next_idx, "EXIT", tokens[eff:next_idx], reason)
        if kw == "continue":
            semi = _advance_to_semicolon(tokens, eff + 1, limit, paren_map, brace_map)
            next_idx = min(semi + 1, limit)
            reason = "early 'continue'" if inner_loop_depth == 0 else None
            return (next_idx, "EXIT", tokens[eff:next_idx], reason)
        if kw in ("if", "for", "while", "switch"):
            j = eff + 1
            if kw == "if" and j < limit and tokens[j].kind == "IDENT" and tokens[j].text == "constexpr":
                j += 1
            if j < limit and tokens[j].kind == "PUNCT" and tokens[j].text == "(" and j in paren_map:
                j = paren_map[j] + 1
            next_loop = inner_loop_depth + (1 if kw in ("for", "while") else 0)
            next_switch = inner_switch_depth + (1 if kw == "switch" else 0)
            if j >= limit:
                return (limit, "CONTROL", tokens[eff:limit], None)
            j, _, _, exit_reason = _parse_statement(
                tokens, j, limit, paren_map, brace_map, next_loop, next_switch, on_stmt=on_stmt
            )
            if kw == "if" and j < limit and tokens[j].kind == "IDENT" and tokens[j].text == "else":
                j += 1
                if j < limit:
                    j, _, _, else_exit = _parse_statement(
                        tokens, j, limit, paren_map, brace_map, inner_loop_depth, inner_switch_depth, on_stmt=on_stmt
                    )
                    if else_exit is not None and exit_reason is None:
                        exit_reason = else_exit
            return (j, "CONTROL", tokens[eff:j], exit_reason)
        if kw == "do":
            j = eff + 1
            if j >= limit:
                return (limit, "CONTROL", tokens[eff:limit], None)
            j, _, _, exit_reason = _parse_statement(
                tokens, j, limit, paren_map, brace_map, inner_loop_depth + 1, inner_switch_depth, on_stmt=on_stmt
            )
            if j < limit and tokens[j].kind == "IDENT" and tokens[j].text == "while":
                j += 1
                if j < limit and tokens[j].kind == "PUNCT" and tokens[j].text == "(" and j in paren_map:
                    j = paren_map[j] + 1
                if j < limit and tokens[j].kind == "PUNCT" and tokens[j].text == ";":
                    j += 1
            return (j, "CONTROL", tokens[eff:j], exit_reason)
        if kw in ("case", "default"):
            j = eff + 1
            while j < limit and not (tokens[j].kind == "PUNCT" and tokens[j].text == ":"):
                j += 1
            next_idx = min(j + 1, limit)
            return (next_idx, "LABEL", tokens[eff:next_idx], None)
        if eff + 1 < limit and tokens[eff + 1].kind == "PUNCT" and tokens[eff + 1].text == ":":
            return (eff + 2, "LABEL", tokens[eff : eff + 2], None)

    semi = _advance_to_semicolon(tokens, eff, limit, paren_map, brace_map)
    next_idx = min(semi + 1, limit)
    if on_stmt is not None and semi < limit:
        on_stmt(eff, semi)
    return (next_idx, "STMT", tokens[eff:next_idx], None)


@dataclass(frozen=True)
class ParsedSource:
    tokens: list[Token]
    brace_map: dict[int, int]
    paren_map: dict[int, int]
    enclosing_block: list[tuple[int, int]]
    guards: list[tuple[int, int]]


_FILE_PARSE_CACHE: dict[Path, ParsedSource] = {}


def _parse_source(source: str | ParsedSource) -> ParsedSource:
    if isinstance(source, ParsedSource):
        return source
    tokens = tokenize_cpp(source)
    brace_map, paren_map, enclosing_block = _build_delimiter_maps(tokens)
    guards = _find_guard_declarations(tokens)
    return ParsedSource(tokens, brace_map, paren_map, enclosing_block, guards)


def _parse_file(rel: str) -> ParsedSource:
    path = ROOT / rel
    cached = _FILE_PARSE_CACHE.get(path)
    if cached is None:
        cached = _parse_source(path.read_text(encoding="utf-8"))
        _FILE_PARSE_CACHE[path] = cached
    return cached


def _check_site_guarded_in_tokens(
    case: unittest.TestCase,
    parsed: ParsedSource,
    start_idx: int,
    needle_len: int,
    needle: str,
    through_needles: tuple[str, ...] = (),
    require_terminator: str | None = None,
) -> tuple[int, int, int, int]:
    """Verify the site at `start_idx` is guarded through its unconditional terminating '\\n'.

    Returns `(guard_block_open, guard_block_close, write_block_close, terminating_stmt_end_idx)`.
    """
    tokens = parsed.tokens
    brace_map = parsed.brace_map
    paren_map = parsed.paren_map
    enclosing_block = parsed.enclosing_block
    guards = parsed.guards

    site_blocks = _enclosing_blocks(start_idx, enclosing_block)
    _write_open, write_close = site_blocks[0]

    # Nearest preceding live SerialLineGuard in an enclosing lexical scope of the same function.
    matched_guard: tuple[int, int] | None = None
    for g_start, g_semi in guards:
        if g_semi >= start_idx:
            break
        if _guard_encloses_site_in_same_function(tokens, paren_map, enclosing_block[g_start], site_blocks):
            matched_guard = (g_start, g_semi)

    case.assertIsNotNone(matched_guard, f"no active SerialLineGuard in an enclosing scope before {needle!r}")
    assert matched_guard is not None
    g_start, g_semi = matched_guard
    g_open, g_close = enclosing_block[g_start]

    case.assertLessEqual(
        tokens[start_idx].start - tokens[g_start].start,
        MAX_GUARD_DISTANCE,
        f"nearest SerialLineGuard is too far above {needle!r}",
    )
    _assert_no_pp_branch_split(case, tokens, g_start, start_idx, repr(needle))

    # Needle itself must stay inside the write block (and therefore inside the guard block).
    needle_end = start_idx + needle_len
    case.assertLessEqual(needle_end, write_close, f"{needle!r} crosses end of block")
    _assert_no_pp_branch_split(case, tokens, start_idx, needle_end, repr(needle))

    # Find end of the statement that ends `needle`.
    if tokens[needle_end - 1].kind == "PUNCT" and tokens[needle_end - 1].text == ";":
        stmt_end = needle_end - 1
    else:
        stmt_end = _advance_to_semicolon(tokens, needle_end, write_close, paren_map, brace_map)
        case.assertLess(stmt_end, write_close, f"opening write for {needle!r} lacks ';' before scope close")

    through_seqs = [tokenize_cpp(n) for n in through_needles]
    through_pos = 0
    req_term_tokens = tokenize_cpp(require_terminator) if require_terminator is not None else None

    # Walk statements unconditionally at the write's block level until the terminating '\n'.
    idx = stmt_end + 1
    local_pp_depth = 0
    while idx < write_close:
        next_idx, kind, stmt_tokens, exit_reason = _parse_statement(
            tokens, idx, write_close, paren_map, brace_map, inner_loop_depth=0, inner_switch_depth=0
        )
        case.assertGreater(next_idx, idx, f"parser made no progress after {needle!r}")

        if kind == "PREPROC":
            kw, _ = _directive_keyword_and_rest(stmt_tokens[0].text)
            if kw in ("if", "ifdef", "ifndef"):
                local_pp_depth += 1
            elif kw in ("else", "elif"):
                case.assertGreater(local_pp_depth, 0, f"preprocessor {kw} splits line before newline of {needle!r}")
            elif kw == "endif":
                case.assertGreater(local_pp_depth, 0, f"preprocessor endif splits line before newline of {needle!r}")
                local_pp_depth -= 1
            idx = next_idx
            continue

        if exit_reason is not None:
            case.fail(f"{exit_reason} exits guard scope before terminating newline of {needle!r}")

        if kind == "STMT" and local_pp_depth == 0:
            if through_pos < len(through_seqs):
                if _stmt_equals(stmt_tokens, through_seqs[through_pos]):
                    through_pos += 1
                    idx = next_idx
                    continue
                if _is_unconditional_newline_write(stmt_tokens):
                    case.fail(
                        f"premature newline write before {through_needles[through_pos]!r} after {needle!r}"
                    )
            elif _is_unconditional_newline_write(stmt_tokens):
                if req_term_tokens is not None and not _stmt_equals(stmt_tokens, req_term_tokens):
                    case.fail(
                        f"expected terminating write {require_terminator!r} after {needle!r}, "
                        f"got {' '.join(t.text for t in stmt_tokens)!r}"
                    )
                return (g_open, g_close, write_close, next_idx - 1)

        idx = next_idx

    if through_pos < len(through_seqs):
        case.fail(f"guard scope closed before reaching {through_needles[through_pos]!r} after {needle!r}")
    case.fail(f"no unconditional newline-terminated write before guard scope closes for {needle!r}")


def assert_guarded(
    case: unittest.TestCase,
    source: str | ParsedSource,
    needle: str,
    through_needles: tuple[str, ...] = (),
    require_terminator: str | None = None,
) -> tuple[ParsedSource, tuple[int, int, int, int]]:
    """`needle` must appear once in live code and sit inside a SerialLineGuard through '\\n'."""
    parsed = _parse_source(source)
    needle_tokens = tokenize_cpp(needle)
    hits = _find_token_sequence(parsed.tokens, needle_tokens)
    case.assertNotEqual(0, len(hits), f"{needle!r} not found")
    case.assertEqual(1, len(hits), f"{needle!r} must appear once (found {len(hits)})")
    span = _check_site_guarded_in_tokens(
        case,
        parsed,
        hits[0],
        len(needle_tokens),
        needle,
        through_needles=through_needles,
        require_terminator=require_terminator,
    )
    return parsed, span


def assert_every_occurrence_guarded(
    case: unittest.TestCase,
    source: str | ParsedSource,
    needle: str,
    expected: int,
    through_needles: tuple[str, ...] = (),
    require_terminator: str | None = None,
) -> None:
    """Every live emit site of `needle` (exactly `expected` of them) is in an open guard scope."""
    parsed = _parse_source(source)
    needle_tokens = tokenize_cpp(needle)
    hits = _find_token_sequence(parsed.tokens, needle_tokens)
    case.assertEqual(expected, len(hits), f"{needle!r}: expected {expected} emit site(s), found {len(hits)}")
    for hit in hits:
        _check_site_guarded_in_tokens(
            case,
            parsed,
            hit,
            len(needle_tokens),
            needle,
            through_needles=through_needles,
            require_terminator=require_terminator,
        )


def assert_completion_sentinel_contract(case: unittest.TestCase, source: str | ParsedSource) -> None:
    """Completion sentinel emits profile=<name> complete\\n directly before standalone arch::TestExit(0x10);."""
    needle = 'arch::SerialWrite("\\n[smoke] profile=");'
    parsed, (_g_open, _g_close, write_close, term_end) = assert_guarded(
        case,
        source,
        needle,
        through_needles=("arch::SerialWrite(SmokeProfileName(g_profile));",),
        require_terminator='arch::SerialWrite(" complete\\n");',
    )
    exit_tokens = tokenize_cpp("arch::TestExit(0x10);")
    idx = term_end + 1
    local_pp_depth = 0
    found_exit = False
    while idx < write_close:
        next_idx, kind, stmt_tokens, exit_reason = _parse_statement(
            parsed.tokens,
            idx,
            write_close,
            parsed.paren_map,
            parsed.brace_map,
            inner_loop_depth=0,
            inner_switch_depth=0,
        )
        case.assertGreater(next_idx, idx, "parser made no progress after completion sentinel")
        if kind == "PREPROC":
            kw, _ = _directive_keyword_and_rest(stmt_tokens[0].text)
            if kw in ("if", "ifdef", "ifndef"):
                local_pp_depth += 1
            elif kw in ("else", "elif"):
                case.assertGreater(local_pp_depth, 0, f"preprocessor {kw} splits guard before TestExit")
            elif kw == "endif":
                case.assertGreater(local_pp_depth, 0, "preprocessor endif splits guard before TestExit")
                local_pp_depth -= 1
            idx = next_idx
            continue
        case.assertIsNone(exit_reason, f"early exit before TestExit: {exit_reason}")
        if kind == "STMT" and local_pp_depth == 0 and _stmt_equals(stmt_tokens, exit_tokens):
            found_exit = True
            break
        idx = next_idx
    case.assertTrue(found_exit, "standalone arch::TestExit(0x10); must run unconditionally inside the completion guard")


def _find_function_def(
    case: unittest.TestCase,
    parsed: ParsedSource,
    fn_name: str,
) -> tuple[int, int, int, int]:
    """Return `(open_paren, close_paren, open_brace, close_brace)` for the live definition of `fn_name`."""
    tokens = parsed.tokens
    brace_map = parsed.brace_map
    paren_map = parsed.paren_map
    defs: list[tuple[int, int, int, int]] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.disabled or tok.kind != "IDENT" or tok.text != fn_name:
            continue
        if i + 1 >= n or tokens[i + 1].kind != "PUNCT" or tokens[i + 1].text != "(":
            continue
        if i > 0 and tokens[i - 1].kind == "PUNCT" and tokens[i - 1].text in (".", "->"):
            continue
        close_paren = paren_map.get(i + 1)
        if close_paren is None:
            continue
        j = close_paren + 1
        while j < n and (
            tokens[j].kind == "PREPROC"
            or (tokens[j].kind == "IDENT" and tokens[j].text in ("const", "noexcept"))
        ):
            j += 1
        if j < n and tokens[j].kind == "PUNCT" and tokens[j].text == "{" and j in brace_map:
            defs.append((i + 1, close_paren, j, brace_map[j]))
    case.assertEqual(1, len(defs), f"expected exactly one definition of {fn_name}, found {len(defs)}")
    return defs[0]


def _extract_first_arg_value_literals(arg_tokens: list[Token]) -> list[int]:
    """Return token indices of string literals in value position of arg 0 (rejecting comma ops)."""
    # Keep track of original indices via (orig_idx, tok) pairs.
    indexed = list(enumerate(arg_tokens))

    def walk(sub: list[tuple[int, Token]]) -> list[int]:
        # Strip matching outer parens
        while (
            len(sub) >= 2
            and sub[0][1].kind == "PUNCT"
            and sub[0][1].text == "("
            and sub[-1][1].kind == "PUNCT"
            and sub[-1][1].text == ")"
        ):
            depth = 0
            wraps = True
            for pos, (_, tok) in enumerate(sub):
                if tok.kind == "PUNCT" and tok.text == "(":
                    depth += 1
                elif tok.kind == "PUNCT" and tok.text == ")":
                    depth -= 1
                    if depth == 0 and pos < len(sub) - 1:
                        wraps = False
                        break
            if wraps and depth == 0:
                sub = sub[1:-1]
            else:
                break
        if not sub:
            return []
        # Reject any top-level comma operator in arg 0.
        depth = 0
        for _, tok in sub:
            if tok.kind == "PUNCT" and tok.text in ("(", "[", "{"):
                depth += 1
            elif tok.kind == "PUNCT" and tok.text in (")", "]", "}"):
                depth -= 1
            elif depth == 0 and tok.kind == "PUNCT" and tok.text == ",":
                return []
        raw_toks = [t for _, t in sub]
        ternary = _split_top_level_ternary(raw_toks)
        if ternary is not None:
            cond, then_e, else_e = ternary
            q_offset = len(cond) + 1
            c_offset = q_offset + len(then_e) + 1
            return walk(sub[q_offset : q_offset + len(then_e)]) + walk(sub[c_offset:])
        if len(sub) == 1 and sub[0][1].kind == "STR":
            return [sub[0][0]]
        return []

    return walk(indexed)


def _record_direct_refusal_call_stmt(
    tokens: list[Token],
    eff: int,
    semi: int,
    paren_map: dict[int, int],
    out_indices: set[int],
) -> None:
    """If `tokens[eff:semi]` is a standalone `LogDmaRefusal(...)` call, record arg-0 string literal indices."""
    j = eff
    if j < semi and tokens[j].kind == "PUNCT" and tokens[j].text == "::":
        j += 1
    while j + 1 < semi and tokens[j].kind == "IDENT" and tokens[j + 1].kind == "PUNCT" and tokens[j + 1].text == "::":
        j += 2
    if (
        j + 2 >= semi
        or tokens[j].kind != "IDENT"
        or tokens[j].text != "LogDmaRefusal"
        or tokens[j + 1].kind != "PUNCT"
        or tokens[j + 1].text != "("
        or (j + 1) not in paren_map
    ):
        return
    close_paren = paren_map[j + 1]
    if close_paren != semi - 1:
        return
    depth = 0
    arg0_end = close_paren
    for k in range(j + 2, close_paren):
        if tokens[k].kind == "PUNCT" and tokens[k].text in ("(", "[", "{"):
            depth += 1
        elif tokens[k].kind == "PUNCT" and tokens[k].text in (")", "]", "}"):
            depth -= 1
        elif depth == 0 and tokens[k].kind == "PUNCT" and tokens[k].text == ",":
            arg0_end = k
            break
    arg0_tokens = tokens[j + 2 : arg0_end]
    for rel_idx in _extract_first_arg_value_literals(arg0_tokens):
        out_indices.add(j + 2 + rel_idx)


def _first_param_name(tokens: list[Token], open_paren: int, close_paren: int) -> str | None:
    """Return the parameter name of argument 0 in `tokens[open_paren+1:close_paren]`, or None."""
    depth = 0
    param_toks: list[Token] = []
    for k in range(open_paren + 1, close_paren):
        tok = tokens[k]
        if tok.disabled or tok.kind == "PREPROC":
            continue
        if tok.kind == "PUNCT" and tok.text in ("(", "[", "{", "<"):
            depth += 1
        elif tok.kind == "PUNCT" and tok.text in (")", "]", "}", ">"):
            if depth > 0:
                depth -= 1
        elif depth == 0 and tok.kind == "PUNCT" and tok.text in (",", "="):
            break
        param_toks.append(tok)
    if not param_toks or param_toks[-1].kind != "IDENT":
        return None
    return param_toks[-1].text


def assert_iommu_refusal_contract(case: unittest.TestCase, source: str | ParsedSource) -> None:
    """Verify LogDmaRefusal's signature/guarded body and reachable calls inside DmaOpsAttach."""
    parsed = _parse_source(source)
    tokens = parsed.tokens

    # 1. Extract LogDmaRefusal's signature + body, verify param 0 is `what` and direct reachable `arch::SerialWrite(what);`.
    h_op, h_cp, helper_open, helper_close = _find_function_def(case, parsed, "LogDmaRefusal")
    case.assertEqual(
        "what",
        _first_param_name(tokens, h_op, h_cp),
        "LogDmaRefusal parameter 0 must be named 'what'",
    )
    write_what_tokens = tokenize_cpp("arch::SerialWrite(what);")
    helper_hits = _find_token_sequence(tokens, write_what_tokens, start=helper_open, end=helper_close)
    case.assertEqual(
        1,
        len(helper_hits),
        f"LogDmaRefusal body must contain exactly one 'arch::SerialWrite(what);' (found {len(helper_hits)})",
    )
    write_idx: int | None = None
    idx = helper_open + 1
    local_pp_depth = 0
    while idx < helper_close:
        next_idx, kind, stmt_tokens, exit_reason = _parse_statement(
            tokens, idx, helper_close, parsed.paren_map, parsed.brace_map, inner_loop_depth=0, inner_switch_depth=0
        )
        case.assertGreater(next_idx, idx, "parser made no progress in LogDmaRefusal")
        if kind == "PREPROC":
            kw, _ = _directive_keyword_and_rest(stmt_tokens[0].text)
            if kw in ("if", "ifdef", "ifndef"):
                local_pp_depth += 1
            elif kw in ("else", "elif"):
                case.assertGreater(local_pp_depth, 0, f"preprocessor {kw} splits LogDmaRefusal before SerialWrite(what)")
            elif kw == "endif":
                case.assertGreater(local_pp_depth, 0, "preprocessor endif splits LogDmaRefusal before SerialWrite(what)")
                local_pp_depth -= 1
            idx = next_idx
            continue
        case.assertIsNone(exit_reason, f"LogDmaRefusal exits before arch::SerialWrite(what): {exit_reason}")
        if kind == "STMT" and local_pp_depth == 0 and _stmt_equals(stmt_tokens, write_what_tokens):
            write_idx = _skip_leading_attributes(tokens, idx, next_idx)
            break
        idx = next_idx
    case.assertIsNotNone(
        write_idx,
        "LogDmaRefusal must execute arch::SerialWrite(what); unconditionally at top level before any exit",
    )
    assert write_idx is not None
    g_open, g_close, _w_close, _term = _check_site_guarded_in_tokens(
        case,
        parsed,
        write_idx,
        len(write_what_tokens),
        "arch::SerialWrite(what);",
    )
    case.assertGreaterEqual(g_open, helper_open, "LogDmaRefusal's guard must live inside LogDmaRefusal")
    case.assertLessEqual(g_close, helper_close, "LogDmaRefusal's guard must close inside LogDmaRefusal")

    # 2. Walk DmaOpsAttach's reachable statements for direct LogDmaRefusal(...) calls (skipping lambdas/dead tails).
    _a_op, _a_cp, attach_open, attach_close = _find_function_def(case, parsed, "DmaOpsAttach")
    first_arg_literal_indices: set[int] = set()
    _parse_statement(
        tokens,
        attach_open,
        attach_close + 1,
        parsed.paren_map,
        parsed.brace_map,
        0,
        0,
        on_stmt=lambda eff, semi: _record_direct_refusal_call_stmt(
            tokens, eff, semi, parsed.paren_map, first_arg_literal_indices
        ),
    )

    # 3. Every refusal literal must appear once across all live tokens and be arg 0 of a reachable call in DmaOpsAttach.
    for literal in IOMMU_REFUSAL_LITERALS:
        lit_tokens = tokenize_cpp(literal)
        case.assertEqual(1, len(lit_tokens))
        hits = _find_token_sequence(tokens, lit_tokens)
        case.assertEqual(1, len(hits), f"{literal} must appear once in live code (found {len(hits)})")
        case.assertIn(
            hits[0],
            first_arg_literal_indices,
            f"{literal} is not passed as the 'what' argument of a reachable LogDmaRefusal(...) call in DmaOpsAttach",
        )


# (file, first write of the line, number of emit sites). Each line is built
# from several Serial* writes and a CI check (iommu-smoke.sh,
# iommu-bridge-alias-smoke.sh, ctest-boot-smoke.sh,
# installer-uefi-boot-smoke.sh, duet-term-live-smoke.sh, diff-boot-smoke.sh)
# matches it whole, so a task interleaving between the writes breaks the match.
MULTI_WRITE_SENTINELS = (
    ("kernel/drivers/gpu/gpu.cpp", 'arch::SerialWrite("[gpu-probe] vid=");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] DuetOS build flavor: ");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] safety-policy safe=");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] karl=seed=");', 1),
    ("kernel/core/boot_bringup.cpp", 'SerialWrite("[boot] cmdline: \\"");', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] intremap active vendor=");', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] domain bdf=");', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] alias bdf=");', 1),
    (
        "kernel/drivers/iommu/iommu.cpp",
        'arch::SerialWrite("[iommu] legacy-identity alias REFUSED (untrusted bridge topology) bdf=");',
        1,
    ),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite(ar.has_value() ? "[iommu] legacy-identity alias="', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] legacy-identity devices=");', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite(r.has_value() ? "[iommu] legacy-identity bdf="', 1),
    ("kernel/drivers/iommu/iommu.cpp", 'arch::SerialWrite("[iommu] DMA fault vendor=");', 1),
    ("kernel/drivers/storage/ahci.cpp", "arch::SerialWrite(verdict);", 1),
    ("kernel/drivers/storage/sdhci_pci.cpp", 'arch::SerialWrite(ok ? "[sdhci-pci] PASS name="', 1),
    ("kernel/drivers/iommu/vtd.cpp", 'arch::SerialWrite("[vtd] iommu["); SerialWriteDec(idx);', 1),
    ("kernel/drivers/iommu/vtd.cpp", 'arch::SerialWrite("[vtd] intremap ioapic id=");', 2),
    (
        "kernel/drivers/iommu/vtd.cpp",
        'arch::SerialWrite("[vtd] fault irq storm: interrupt masked until this poll, re-armed (throttles=");',
        1,
    ),
    ("kernel/drivers/iommu/ivrs.cpp", 'arch::SerialWrite("[ivrs] ivhd[");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] ivhd blocks=");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] EVENT ");', 2),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] intremap ioapic id=");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] event irq armed vector=");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] event irq delivered vector=");', 1),
    ("kernel/drivers/iommu/amdvi.cpp", 'arch::SerialWrite("[amdvi] event irq drained fault records=");', 1),
    (
        "kernel/drivers/iommu/amdvi.cpp",
        'arch::SerialWrite("[amdvi] event irq storm: interrupt masked until this poll, re-armed (throttles=");',
        1,
    ),
    (
        "kernel/drivers/iommu/amdvi.cpp",
        'arch::SerialWrite("[amdvi] unit has no usable MSI; heartbeat poll devid=");',
        1,
    ),
    # boot-09: lines seen spliced on a userland boot.
    ("kernel/security/guard.cpp", 'SerialWrite("[guard] ");', 1),
    ("kernel/security/guard.cpp", 'SerialWrite("[guard]   - ");', 1),
    ("kernel/core/service.cpp", 'arch::SerialWrite("[svc] ");', 2),
    ("kernel/cpu/ipi_call.cpp", 'arch::SerialWrite("[ipi-call] self-test OK (cpus=");', 1),
    ("kernel/drivers/net/net.cpp", 'arch::SerialWrite("[e1000] online iface=");', 1),
    ("kernel/mm/address_space.cpp", 'arch::SerialWrite("[as] created pml4_phys=");', 1),
    ("kernel/mm/address_space.cpp", 'arch::SerialWrite("[as] destroying pml4_phys=");', 1),
    ("kernel/drivers/storage/block.cpp", 'arch::SerialWrite("[block] registered name=");', 1),
    ("kernel/drivers/storage/block.cpp", 'arch::SerialWrite("[block] unregistered name=");', 1),
    ("kernel/drivers/storage/block.cpp", 'arch::SerialWrite("[block] reattached name=");', 1),
    ("kernel/security/auth.cpp", 'duetos::arch::SerialWrite("[auth] first-boot admin one-time password: ");', 1),
    ("kernel/diag/introspect.cpp", '::duetos::arch::SerialWrite("[smoke] introspect=ok prior_present=");', 1),
    ("kernel/diag/kpath_selftest.cpp", '::duetos::arch::SerialWrite("[smoke] kpath=ok sites=");', 1),
    ("kernel/test/smoke_profile.cpp", 'arch::SerialWrite("[smoke] boot-stall armed for phase=");', 1),
    ("kernel/test/smoke_profile.cpp", 'arch::SerialWrite("[smoke] entered SleepAndExit profile=");', 1),
    ("kernel/test/smoke_profile.cpp", 'arch::SerialWrite("[smoke] sched stats at entry: live=");', 1),
    ("kernel/fs/vfs.cpp", 'arch::SerialWrite("[fs/vfs] cross-mount self-test using mount=\\"");', 1),
)

# aarch64: qemu-aarch64-smoke.sh NEEDLES that span more than one ConsoleWrite*
# call (hw/console.cpp SerialLineGuard holds the console lock across them).
AARCH64_MULTI_WRITE_SENTINELS = (
    ("kernel/arch/aarch64/hw/smp.cpp", 'ConsoleWrite("[smp] ");', 1),
    ("kernel/arch/aarch64/hw/smp.cpp", 'ConsoleWrite(ok ? "[smp] spinlock contention PASS: "', 1),
    ("kernel/arch/aarch64/hw/kheap.cpp", 'ConsoleWrite(ok ? "[heap] per-class locks PASS: "', 1),
    ("kernel/arch/aarch64/hw/kheap.cpp", 'ConsoleWrite("[heap] selftest PASS: ");', 1),
    ("kernel/arch/aarch64/hw/kheap.cpp", 'ConsoleWrite(ok ? "[spinlock] selftest PASS: "', 1),
    ("kernel/arch/aarch64/hw/fpsimd.cpp", 'ConsoleWrite(ok ? "[fpsimd] lazy FP PASS: "', 1),
    ("kernel/arch/aarch64/hw/sched.cpp", 'ConsoleWrite(ok ? "[sched] balance PASS: "', 1),
    ("kernel/arch/aarch64/hw/sched.cpp", 'ConsoleWrite(ok ? "[kstack] selftest PASS: "', 1),
    ("kernel/arch/aarch64/hw/sched.cpp", 'ConsoleWrite(ok ? "[sched] " : "[sched] FAIL: ");', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(set && back == target ? "[gic] SPI "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(ok0 ? "[virtio-blk] sector 0 read OK: \\""', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(ok ? "[virtio-blk] IRQ-driven multi-sector PASS: "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(qd_ok ? "[virtio-blk] queue depth 8 PASS: "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(negotiated && has_mac ? "[virtio-net] MAC "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(got ? "[virtio-net] ARP reply: 10.0.2.2 is-at "', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite("[virtio-net] DHCP ACK: leased ");', 1),
    ("kernel/arch/aarch64/hw/virtio.cpp", 'ConsoleWrite(echo_ok ? "[virtio-net] ICMP echo reply from 10.0.2.2: "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(good_ok ? "[el0] user program printed \\""', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(bad_ok ? "[el0] pid "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(ok ? "[el0] ELF /init ran: \\""', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(ok ? "[el0] ASID rollover PASS: generation "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(mt_ok ? "[el0] multithreaded PASS: /bin/proctest pid "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(fx_ok ? "[el0] fork/exec/wait PASS: "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(clean ? "[el0] process teardown PASS: "', 1),
    ("kernel/arch/aarch64/hw/user.cpp", 'ConsoleWrite(ok ? "[el0] exec vs exiting sibling PASS: "', 1),
    ("kernel/arch/aarch64/hw/pci.cpp", 'ConsoleWrite(ok ? "[virtio-pci] rng virtqueue PASS: "', 1),
    # Both "[pci] " openings must be guarded from their first write through their terminating newline.
    ("kernel/arch/aarch64/hw/pci.cpp", 'ConsoleWrite("[pci] ");', 2),
    (
        "kernel/arch/aarch64/hw/pci.cpp",
        'ConsoleWrite("[pci] "); WriteBdf(bus, dev, fn); ConsoleWrite(" virtio-pci ");',
        1,
    ),
    (
        "kernel/arch/aarch64/hw/pci.cpp",
        'ConsoleWrite("[pci] "); WriteBdf(bus, dev, fn); ConsoleWrite(" "); WriteHex16(vendor); ConsoleWrite(":"); WriteHex16(device); ConsoleWrite(" class ");',
        1,
    ),
    ("kernel/arch/aarch64/hw/pci.cpp", 'ConsoleWrite("[pci] bus ");', 1),
    ("kernel/arch/aarch64/hw/its.cpp", 'ConsoleWrite("[its] GICv3 ITS up: device table ");', 1),
    ("kernel/arch/aarch64/hw/nmi.cpp", 'ConsoleWrite(ok ? "[nmi] pseudo-NMI PASS: SGI "', 1),
    ("kernel/arch/aarch64/hw/main.cpp", 'ConsoleWrite("[panic-test] duetos.panic_test: panicking on CPU ");', 1),
)


class GuardScopeCheckSelfTest(unittest.TestCase):
    """The checker itself: every false-green bypass must be rejected."""

    def test_guard_closed_before_newline_is_rejected(self) -> None:
        text = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a=");\n'
            '        SerialWriteHex(1);\n'
            '    }\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        with self.assertRaises(AssertionError):
            assert_guarded(self, text, 'SerialWrite("[x] a=");')

    def test_guard_held_through_newline_is_accepted(self) -> None:
        text = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a=");\n'
            '        SerialWriteHex(1);\n'
            '        SerialWrite("\\n");\n'
            '    }\n'
            '}\n'
        )
        assert_guarded(self, text, 'SerialWrite("[x] a=");')

    def test_commented_out_guard_is_rejected(self) -> None:
        line_comment = (
            'void f() {\n'
            '    // arch::SerialLineGuard line;\n'
            '    arch::SerialWrite("[x] a=");\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
        )
        block_comment = (
            'void f() {\n'
            '    /* arch::SerialLineGuard line; */\n'
            '    arch::SerialWrite("[x] a=");\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
        )
        string_lit = (
            'void f() {\n'
            '    const char* s = "arch::SerialLineGuard line;";\n'
            '    arch::SerialWrite("[x] a=");\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
        )
        if_zero = (
            'void f() {\n'
            '#if 0\n'
            '    arch::SerialLineGuard line;\n'
            '#endif\n'
            '    arch::SerialWrite("[x] a=");\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
        )
        file_scope = (
            'arch::SerialLineGuard line;\n'
            'void f() {\n'
            '    arch::SerialWrite("[x] a=");\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
        )
        namespace_scope = (
            'namespace ns {\n'
            'arch::SerialLineGuard line;\n'
            'void f() {\n'
            '    arch::SerialWrite("[x] a=");\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
            '}\n'
        )
        for label, src in (
            ("line_comment", line_comment),
            ("block_comment", block_comment),
            ("string_lit", string_lit),
            ("if_zero", if_zero),
            ("file_scope", file_scope),
            ("namespace_scope", namespace_scope),
        ):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_guarded(self, src, 'arch::SerialWrite("[x] a=");')

    def test_braces_in_comments_and_literals_do_not_fool_scope(self) -> None:
        # Open brace in comment/literal must not mask a real closing '}' of the guard block.
        fake_open_comment = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        // {\n'
            '        SerialWrite("[x] a=");\n'
            '    }\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        fake_open_literal = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a={");\n'
            '    }\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        with self.assertRaises(AssertionError):
            assert_guarded(self, fake_open_comment, 'SerialWrite("[x] a=");')
        with self.assertRaises(AssertionError):
            assert_guarded(self, fake_open_literal, 'SerialWrite("[x] a={");')

        # Conversely, a '}' inside a string or comment does not close a valid guard.
        valid_close_in_literal = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a=");\n'
            '        // }\n'
            '        SerialWrite("}\\n");\n'
            '    }\n'
            '}\n'
        )
        assert_guarded(self, valid_close_in_literal, 'SerialWrite("[x] a=");')

    def test_unrelated_or_leading_newlines_do_not_terminate(self) -> None:
        nl_in_comment = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a=");\n'
            '        // \\n\n'
            '    }\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        nl_in_unrelated_string = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a=");\n'
            '        const char* sep = "\\n";\n'
            '        (void)sep;\n'
            '    }\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        leading_nl_only = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("\\n[x] a=");\n'
            '    }\n'
            '    SerialWrite(" done\\n");\n'
            '}\n'
        )
        escaped_backslash_n = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a=");\n'
            '        SerialWrite("\\\\n");\n'
            '    }\n'
            '}\n'
        )
        for label, src, needle in (
            ("comment", nl_in_comment, 'SerialWrite("[x] a=");'),
            ("unrelated_string", nl_in_unrelated_string, 'SerialWrite("[x] a=");'),
            ("leading_nl", leading_nl_only, 'SerialWrite("\\n[x] a=");'),
            ("escaped_backslash_n", escaped_backslash_n, 'SerialWrite("[x] a=");'),
        ):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_guarded(self, src, needle)

    def test_early_exits_before_newline_are_rejected(self) -> None:
        direct_return = (
            'void f(bool bad) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    if (bad)\n'
            '        return;\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        block_return = (
            'void f(bool bad) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    if (bad) {\n'
            '        return;\n'
            '    }\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        loop_break = (
            'void f(bool bad) {\n'
            '    for (int i = 0; i < 2; ++i) {\n'
            '        arch::SerialLineGuard line;\n'
            '        SerialWrite("[x] a=");\n'
            '        if (bad) break;\n'
            '        SerialWrite("\\n");\n'
            '    }\n'
            '}\n'
        )
        goto_exit = (
            'void f(bool bad) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    if (bad) goto out;\n'
            '    SerialWrite("\\n");\n'
            'out:\n'
            '    return;\n'
            '}\n'
        )
        for label, src in (
            ("direct_return", direct_return),
            ("block_return", block_return),
            ("loop_break", loop_break),
            ("goto_exit", goto_exit),
        ):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_guarded(self, src, 'SerialWrite("[x] a=");')

        # An inner loop's own continue does NOT exit the guard before the newline.
        inner_loop_ok = (
            'void f(int n) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    for (int i = 0; i < n; ++i) {\n'
            '        if (i == 0) continue;\n'
            '        SerialWriteDec(i);\n'
            '    }\n'
            '    SerialWrite("\\n");\n'
            '}\n'
        )
        assert_guarded(self, inner_loop_ok, 'SerialWrite("[x] a=");')

    def test_conditional_terminators_are_rejected(self) -> None:
        if_block_nl = (
            'void f(bool ok) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    if (ok) {\n'
            '        SerialWrite("\\n");\n'
            '    }\n'
            '}\n'
        )
        if_single_nl = (
            'void f(bool ok) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    if (ok)\n'
            '        SerialWrite("\\n");\n'
            '}\n'
        )
        half_ternary_nl = (
            'void f(bool ok) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    SerialWrite(ok ? "\\n" : "");\n'
            '}\n'
        )
        for label, src in (
            ("if_block_nl", if_block_nl),
            ("if_single_nl", if_single_nl),
            ("half_ternary_nl", half_ternary_nl),
        ):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_guarded(self, src, 'SerialWrite("[x] a=");')

        both_arms_ternary = (
            'void f(bool ok) {\n'
            '    arch::SerialLineGuard line;\n'
            '    SerialWrite("[x] a=");\n'
            '    SerialWrite(ok ? " ok\\n" : " fail\\n");\n'
            '}\n'
        )
        assert_guarded(self, both_arms_ternary, 'SerialWrite("[x] a=");')

    def test_through_needle_rejects_early_guard_close_in_multiline_block(self) -> None:
        split_block = (
            'void f() {\n'
            '    {\n'
            '        arch::SerialLineGuard line;\n'
            '        arch::SerialWrite("[health] baseline cr0=");\n'
            '        arch::SerialWrite("\\n");\n'
            '    }\n'
            '    arch::SerialWrite("\\n[health] mca_banks=");\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
        )
        with self.assertRaises(AssertionError):
            assert_guarded(
                self,
                split_block,
                'arch::SerialWrite("[health] baseline cr0=");',
                through_needles=('arch::SerialWrite("\\n[health] mca_banks=");',),
            )

    def test_line_splice_if_paren_and_if_one_else_guards_are_rejected(self) -> None:
        cases = (
            ("line_spliced", 'void f() {\n// c \\\narch::SerialLineGuard g;\narch::SerialWrite("[x] a=");\narch::SerialWrite("\\n");\n}\n'),
            ("if_paren_zero", 'void f() {\n#if(0)\narch::SerialLineGuard g;\n#endif\narch::SerialWrite("[x] a=");\narch::SerialWrite("\\n");\n}\n'),
            ("if_one_else", 'void f() {\n#if 1\nint k = 1;\n#else\narch::SerialLineGuard g;\n#endif\narch::SerialWrite("[x] a=");\narch::SerialWrite("\\n");\n}\n'),
            ("if_one_elif", 'void f() {\n#if 1\nint k = 1;\n#elif 1\narch::SerialLineGuard g;\n#endif\narch::SerialWrite("[x] a=");\narch::SerialWrite("\\n");\n}\n'),
        )
        for label, src in cases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_guarded(self, src, 'arch::SerialWrite("[x] a=");')
        define_edge = (
            '#define STR "/*"\n#define Q \'"\'\n#define RAW R"xx(abc"def)xx"\n#define N 0xAB\'CD\n'
            'void f() { arch::SerialLineGuard g; arch::SerialWrite("[x] a="); arch::SerialWrite("\\n"); }\n'
        )
        assert_guarded(self, define_edge, 'arch::SerialWrite("[x] a=");')

    def test_parameterless_lambda_attributed_exit_and_nul_terminator_are_rejected(self) -> None:
        cases = (
            ("paramless_lambda", 'void f() { arch::SerialLineGuard g; auto cb = [&] { arch::SerialWrite("[x] a="); arch::SerialWrite("\\n"); }; }'),
            ("qualified_lambda", 'void f() { arch::SerialLineGuard g; auto cb = [&] mutable noexcept [[unlikely]] -> void { arch::SerialWrite("[x] a="); arch::SerialWrite("\\n"); }; }'),
            ("attributed_return", 'void f(bool b) { arch::SerialLineGuard g; arch::SerialWrite("[x] a="); if (b) [[unlikely]] return; arch::SerialWrite("\\n"); }'),
            ("nul_newline", 'void f() { arch::SerialLineGuard g; arch::SerialWrite("[x] a="); arch::SerialWrite("\\0\\n"); }'),
        )
        for label, src in cases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_guarded(self, src, 'arch::SerialWrite("[x] a=");')
        assert_guarded(
            self,
            'void f(bool ok) { arch::SerialLineGuard g; if (ok) [[likely]] { arch::SerialWrite("[x] a="); arch::SerialWrite("\\n"); } }',
            'arch::SerialWrite("[x] a=");',
        )

    def test_completion_sentinel_rejects_deleted_complete_or_lambda_exit(self) -> None:
        valid = (
            'void f() { arch::SerialLineGuard g; arch::SerialWrite("\\n[smoke] profile="); '
            'arch::SerialWrite(SmokeProfileName(g_profile)); arch::SerialWrite(" complete\\n"); '
            'arch::SerialWrite("[smoke] calling TestExit(0x10)\\n"); arch::TestExit(0x10); }'
        )
        assert_completion_sentinel_contract(self, valid)
        cases = (
            ("deleted_complete", valid.replace('arch::SerialWrite(" complete\\n"); ', "")),
            ("missing_nl", valid.replace('" complete\\n"', '" complete"')),
            ("reordered", valid.replace('arch::SerialWrite(SmokeProfileName(g_profile)); arch::SerialWrite(" complete\\n");', 'arch::SerialWrite(" complete\\n"); arch::SerialWrite(SmokeProfileName(g_profile));')),
            ("lambda_exit", valid.replace("arch::TestExit(0x10);", "auto fn = [&] { arch::TestExit(0x10); };")),
        )
        for label, src in cases:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_completion_sentinel_contract(self, src)


class LogDmaRefusalContractSelfTest(unittest.TestCase):
    """Self-tests for the LogDmaRefusal body and call-site contract."""

    VALID_SRC = (
        'void LogDmaRefusal(const char* what, u16 bdf, u16 alias_bdf, const char* tag) {\n'
        '    arch::SerialLineGuard line;\n'
        '    arch::SerialWrite(what);\n'
        '    arch::SerialWrite(" -- driver must not bind\\n");\n'
        '}\n'
        'int DmaOpsAttach(u16 bdf, u16 alias_bdf, const char* tag) {\n'
        '    if (a) {\n'
        '        LogDmaRefusal(busy ? "[iommu] domain REFUSED (PCI rescan in flight) bdf="\n'
        '                           : "[iommu] domain REFUSED (untrusted bridge topology) bdf=",\n'
        '                      bdf, bdf, tag);\n'
        '    }\n'
        '    if (b) {\n'
        '        LogDmaRefusal("[iommu] domain REFUSED (requester id shared with another function) bdf=",\n'
        '                      bdf, alias_bdf, tag);\n'
        '    }\n'
        '    if (c) {\n'
        '        LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);\n'
        '    }\n'
        '    if (d) {\n'
        '        LogDmaRefusal("[iommu] alias domain create FAILED bdf=", bdf, alias_bdf, tag);\n'
        '    }\n'
        '    return 0;\n'
        '}\n'
    )

    def test_valid_refusal_contract_passes(self) -> None:
        assert_iommu_refusal_contract(self, self.VALID_SRC)

    def test_commented_out_call_is_rejected(self) -> None:
        line_comment = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            '// LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
        )
        block_comment = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            '/* LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag); */',
        )
        if_zero = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            '#if 0\n        LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);\n#endif',
        )
        for label, src in (("line_comment", line_comment), ("block_comment", block_comment), ("if_zero", if_zero)):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_iommu_refusal_contract(self, src)

    def test_displaced_write_outside_helper_is_rejected(self) -> None:
        displaced = (
            'void OtherHelper(const char* what) {\n'
            '    arch::SerialLineGuard line;\n'
            '    arch::SerialWrite(what);\n'
            '    arch::SerialWrite("\\n");\n'
            '}\n'
            + self.VALID_SRC.replace("    arch::SerialWrite(what);\n", "")
        )
        with self.assertRaises(AssertionError):
            assert_iommu_refusal_contract(self, displaced)

    def test_unguarded_helper_body_is_rejected(self) -> None:
        unguarded = self.VALID_SRC.replace("    arch::SerialLineGuard line;\n", "")
        with self.assertRaises(AssertionError):
            assert_iommu_refusal_contract(self, unguarded)

    def test_literal_in_unrelated_adjacent_expression_is_rejected(self) -> None:
        comma_adjacent = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            'LogDmaRefusal("other", bdf, bdf, tag), "[iommu] domain create FAILED bdf=";',
        )
        comma_in_arg0 = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            'LogDmaRefusal(("[iommu] domain create FAILED bdf=", "other"), bdf, bdf, tag);',
        )
        wrong_arg = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            'LogDmaRefusal("other", bdf, bdf, "[iommu] domain create FAILED bdf=");',
        )
        outside_attach = (
            self.VALID_SRC.replace(
                'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
                "",
            )
            + 'void Stray(u16 bdf, const char* tag) {\n'
            '    LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);\n'
            '}\n'
        )
        for label, src in (
            ("comma_adjacent", comma_adjacent),
            ("comma_in_arg0", comma_in_arg0),
            ("wrong_arg", wrong_arg),
            ("outside_attach", outside_attach),
        ):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_iommu_refusal_contract(self, src)

    def test_helper_control_flow_param_swap_and_attach_lambda_are_rejected(self) -> None:
        braceless_if = self.VALID_SRC.replace(
            "    arch::SerialWrite(what);\n",
            "    if (false) arch::SerialWrite(what);\n",
        )
        early_return = self.VALID_SRC.replace(
            "    arch::SerialWrite(what);\n",
            "    return;\n    arch::SerialWrite(what);\n",
        )
        param_swap = self.VALID_SRC.replace(
            "void LogDmaRefusal(const char* what, u16 bdf, u16 alias_bdf, const char* tag)",
            "void LogDmaRefusal(const char* tag, u16 bdf, u16 alias_bdf, const char* what)",
        )
        lambda_call = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            'auto f = [&] { LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag); }; (void)f;',
        )
        after_return = self.VALID_SRC.replace(
            'LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
            'return 1; LogDmaRefusal("[iommu] domain create FAILED bdf=", bdf, bdf, tag);',
        )
        for label, src in (
            ("braceless_if", braceless_if),
            ("early_return", early_return),
            ("param_swap", param_swap),
            ("lambda_call", lambda_call),
            ("after_return", after_return),
        ):
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    assert_iommu_refusal_contract(self, src)


class SerialSentinelLineAtomicityContract(unittest.TestCase):
    def test_tick_irq_heartbeat_is_one_guarded_line(self) -> None:
        assert_guarded(self, _parse_file("kernel/arch/x86_64/timer.cpp"), 'SerialWrite("[tick-irq] g_ticks=");')

    def test_smoke_progress_lines_are_guarded(self) -> None:
        smoke = _parse_file("kernel/test/smoke_profile.cpp")
        assert_guarded(
            self,
            smoke,
            'arch::SerialWrite("[smoke] profile=");',
            through_needles=("arch::SerialWrite(SmokeProfileName(g_profile));",),
            require_terminator='arch::SerialWrite(" selected\\n");',
        )
        assert_guarded(self, smoke, 'arch::SerialWrite("[smoke] sleeping ticks=");')
        assert_guarded(self, smoke, 'arch::SerialWrite("[smoke] tick=");')

    def test_tcp_selftest_verdict_lines_are_guarded(self) -> None:
        tcp = _parse_file("kernel/net/tcp_selftest.cpp")
        assert_guarded(self, tcp, 'arch::SerialWrite("[net/tcp-selftest] PASS (");')
        assert_guarded(self, tcp, 'arch::SerialWrite("[net/tcp-selftest] FAIL (");')

    def test_completion_sentinel_starts_a_fresh_line_under_its_guard(self) -> None:
        assert_completion_sentinel_contract(self, _parse_file("kernel/test/smoke_profile.cpp"))

    def test_runtime_checker_health_baseline_is_guarded_through_final_line(self) -> None:
        assert_guarded(
            self,
            _parse_file("kernel/diag/runtime_checker.cpp"),
            'arch::SerialWrite("[health] baseline cr0=");',
            through_needles=(
                'arch::SerialWrite("\\n[health] idt=");',
                'arch::SerialWrite("\\n[health] lstar=");',
                'arch::SerialWrite("\\n[health] mca_banks=");',
            ),
        )

    def test_e1000_online_guard_ends_before_the_rest_of_bring_up(self) -> None:
        # The guard holds the serial lock with interrupts off; the TX self-test
        # after the line takes the driver's locks and does MMIO.
        net = (ROOT / "kernel/drivers/net/net.cpp").read_text(encoding="utf-8")
        after = net.split('arch::SerialWrite(ctx->msix_vector != 0 ? " mode=msix\\n" : " mode=poll\\n");', 1)[1]
        self.assertEqual(after.split()[0], "}")

    def test_iommu_refusal_lines_go_through_the_guarded_helper(self) -> None:
        """iommu-smoke.sh greps these whole; LogDmaRefusal writes them under one guard."""
        assert_iommu_refusal_contract(self, _parse_file("kernel/drivers/iommu/iommu.cpp"))

    def test_multi_write_ci_sentinels_are_guarded(self) -> None:
        for rel, needle, count in MULTI_WRITE_SENTINELS + AARCH64_MULTI_WRITE_SENTINELS:
            with self.subTest(file=rel, needle=needle):
                assert_every_occurrence_guarded(self, _parse_file(rel), needle, count)


if __name__ == "__main__":
    unittest.main()
