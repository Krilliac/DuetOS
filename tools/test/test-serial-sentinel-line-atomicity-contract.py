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

import unittest
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
# A guard further above than this is some other block, not this line's.
MAX_GUARD_DISTANCE = 400
WRITE_FN_NAMES = frozenset({"SerialWrite", "ConsoleWrite"})
PUTC_FN_NAMES = frozenset({"SerialPutc", "ConsolePutc"})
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


def _strip_comments_from_directive(raw: str) -> str:
    """Strip C/C++ comments and line continuations from a preprocessor directive."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n and raw[i + 1] in "\r\n":
            i += 2 if (raw[i + 1] == "\n") else (3 if i + 2 < n and raw[i + 2] == "\n" else 2)
            out.append(" ")
            continue
        if raw[i : i + 2] == "//":
            break
        if raw[i : i + 2] == "/*":
            end = raw.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment in preprocessor directive")
            out.append(" ")
            i = end + 2
            continue
        out.append(raw[i])
        i += 1
    return " ".join("".join(out).split())


def _is_if_zero_expr(expr: str) -> bool:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    return s in ("0", "0u", "0U", "0l", "0L", "0ll", "0LL", "0ull", "0ULL", "false")


def _directive_keyword_and_rest(clean: str) -> tuple[str, str]:
    body = clean.lstrip()
    if body.startswith("#"):
        body = body[1:].lstrip()
    parts = body.split(None, 1)
    if not parts:
        return ("", "")
    return (parts[0], parts[1] if len(parts) > 1 else "")


def tokenize_cpp(text: str) -> list[Token]:
    """Tokenize C++ source, stripping comments and tracking #if 0 blocks."""
    tokens: list[Token] = []
    # Stack entries: (is_if0_frame, currently_disabled)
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

        # Line comment
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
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
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n and text[j + 1] in "\r\n":
                    j += 2 if text[j + 1] == "\n" else (3 if j + 2 < n and text[j + 2] == "\n" else 2)
                    continue
                if text[j] == '"':
                    j = _read_quoted(text, j, '"')
                    continue
                if text[j : j + 2] == "/*":
                    end = text.find("*/", j + 2)
                    if end == -1:
                        raise ValueError(f"unterminated block comment in directive at offset {j}")
                    j = end + 2
                    continue
                if text[j : j + 2] == "//":
                    nl = text.find("\n", j + 2)
                    j = n if nl == -1 else nl
                    break
                if text[j] == "\n":
                    break
                j += 1
            clean = _strip_comments_from_directive(text[start:j])
            kw, rest = _directive_keyword_and_rest(clean)
            if kw == "if":
                is_zero = _is_if_zero_expr(rest)
                pp_stack.append((is_zero, is_zero))
            elif kw in ("ifdef", "ifndef"):
                pp_stack.append((False, False))
            elif kw == "elif":
                if pp_stack:
                    was_if0, _ = pp_stack[-1]
                    if was_if0:
                        is_zero = _is_if_zero_expr(rest)
                        pp_stack[-1] = (True, is_zero)
            elif kw == "else":
                if pp_stack:
                    was_if0, was_disabled = pp_stack[-1]
                    if was_if0:
                        pp_stack[-1] = (True, not was_disabled)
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


def _is_function_or_lambda_body(tokens: list[Token], open_brace_idx: int, paren_map: dict[int, int]) -> bool:
    """True if `{` at `open_brace_idx` is a function or lambda body (not an if/for/while/switch/plain block)."""
    if open_brace_idx <= 0:
        return False
    # Build reverse lookup only for the matching '(' of an immediately preceding ')'.
    i = open_brace_idx - 1
    while i >= 0 and (
        tokens[i].kind == "PREPROC"
        or (tokens[i].kind == "IDENT" and tokens[i].text in ("const", "noexcept", "override", "final", "mutable"))
    ):
        i -= 1
    # Handle trailing return type `-> T {` for lambdas/functions.
    if i >= 0 and tokens[i].kind != "PUNCT":
        j = i
        while j >= 0 and not (tokens[j].kind == "PUNCT" and tokens[j].text in (";", "{", "}", "->")):
            j -= 1
        if j >= 0 and tokens[j].kind == "PUNCT" and tokens[j].text == "->":
            i = j - 1
    if i < 0 or tokens[i].kind != "PUNCT" or tokens[i].text != ")":
        return False
    open_paren = next((op for op, cp in paren_map.items() if cp == i), None)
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
        j = i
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


def _parse_statement(
    tokens: list[Token],
    start: int,
    limit: int,
    paren_map: dict[int, int],
    brace_map: dict[int, int],
    inner_loop_depth: int,
    inner_switch_depth: int,
) -> tuple[int, str, list[Token], str | None]:
    """Parse one C++ statement starting at `start` within `[start, limit)`.

    Returns `(next_idx, kind, stmt_tokens, forbidden_exit_reason)`.
    `kind` is one of: PREPROC, EMPTY, BLOCK, CONTROL, EXIT, LABEL, STMT.
    """
    tok = tokens[start]
    if tok.disabled:
        return (start + 1, "PREPROC", [tok], None)
    if tok.kind == "PREPROC":
        return (start + 1, "PREPROC", [tok], None)
    if tok.kind == "PUNCT" and tok.text == ";":
        return (start + 1, "EMPTY", [tok], None)
    if tok.kind == "PUNCT" and tok.text == "{":
        close = brace_map.get(start, limit)
        inner_end = min(close, limit)
        j = start + 1
        exit_reason: str | None = None
        while j < inner_end:
            j, _, _, sub_exit = _parse_statement(
                tokens, j, inner_end, paren_map, brace_map, inner_loop_depth, inner_switch_depth
            )
            if sub_exit is not None and exit_reason is None:
                exit_reason = sub_exit
        next_idx = close + 1 if close < limit else limit
        return (next_idx, "BLOCK", tokens[start:next_idx], exit_reason)

    if tok.kind == "IDENT":
        kw = tok.text
        if kw in ("return", "goto"):
            semi = _advance_to_semicolon(tokens, start + 1, limit, paren_map, brace_map)
            next_idx = min(semi + 1, limit)
            return (next_idx, "EXIT", tokens[start:next_idx], f"early '{kw}'")
        if kw == "break":
            semi = _advance_to_semicolon(tokens, start + 1, limit, paren_map, brace_map)
            next_idx = min(semi + 1, limit)
            reason = "early 'break'" if (inner_loop_depth == 0 and inner_switch_depth == 0) else None
            return (next_idx, "EXIT", tokens[start:next_idx], reason)
        if kw == "continue":
            semi = _advance_to_semicolon(tokens, start + 1, limit, paren_map, brace_map)
            next_idx = min(semi + 1, limit)
            reason = "early 'continue'" if inner_loop_depth == 0 else None
            return (next_idx, "EXIT", tokens[start:next_idx], reason)
        if kw in ("if", "for", "while", "switch"):
            j = start + 1
            if kw == "if" and j < limit and tokens[j].kind == "IDENT" and tokens[j].text == "constexpr":
                j += 1
            if j < limit and tokens[j].kind == "PUNCT" and tokens[j].text == "(" and j in paren_map:
                j = paren_map[j] + 1
            next_loop = inner_loop_depth + (1 if kw in ("for", "while") else 0)
            next_switch = inner_switch_depth + (1 if kw == "switch" else 0)
            if j >= limit:
                return (limit, "CONTROL", tokens[start:limit], None)
            j, _, _, exit_reason = _parse_statement(tokens, j, limit, paren_map, brace_map, next_loop, next_switch)
            if kw == "if" and j < limit and tokens[j].kind == "IDENT" and tokens[j].text == "else":
                j += 1
                if j < limit:
                    j, _, _, else_exit = _parse_statement(
                        tokens, j, limit, paren_map, brace_map, inner_loop_depth, inner_switch_depth
                    )
                    if else_exit is not None and exit_reason is None:
                        exit_reason = else_exit
            return (j, "CONTROL", tokens[start:j], exit_reason)
        if kw == "do":
            j = start + 1
            if j >= limit:
                return (limit, "CONTROL", tokens[start:limit], None)
            j, _, _, exit_reason = _parse_statement(
                tokens, j, limit, paren_map, brace_map, inner_loop_depth + 1, inner_switch_depth
            )
            if j < limit and tokens[j].kind == "IDENT" and tokens[j].text == "while":
                j += 1
                if j < limit and tokens[j].kind == "PUNCT" and tokens[j].text == "(" and j in paren_map:
                    j = paren_map[j] + 1
                if j < limit and tokens[j].kind == "PUNCT" and tokens[j].text == ";":
                    j += 1
            return (j, "CONTROL", tokens[start:j], exit_reason)
        if kw in ("case", "default"):
            j = start + 1
            while j < limit and not (tokens[j].kind == "PUNCT" and tokens[j].text == ":"):
                j += 1
            next_idx = min(j + 1, limit)
            return (next_idx, "LABEL", tokens[start:next_idx], None)
        if start + 1 < limit and tokens[start + 1].kind == "PUNCT" and tokens[start + 1].text == ":":
            return (start + 2, "LABEL", tokens[start : start + 2], None)

    semi = _advance_to_semicolon(tokens, start, limit, paren_map, brace_map)
    next_idx = min(semi + 1, limit)
    return (next_idx, "STMT", tokens[start:next_idx], None)


def _check_site_guarded_in_tokens(
    case: unittest.TestCase,
    tokens: list[Token],
    brace_map: dict[int, int],
    paren_map: dict[int, int],
    enclosing_block: list[tuple[int, int]],
    guards: list[tuple[int, int]],
    start_idx: int,
    needle_len: int,
    needle: str,
    through_needle: str | None = None,
) -> tuple[int, int, int]:
    """Verify the site at `start_idx` is guarded through its unconditional terminating '\\n'.

    Returns `(guard_block_open, guard_block_close, terminating_stmt_end_idx)`.
    """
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

    through_tokens = tokenize_cpp(through_needle) if through_needle is not None else None
    passed_through = through_tokens is None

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
            if not passed_through and through_tokens is not None:
                if _find_token_sequence(tokens, through_tokens, start=idx, end=next_idx):
                    passed_through = True
                    # Do not count a leading "\n" inside `through_needle` itself as terminating;
                    # continue scanning for the unconditional newline write after it.
                    idx = next_idx
                    continue
            elif _is_unconditional_newline_write(stmt_tokens):
                return (g_open, g_close, next_idx - 1)

        idx = next_idx

    if not passed_through:
        case.fail(f"guard scope closed before reaching {through_needle!r} after {needle!r}")
    case.fail(f"no unconditional newline-terminated write before guard scope closes for {needle!r}")


def assert_site_guarded(
    case: unittest.TestCase, text: str, needle: str, occurrence_idx: int = 0, through_needle: str | None = None
) -> tuple[list[Token], dict[int, int], dict[int, int], tuple[int, int, int]]:
    """Verify the `occurrence_idx`-th tokenized emit site of `needle` is guarded through '\\n'."""
    tokens = tokenize_cpp(text)
    brace_map, paren_map, enclosing_block = _build_delimiter_maps(tokens)
    guards = _find_guard_declarations(tokens)
    needle_tokens = tokenize_cpp(needle)
    hits = _find_token_sequence(tokens, needle_tokens)
    case.assertGreater(len(hits), occurrence_idx, f"{needle!r} not found (wanted occurrence {occurrence_idx})")
    span = _check_site_guarded_in_tokens(
        case,
        tokens,
        brace_map,
        paren_map,
        enclosing_block,
        guards,
        hits[occurrence_idx],
        len(needle_tokens),
        needle,
        through_needle=through_needle,
    )
    return tokens, brace_map, paren_map, span


def assert_guarded(
    case: unittest.TestCase, text: str, needle: str, through_needle: str | None = None
) -> tuple[list[Token], dict[int, int], dict[int, int], tuple[int, int, int]]:
    """`needle` must appear once in live code and sit inside a SerialLineGuard through '\\n'."""
    tokens = tokenize_cpp(text)
    brace_map, paren_map, enclosing_block = _build_delimiter_maps(tokens)
    guards = _find_guard_declarations(tokens)
    needle_tokens = tokenize_cpp(needle)
    hits = _find_token_sequence(tokens, needle_tokens)
    case.assertNotEqual(0, len(hits), f"{needle!r} not found")
    case.assertEqual(1, len(hits), f"{needle!r} must appear once (found {len(hits)})")
    span = _check_site_guarded_in_tokens(
        case,
        tokens,
        brace_map,
        paren_map,
        enclosing_block,
        guards,
        hits[0],
        len(needle_tokens),
        needle,
        through_needle=through_needle,
    )
    return tokens, brace_map, paren_map, span


def assert_every_occurrence_guarded(
    case: unittest.TestCase, text: str, needle: str, expected: int, through_needle: str | None = None
) -> None:
    """Every live emit site of `needle` (exactly `expected` of them) is in an open guard scope."""
    tokens = tokenize_cpp(text)
    brace_map, paren_map, enclosing_block = _build_delimiter_maps(tokens)
    guards = _find_guard_declarations(tokens)
    needle_tokens = tokenize_cpp(needle)
    hits = _find_token_sequence(tokens, needle_tokens)
    case.assertEqual(expected, len(hits), f"{needle!r}: expected {expected} emit site(s), found {len(hits)}")
    for hit in hits:
        _check_site_guarded_in_tokens(
            case,
            tokens,
            brace_map,
            paren_map,
            enclosing_block,
            guards,
            hit,
            len(needle_tokens),
            needle,
            through_needle=through_needle,
        )


def _find_function_body(
    case: unittest.TestCase,
    tokens: list[Token],
    brace_map: dict[int, int],
    paren_map: dict[int, int],
    fn_name: str,
) -> tuple[int, int]:
    """Return `(open_brace_idx, close_brace_idx)` for the live definition of `fn_name`."""
    bodies: list[tuple[int, int]] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.disabled or tok.kind != "IDENT" or tok.text != fn_name:
            continue
        if i + 1 >= n or tokens[i + 1].kind != "PUNCT" or tokens[i + 1].text != "(":
            continue
        # Must not be a member call (`.fn(` or `->fn(`).
        if i > 0 and tokens[i - 1].kind == "PUNCT" and tokens[i - 1].text in (".", "->"):
            continue
        close_paren = paren_map.get(i + 1)
        if close_paren is None:
            continue
        j = close_paren + 1
        while j < n and (tokens[j].kind == "PREPROC" or (tokens[j].kind == "IDENT" and tokens[j].text in ("const", "noexcept"))):
            j += 1
        if j < n and tokens[j].kind == "PUNCT" and tokens[j].text == "{" and j in brace_map:
            bodies.append((j, brace_map[j]))
    case.assertEqual(1, len(bodies), f"expected exactly one definition of {fn_name}, found {len(bodies)}")
    return bodies[0]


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


def assert_iommu_refusal_contract(case: unittest.TestCase, text: str) -> None:
    """Verify LogDmaRefusal's guarded body and live balanced calls inside DmaOpsAttach."""
    tokens = tokenize_cpp(text)
    brace_map, paren_map, enclosing_block = _build_delimiter_maps(tokens)
    guards = _find_guard_declarations(tokens)

    # 1. Extract LogDmaRefusal's own body and verify guarded `arch::SerialWrite(what);` -> '\n' inside it.
    helper_open, helper_close = _find_function_body(case, tokens, brace_map, paren_map, "LogDmaRefusal")
    write_what_tokens = tokenize_cpp("arch::SerialWrite(what);")
    helper_hits = _find_token_sequence(tokens, write_what_tokens, start=helper_open, end=helper_close)
    case.assertEqual(
        1,
        len(helper_hits),
        f"LogDmaRefusal body must contain exactly one 'arch::SerialWrite(what);' (found {len(helper_hits)})",
    )
    case.assertEqual(
        (helper_open, helper_close),
        enclosing_block[helper_hits[0]],
        "LogDmaRefusal must emit arch::SerialWrite(what); unconditionally in its top-level body",
    )
    g_open, g_close, _term = _check_site_guarded_in_tokens(
        case,
        tokens,
        brace_map,
        paren_map,
        enclosing_block,
        guards,
        helper_hits[0],
        len(write_what_tokens),
        "arch::SerialWrite(what);",
    )
    case.assertGreaterEqual(g_open, helper_open, "LogDmaRefusal's guard must live inside LogDmaRefusal")
    case.assertLessEqual(g_close, helper_close, "LogDmaRefusal's guard must close inside LogDmaRefusal")

    # 2. Extract DmaOpsAttach's body and collect all live balanced LogDmaRefusal(...) call statements.
    attach_open, attach_close = _find_function_body(case, tokens, brace_map, paren_map, "DmaOpsAttach")
    first_arg_literal_indices: set[int] = set()
    i = attach_open + 1
    while i < attach_close:
        tok = tokens[i]
        if tok.disabled:
            i += 1
            continue
        if (
            tok.kind == "IDENT"
            and tok.text == "LogDmaRefusal"
            and i + 1 < attach_close
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].text == "("
            and (i + 1) in paren_map
        ):
            # Must be a standalone call statement (statement boundary before callee, ';' right after ')').
            callee_start = i
            while callee_start >= 2 and tokens[callee_start - 1].kind == "PUNCT" and tokens[callee_start - 1].text == "::":
                callee_start -= 2 if tokens[callee_start - 2].kind == "IDENT" else 1
            close_paren = paren_map[i + 1]
            is_stmt_call = (
                _is_statement_boundary(tokens, callee_start)
                and close_paren + 1 < attach_close
                and tokens[close_paren + 1].kind == "PUNCT"
                and tokens[close_paren + 1].text == ";"
            )
            if is_stmt_call:
                # Find first top-level comma inside (...) to isolate argument 0 (`what`).
                depth = 0
                arg0_end = close_paren
                for k in range(i + 2, close_paren):
                    if tokens[k].kind == "PUNCT" and tokens[k].text in ("(", "[", "{"):
                        depth += 1
                    elif tokens[k].kind == "PUNCT" and tokens[k].text in (")", "]", "}"):
                        depth -= 1
                    elif depth == 0 and tokens[k].kind == "PUNCT" and tokens[k].text == ",":
                        arg0_end = k
                        break
                arg0_tokens = tokens[i + 2 : arg0_end]
                for rel_idx in _extract_first_arg_value_literals(arg0_tokens):
                    first_arg_literal_indices.add(i + 2 + rel_idx)
            i = close_paren + 1
            continue
        i += 1

    # 3. Every refusal literal must appear once across all live tokens and be arg 0 of a live call in DmaOpsAttach.
    for literal in IOMMU_REFUSAL_LITERALS:
        lit_tokens = tokenize_cpp(literal)
        case.assertEqual(1, len(lit_tokens))
        hits = _find_token_sequence(tokens, lit_tokens)
        case.assertEqual(1, len(hits), f"{literal} must appear once in live code (found {len(hits)})")
        case.assertIn(
            hits[0],
            first_arg_literal_indices,
            f"{literal} is not passed as the 'what' argument of a live LogDmaRefusal(...) call in DmaOpsAttach",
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
                through_needle='arch::SerialWrite("\\n[health] mca_banks=");',
            )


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


class SerialSentinelLineAtomicityContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.timer = (ROOT / "kernel/arch/x86_64/timer.cpp").read_text(encoding="utf-8")
        cls.smoke = (ROOT / "kernel/test/smoke_profile.cpp").read_text(encoding="utf-8")
        cls.tcp_selftest = (ROOT / "kernel/net/tcp_selftest.cpp").read_text(encoding="utf-8")

    def test_tick_irq_heartbeat_is_one_guarded_line(self) -> None:
        assert_guarded(self, self.timer, 'SerialWrite("[tick-irq] g_ticks=");')

    def test_smoke_progress_lines_are_guarded(self) -> None:
        assert_guarded(self, self.smoke, 'arch::SerialWrite("[smoke] sleeping ticks=");')
        assert_guarded(self, self.smoke, 'arch::SerialWrite("[smoke] tick=");')

    def test_tcp_selftest_verdict_lines_are_guarded(self) -> None:
        assert_guarded(self, self.tcp_selftest, 'arch::SerialWrite("[net/tcp-selftest] PASS (");')
        assert_guarded(self, self.tcp_selftest, 'arch::SerialWrite("[net/tcp-selftest] FAIL (");')

    def test_completion_sentinel_starts_a_fresh_line_under_its_guard(self) -> None:
        needle = 'arch::SerialWrite("\\n[smoke] profile=");'
        tokens, brace_map, paren_map, (_g_open, g_close, term_end) = assert_guarded(self, self.smoke, needle)
        exit_tokens = tokenize_cpp("arch::TestExit(0x10);")
        idx = term_end + 1
        local_pp_depth = 0
        found_exit = False
        while idx < g_close:
            next_idx, kind, stmt_tokens, exit_reason = _parse_statement(
                tokens, idx, g_close, paren_map, brace_map, inner_loop_depth=0, inner_switch_depth=0
            )
            if kind == "PREPROC":
                kw, _ = _directive_keyword_and_rest(stmt_tokens[0].text)
                if kw in ("if", "ifdef", "ifndef"):
                    local_pp_depth += 1
                elif kw in ("else", "elif"):
                    self.assertGreater(local_pp_depth, 0, f"preprocessor {kw} splits guard before TestExit")
                elif kw == "endif":
                    self.assertGreater(local_pp_depth, 0, "preprocessor endif splits guard before TestExit")
                    local_pp_depth -= 1
                idx = next_idx
                continue
            self.assertIsNone(exit_reason, f"early exit before TestExit: {exit_reason}")
            if kind == "STMT" and local_pp_depth == 0 and _find_token_sequence(tokens, exit_tokens, start=idx, end=next_idx):
                found_exit = True
                break
            idx = next_idx
        self.assertTrue(found_exit, "arch::TestExit(0x10); must run unconditionally inside the completion guard")

    def test_runtime_checker_health_baseline_is_guarded_through_final_line(self) -> None:
        text = (ROOT / "kernel/diag/runtime_checker.cpp").read_text(encoding="utf-8")
        assert_guarded(
            self,
            text,
            'arch::SerialWrite("[health] baseline cr0=");',
            through_needle='arch::SerialWrite("\\n[health] mca_banks=");',
        )

    def test_iommu_refusal_lines_go_through_the_guarded_helper(self) -> None:
        """iommu-smoke.sh greps these whole; LogDmaRefusal writes them under one guard."""
        text = (ROOT / "kernel/drivers/iommu/iommu.cpp").read_text(encoding="utf-8")
        assert_iommu_refusal_contract(self, text)

    def test_multi_write_ci_sentinels_are_guarded(self) -> None:
        for rel, needle, count in MULTI_WRITE_SENTINELS + AARCH64_MULTI_WRITE_SENTINELS:
            with self.subTest(file=rel, needle=needle):
                text = (ROOT / rel).read_text(encoding="utf-8")
                assert_every_occurrence_guarded(self, text, needle, count)


if __name__ == "__main__":
    unittest.main()
