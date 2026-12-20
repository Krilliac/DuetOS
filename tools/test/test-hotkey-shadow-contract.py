#!/usr/bin/env python3
"""test-hotkey-shadow-contract.py - flag desktop hotkey chords that can never fire.

What: parses every `if (...)` whose condition is a *pure chord* (a
conjunction of [!]ctrl / [!]alt / [!]shift / [!]meta terms plus exactly one
`ev.code == K || ev.code == K2 ...` disjunction) and reports any later chord
B that is shadowed by an earlier chord A in the same enclosing block:
A.required <= B.required, A.forbidden <= B.forbidden, the key sets intersect
and A's handler body exits with a top-level `continue` / `return`. Every
event that would fire B then fires A first.

Why: Ctrl+Alt+T was bound twice in kernel/core/boot_tasks.cpp (TTY flip and
TGA screenshot); the second branch was dead for months.

Usage: tools/test/test-hotkey-shadow-contract.py [file ...]
       (default: kernel/core/boot_tasks.cpp relative to the repo root; the
       built-in fixture self-test always runs first)
       tools/test/test-hotkey-shadow-contract.py --self-test
Exit:  0 = no shadowing, 1 = shadowed chord(s), a failed self-test or too few
       parsed chords, 2 = usage error.
Limits: conditions with any other term (window state, IsOpen(), ranges)
are ignored; chords in different blocks are never compared.
"""
import os
import re
import sys

TERM_MOD = re.compile(r"^(!?)(ctrl|alt|shift|meta)$")
TERM_KEY = re.compile(r"^ev\.code\s*==\s*('(?:\\.|[^'\\])'|[A-Za-z_][\w:]*)$")


def lit_end(s, i):
    q = s[i]
    j = i + 1
    while j < len(s) and s[j] != q:
        j += 2 if s[j] == "\\" else 1
    return j + 1


def blank_comments(src):
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c in "\"'":
            j = lit_end(src, i)
            out.append(src[i:j])
            i = j
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * src.count("\n", i, j))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def close_of(s, i):
    depth, j = 0, i
    while j < len(s):
        c = s[j]
        if c in "\"'":
            j = lit_end(s, j)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def strip_parens(t):
    t = t.strip()
    while t.startswith("(") and close_of(t, 0) == len(t) - 1:
        t = t[1:-1].strip()
    return t


def split_top(expr, op):
    parts, depth, start, i = [], 0, 0, 0
    while i < len(expr):
        c = expr[i]
        if c in "\"'":
            i = lit_end(expr, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0 and expr.startswith(op, i):
            parts.append(expr[start:i].strip())
            i += len(op)
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return parts


def norm_key(tok):
    if tok.startswith("'"):
        return "'" + tok[1:-1].lower() + "'"
    return tok.split("::")[-1]


def parse_chord(cond):
    req, forbid, keys = set(), set(), None
    for term in split_top(strip_parens(cond), "&&"):
        term = strip_parens(term)
        m = TERM_MOD.match(term)
        if m:
            (forbid if m.group(1) else req).add(m.group(2))
            continue
        alts = [TERM_KEY.match(strip_parens(a)) for a in split_top(term, "||")]
        if keys is not None or not all(alts):
            return None
        keys = {norm_key(a.group(1)) for a in alts}
    if keys is None or not (req or forbid):
        return None
    return req, forbid, keys


def brace_close(s, i):
    depth, j = 0, i
    while j < len(s):
        c = s[j]
        if c in "\"'":
            j = lit_end(s, j)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def enclosing_blocks(src, offsets):
    want, out, stack, j = set(offsets), {}, [-1], 0
    while j < len(src):
        if j in want:
            out[j] = stack[-1]
        c = src[j]
        if c in "\"'":
            j = lit_end(src, j)
            continue
        if c == "{":
            stack.append(j)
        elif c == "}" and len(stack) > 1:
            stack.pop()
        j += 1
    return out


def body_exits(src, close_i):
    k = close_i + 1
    while k < len(src) and src[k].isspace():
        k += 1
    if k >= len(src) or src[k] != "{":
        return False
    end = brace_close(src, k)
    if end < 0:
        return False
    top, depth = [], 0
    for c in src[k + 1:end]:
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif depth == 0:
            top.append(c)
    return re.search(r"\b(continue|return)\b", "".join(top)) is not None


def scan_text(text):
    src = blank_comments(text)
    chords = []
    for m in re.finditer(r"\bif\s*\(", src):
        open_i = m.end() - 1
        close_i = close_of(src, open_i)
        if close_i < 0:
            continue
        cond = " ".join(src[open_i + 1:close_i].split())
        chord = parse_chord(cond)
        if chord:
            line = src.count("\n", 0, m.start()) + 1
            chords.append((line, cond, m.start(), body_exits(src, close_i)) + chord)
    blocks = enclosing_blocks(src, [c[2] for c in chords])
    shadows = []
    for j, (lb, cb, ob, _eb, rb, fb, kb) in enumerate(chords):
        blk = blocks.get(ob)
        if blk is None:
            continue
        for la, ca, oa, exits_a, ra, fa, ka in chords[:j]:
            if blocks.get(oa) != blk or not exits_a:
                continue
            if (ka & kb) and ra <= rb and fa <= fb:
                shadows.append((la, ca, lb, cb, sorted(ka & kb)))
                break
    return chords, shadows


FIXTURE = """
void Loop() { for (;;) {
  if (ctrl && alt && (ev.code == 't' || ev.code == 'T')) { Tty(); continue; }
  if (ctrl && alt && !shift && (ev.code == 'p' || ev.code == 'P')) { Bmp(); continue; }
  if (ctrl && alt && shift && (ev.code == 'p' || ev.code == 'P')) { Tga(); continue; }
  if (ctrl && alt && (ev.code == 't' || ev.code == 'T')) { Dead(); continue; }
  if (active == A) { if (ctrl && (ev.code == 's')) { SaveA(); continue; } }
  if (active == B) { if (ctrl && (ev.code == 's')) { SaveB(); continue; } }
} }
"""

MIN_CHORDS = 15


def self_test():
    chords, shadows = scan_text(FIXTURE)
    ok = len(chords) == 6 and len(shadows) == 1 and shadows[0][0] == 3 and shadows[0][2] == 6
    print("[hotkey-shadow] self-test " + ("PASS" if ok else f"FAIL chords={len(chords)} shadows={shadows}"))
    return 0 if ok else 1


def main(argv):
    if self_test() != 0:
        return 1
    if argv[1:] == ["--self-test"]:
        return 0
    root = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    paths = argv[1:] or [os.path.join(root, "kernel", "core", "boot_tasks.cpp")]
    bad = total = 0
    for p in paths:
        if not os.path.isfile(p):
            print(f"[hotkey-shadow] no such file: {p}", file=sys.stderr)
            return 2
        with open(p, encoding="utf-8") as f:
            chords, shadows = scan_text(f.read())
        total += len(chords)
        for la, ca, lb, cb, keys in shadows:
            bad += 1
            print(f"[hotkey-shadow] FAIL {p}:{lb} `{cb}` is shadowed by {p}:{la} `{ca}` (keys {', '.join(keys)})")
    if total < MIN_CHORDS:
        print(f"[hotkey-shadow] FAIL parsed only {total} chords (< {MIN_CHORDS}); parser no longer sees the hotkey chain")
        return 1
    if bad:
        return 1
    print(f"[hotkey-shadow] PASS ({total} chords, 0 shadowed)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
