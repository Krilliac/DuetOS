#!/usr/bin/env python3
"""Generate userland/libs/user32/user32_casemap_tbl.h.

The table drives user32's CharUpper / CharLower / IsCharUpper /
IsCharLower / IsCharAlpha family (both the PE32+ and the PE32 DLL). It
is the Unicode *simple* case mapping (UnicodeData.txt fields 12 and 13,
one code point to one code point) plus three letter-class range lists,
taken from Python's `unicodedata` module.

Encoding. Every table is a sorted list of disjoint ranges

    { first, last, delta, stride }

meaning "every code point c in [first, last] with (c - first) % stride
== 0 maps to c + delta". Stride 2 captures the alternating
upper/lower blocks (Latin Extended-A/B, Cyrillic supplement, ...) in
one entry. BMP ranges store the delta modulo 0x10000 in 16 bits (the
mapping never leaves the BMP); supplementary ranges store a signed
32-bit delta. Class ranges carry no delta.

Usage:
    gen-user32-casemap.py            write the header
    gen-user32-casemap.py --check    fail (exit 1) when the checked-in
                                     header differs from what this
                                     Python's Unicode data generates

The generator replays every lookup the C code will perform (the same
binary search) against `unicodedata` for all 0x110000 code points
before it writes anything, so a wrong table cannot be emitted.
"""

import argparse
import os
import sys
import unicodedata

REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT_PATH = os.path.join(REPO_ROOT, "userland", "libs", "user32", "user32_casemap_tbl.h")

MIN_UNIDATA = (15, 0, 0)


def simple_upper(cp):
    """Simple upper-case mapping of cp (UnicodeData.txt field 12), or cp.

    `unicodedata` does not expose the simple mapping and str.upper()
    applies the FULL one (SpecialCasing.txt). The two agree whenever the
    full mapping is a single code point. Where the full mapping expands
    (sharp s -> "SS", U+1F80 -> U+1F08 U+0399), the simple mapping is
    recovered from the titlecase form: it is the simple uppercase of
    exactly the code points whose titlecase is one code point (the
    Greek Extended iota-subscript letters, U+1F80 -> U+1F88), and absent
    for the rest (sharp s, the ligatures), whose titlecase also expands.
    """
    s = chr(cp)
    u = s.upper()
    if len(u) == 1:
        return ord(u)
    t = s.title()
    if len(t) == 1:
        return ord(t)
    return cp


def simple_lower(cp):
    """Simple lower-case mapping of cp (UnicodeData.txt field 13), or cp.

    The only full lower-case mapping that expands is U+0130 (capital I
    with dot above -> "i" + combining dot above); its simple mapping is
    the base letter, i.e. the expansion with the combining marks removed.
    """
    s = chr(cp)
    lo = s.lower()
    if len(lo) == 1:
        return ord(lo)
    base = [c for c in lo if unicodedata.category(c) != "Mn"]
    if len(base) == 1:
        return ord(base[0])
    return cp


def build_map(fn):
    out = {}
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        t = fn(cp)
        if t != cp:
            out[cp] = t
    return out


def compress(mapping):
    """Greedy range compression. `mapping` is {cp: target}; class lists
    pass {cp: cp} and ignore the delta. Returns [(first, last, delta,
    stride)], sorted and pairwise disjoint as intervals."""
    keys = sorted(mapping)
    present = set(keys)
    ranges = []
    i = 0
    n = len(keys)
    while i < n:
        first = keys[i]
        delta = mapping[first] - first
        best = (first, 1)  # (last, stride)
        for stride in (1, 2):
            last = first
            while True:
                nxt = last + stride
                if nxt not in present or mapping[nxt] - nxt != delta:
                    break
                # A stride-2 run must not straddle a code point that is
                # itself in the table: ranges have to stay disjoint.
                if stride == 2 and (last + 1) in present:
                    break
                # Never run across the BMP / supplementary boundary.
                if (last < 0x10000) != (nxt < 0x10000):
                    break
                last = nxt
            count = (last - first) // stride + 1
            best_count = (best[0] - first) // best[1] + 1
            if count > best_count:
                best = (last, stride)
        last, stride = best
        ranges.append((first, last, delta, stride))
        i += (last - first) // stride + 1
    for a, b in zip(ranges, ranges[1:]):
        assert a[1] < b[0], ("ranges overlap", a, b)
    return ranges


def lookup(ranges, cp):
    """The binary search the C side performs. Returns the range or None."""
    lo, hi = 0, len(ranges)
    while lo < hi:
        mid = (lo + hi) // 2
        if ranges[mid][0] <= cp:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return None
    r = ranges[lo - 1]
    if cp > r[1] or (cp - r[0]) % r[3] != 0:
        return None
    return r


def verify_map(ranges, mapping, lo_cp, hi_cp):
    for cp in range(lo_cp, hi_cp):
        r = lookup(ranges, cp)
        got = cp + r[2] if r else cp
        want = mapping.get(cp, cp)
        if got != want:
            raise SystemExit("gen-user32-casemap: self-check failed at U+%04X: got U+%04X want U+%04X" % (cp, got, want))


def verify_class(ranges, members, hi_cp):
    for cp in range(hi_cp):
        got = lookup(ranges, cp) is not None
        if got != (cp in members):
            raise SystemExit("gen-user32-casemap: class self-check failed at U+%04X" % cp)


def emit_map16(name, ranges):
    lines = ["static const User32CaseRange16 %s[] = {" % name]
    for first, last, delta, stride in ranges:
        lines.append("    {0x%04Xu, 0x%04Xu, 0x%04Xu, %du}," % (first, last, delta & 0xFFFF, stride))
    lines.append("};")
    lines.append("#define %s_COUNT %du" % (name.upper(), len(ranges)))
    return lines


def emit_map32(name, ranges):
    lines = ["static const User32CaseRange32 %s[] = {" % name]
    for first, last, delta, stride in ranges:
        lines.append("    {0x%05Xu, 0x%05Xu, %d, %du}," % (first, last, delta, stride))
    lines.append("};")
    lines.append("#define %s_COUNT %du" % (name.upper(), len(ranges)))
    return lines


def emit_class(name, ranges):
    lines = ["static const User32ClassRange16 %s[] = {" % name]
    row = []
    for first, last, _delta, stride in ranges:
        row.append("{0x%04Xu, 0x%04Xu, %du}" % (first, last, stride))
        if len(row) == 4:
            lines.append("    " + ", ".join(row) + ",")
            row = []
    if row:
        lines.append("    " + ", ".join(row) + ",")
    lines.append("};")
    lines.append("#define %s_COUNT %du" % (name.upper(), len(ranges)))
    return lines


def generate():
    version = tuple(int(x) for x in unicodedata.unidata_version.split("."))
    if version < MIN_UNIDATA:
        raise SystemExit(
            "gen-user32-casemap: this Python carries Unicode %s; 15.0.0 or newer is required"
            % unicodedata.unidata_version
        )

    upper = build_map(simple_upper)
    lower = build_map(simple_lower)

    up_bmp = compress({k: v for k, v in upper.items() if k < 0x10000})
    lo_bmp = compress({k: v for k, v in lower.items() if k < 0x10000})
    up_sup = compress({k: v for k, v in upper.items() if k >= 0x10000})
    lo_sup = compress({k: v for k, v in lower.items() if k >= 0x10000})

    for k, v in list(upper.items()) + list(lower.items()):
        if (k < 0x10000) != (v < 0x10000):
            raise SystemExit("gen-user32-casemap: U+%04X maps across the BMP boundary" % k)

    verify_map(up_bmp, upper, 0, 0x10000)
    verify_map(lo_bmp, lower, 0, 0x10000)
    verify_map(up_sup, upper, 0x10000, 0x110000)
    verify_map(lo_sup, lower, 0x10000, 0x110000)

    # Letter classes over the BMP (the W classifiers take one UTF-16
    # code unit). Upper = Lu + Lt, lower = Ll, alpha = every L* category.
    cls_upper = set()
    cls_lower = set()
    cls_alpha = set()
    for cp in range(0x10000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        cat = unicodedata.category(chr(cp))
        if cat in ("Lu", "Lt"):
            cls_upper.add(cp)
        elif cat == "Ll":
            cls_lower.add(cp)
        if cat[0] == "L":
            cls_alpha.add(cp)
    r_upper = compress({c: c for c in cls_upper})
    r_lower = compress({c: c for c in cls_lower})
    r_alpha = compress({c: c for c in cls_alpha})
    verify_class(r_upper, cls_upper, 0x10000)
    verify_class(r_lower, cls_lower, 0x10000)
    verify_class(r_alpha, cls_alpha, 0x10000)

    out = []
    out.append("/*")
    out.append(" * userland/libs/user32/user32_casemap_tbl.h")
    out.append(" *")
    out.append(" * GENERATED by tools/build/gen-user32-casemap.py -- do not edit.")
    out.append(" * Unicode simple case mapping and letter classes, Unicode %s." % unicodedata.unidata_version)
    out.append(" * Regenerate: python tools/build/gen-user32-casemap.py")
    out.append(" * Verify:     python tools/build/gen-user32-casemap.py --check")
    out.append(" *")
    out.append(" * Each entry maps every code point c in [first, last] with")
    out.append(" * (c - first) % stride == 0 to c + delta. Entries are sorted by")
    out.append(" * `first` and pairwise disjoint, so one binary search resolves a")
    out.append(" * code point. Included only by user32_casemap.h.")
    out.append(" */")
    out.append("#pragma once")
    out.append("")
    out.append('#define USER32_CASEMAP_UNICODE_VERSION "%s"' % unicodedata.unidata_version)
    out.append("")
    out.append("typedef struct")
    out.append("{")
    out.append("    unsigned short first;")
    out.append("    unsigned short last;")
    out.append("    unsigned short delta; /* modulo 0x10000 */")
    out.append("    unsigned short stride;")
    out.append("} User32CaseRange16;")
    out.append("")
    out.append("typedef struct")
    out.append("{")
    out.append("    unsigned int first;")
    out.append("    unsigned int last;")
    out.append("    int delta;")
    out.append("    unsigned int stride;")
    out.append("} User32CaseRange32;")
    out.append("")
    out.append("typedef struct")
    out.append("{")
    out.append("    unsigned short first;")
    out.append("    unsigned short last;")
    out.append("    unsigned short stride;")
    out.append("} User32ClassRange16;")
    out.append("")
    out.append("/* clang-format off */")
    out += emit_map16("user32_case_upper_bmp", up_bmp)
    out.append("")
    out += emit_map16("user32_case_lower_bmp", lo_bmp)
    out.append("")
    out += emit_map32("user32_case_upper_sup", up_sup)
    out.append("")
    out += emit_map32("user32_case_lower_sup", lo_sup)
    out.append("")
    out += emit_class("user32_class_upper", r_upper)
    out.append("")
    out += emit_class("user32_class_lower", r_lower)
    out.append("")
    out += emit_class("user32_class_alpha", r_alpha)
    out.append("/* clang-format on */")
    out.append("")
    text = "\n".join(out)
    text.encode("ascii")  # the header must stay ASCII
    return text


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="verify the checked-in header instead of writing it")
    ap.add_argument("--out", default=OUT_PATH, help="output path (default: the checked-in header)")
    args = ap.parse_args()

    text = generate()
    if args.check:
        try:
            with open(args.out, "r", encoding="ascii", newline="") as f:
                have = f.read().replace("\r\n", "\n")
        except OSError as e:
            print("gen-user32-casemap: cannot read %s: %s" % (args.out, e), file=sys.stderr)
            return 1
        if have != text:
            print(
                "gen-user32-casemap: %s is stale for Unicode %s; rerun the generator"
                % (args.out, unicodedata.unidata_version),
                file=sys.stderr,
            )
            return 1
        print("gen-user32-casemap: %s is up to date (Unicode %s)" % (args.out, unicodedata.unidata_version))
        return 0
    with open(args.out, "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print("gen-user32-casemap: wrote %s (Unicode %s)" % (args.out, unicodedata.unidata_version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
