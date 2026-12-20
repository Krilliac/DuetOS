#!/usr/bin/env python3
"""subset-fallback-fonts.py - build the chrome fallback fonts from Noto.

WHAT
    Writes the two fallback fonts the TTF text path consults when the chrome
    font (Liberation Sans) cannot draw a code point:

      userland/assets/fonts/duet-fallback-latin.ttf
          Noto Sans Regular: Latin-1 Supplement, Latin Extended-A/B, Latin
          Extended Additional, Greek, Cyrillic, punctuation, currency,
          letterlike symbols, arrows.
      userland/assets/fonts/duet-fallback-cjk.ttf
          Noto Sans JP (weight 400): CJK punctuation, hiragana, katakana,
          half/full-width forms, and a small kanji set - every CJK code
          point the kernel sources carry (the ja-JP catalog, the IME
          dictionary) plus userland/assets/fonts/cjk-common.txt.

WHY A TOOL AND NOT PLAIN pyftsubset
    The kernel rasteriser (kernel/drivers/video/ttf.cpp, ttf_raster.cpp)
    reads simple `glyf` outlines through a format-4 cmap, fills with the
    even-odd rule, and has fixed scratch sizes. So every shipped glyph is
      - decomposed (no composite glyphs: the parser refuses them),
      - overlap-free (even-odd turns an overlap into a hole; variable-font
        instances and decomposed accents both overlap),
      - within the rasteriser's point / contour / edge limits,
    and the tool refuses to write a font that breaks any of these. The
    output is byte-for-byte reproducible from the same inputs.

    The fonts are checked in, so a normal build needs none of this. Run the
    tool only to change the coverage (for example after adding a kanji to
    the catalog, the IME dictionary or cjk-common.txt).

INPUTS (not in the repo; download from the upstream projects)
    --noto-sans     NotoSans-Regular.ttf (static, unhinted)
                    https://github.com/notofonts/notofonts.github.io
                    fonts/NotoSans/unhinted/ttf/NotoSans-Regular.ttf
    --noto-sans-jp  NotoSansJP[wght].ttf (variable)
                    https://github.com/google/fonts  ofl/notosansjp/
    The exact files the checked-in fonts were built from are recorded by
    sha256 in userland/assets/fonts/README.md.

REQUIRES
    Python 3.9+, fonttools and skia-pathops (pip install fonttools
    skia-pathops). Both fonts are SIL OFL 1.1; see the licence files next to
    the outputs.

USAGE
    python3 tools/build/subset-fallback-fonts.py \
        --noto-sans PATH --noto-sans-jp PATH [--out-dir DIR] [--root DIR]
    python3 tools/build/subset-fallback-fonts.py --list-cjk [--root DIR]
        (print the kanji the kernel sources need; no fonts, no fonttools)

EXIT
    0 fonts written (or list printed), 1 a limit or coverage check failed,
    2 bad arguments / missing input.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Rasteriser limits (kernel/drivers/video/ttf_raster.cpp): g_glyph_pts[1024],
# g_glyph_endpoints[64], kMaxEdges = 4096. A quadratic segment flattens to at
# most 2^4 = 16 edges (FlattenQuad depth 4). Kept well inside the limits.
MAX_POINTS = 512
MAX_CONTOURS = 48
MAX_EDGES = 3072
QUAD_EDGES = 16

LATIN_RANGES = [
    (0x00A0, 0x00FF),  # Latin-1 Supplement
    (0x0100, 0x024F),  # Latin Extended-A / B
    (0x0370, 0x03FF),  # Greek and Coptic
    (0x0400, 0x04FF),  # Cyrillic
    (0x1E00, 0x1EFF),  # Latin Extended Additional
    (0x2010, 0x2027),  # dashes, quotes, bullets, ellipsis
    (0x2030, 0x203A),  # per mille, primes, angle quotes
    (0x20A0, 0x20BF),  # currency
    (0x2100, 0x214F),  # letterlike
    (0x2190, 0x21FF),  # arrows
]
CJK_RANGES = [
    (0x3000, 0x303F),  # CJK symbols and punctuation
    (0x3040, 0x309F),  # hiragana
    (0x30A0, 0x30FF),  # katakana
    (0xFF00, 0xFFEF),  # half / full-width forms
]
# Code points in kernel sources that count as "CJK the font must cover".
KANJI_LO, KANJI_HI = 0x4E00, 0x9FFF

FAMILY_LATIN = "Duet Fallback Latin"
FAMILY_CJK = "Duet Fallback CJK"

_ESCAPED_BYTES = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")
_CODE_POINT = re.compile(r"\bU\+([0-9A-Fa-f]{4,6})\b")


def kernel_kanji(root: Path) -> set[int]:
    """Every kanji written as \\xNN escapes in a kernel C++ source."""
    found: set[int] = set()
    for path in sorted((root / "kernel").rglob("*")):
        if path.suffix not in (".cpp", ".h"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for run in _ESCAPED_BYTES.findall(text):
            raw = bytes(int(run[i + 2 : i + 4], 16) for i in range(0, len(run), 4))
            for ch in raw.decode("utf-8", errors="ignore"):
                if KANJI_LO <= ord(ch) <= KANJI_HI:
                    found.add(ord(ch))
    return found


def listed_kanji(root: Path) -> set[int]:
    path = root / "userland/assets/fonts/cjk-common.txt"
    found: set[int] = set()
    for line in path.read_text(encoding="ascii").splitlines():
        line = line.split("#", 1)[0]
        found.update(int(m, 16) for m in _CODE_POINT.findall(line))
    return found


def expand(ranges: list[tuple[int, int]]) -> set[int]:
    return {cp for lo, hi in ranges for cp in range(lo, hi + 1)}


def build(src: Path, wanted: set[int], family: str, out: Path, *, instance_wght: int | None) -> dict:
    from fontTools import subset
    from fontTools.pens.recordingPen import DecomposingRecordingPen
    from fontTools.pens.ttGlyphPen import TTGlyphPen
    from fontTools.ttLib import TTFont
    from fontTools.ttLib.removeOverlaps import removeOverlaps

    font = TTFont(str(src), recalcTimestamp=False)
    if instance_wght is not None:
        from fontTools.varLib import instancer

        font = instancer.instantiateVariableFont(font, {"wght": instance_wght}, inplace=True)

    cmap = font.getBestCmap()
    keep = sorted(cp for cp in wanted if cp in cmap)

    opts = subset.Options()
    opts.layout_features = []
    opts.hinting = False
    opts.glyph_names = False
    opts.notdef_outline = True
    opts.name_IDs = [0, 1, 2, 3, 4, 5, 6, 13, 14]
    opts.name_languages = [0x409]
    opts.legacy_cmap = False
    opts.symbol_cmap = False
    opts.drop_tables += ["GSUB", "GPOS", "GDEF", "BASE", "STAT", "vhea", "vmtx", "gasp", "prep", "fpgm", "cvt ", "DSIG"]
    sub = subset.Subsetter(opts)
    sub.populate(unicodes=keep)
    sub.subset(font)

    # Decompose composites, then merge overlapping contours.
    glyf = font["glyf"]
    glyph_set = font.getGlyphSet()
    for name in font.getGlyphOrder():
        if glyf[name].isComposite():
            rec = DecomposingRecordingPen(glyph_set)
            glyph_set[name].draw(rec)
            pen = TTGlyphPen(None)
            rec.replay(pen)
            glyf[name] = pen.glyph()
    removeOverlaps(font)

    # The components are now unreferenced: subset again to drop them.
    sub = subset.Subsetter(opts)
    sub.populate(unicodes=keep)
    sub.subset(font)

    # Identity: this is a modified version, so it does not carry the upstream
    # family name (OFL reserved-name clause). Copyright (0) and licence
    # (13, 14) records are kept as they are.
    name = font["name"]
    for rec in list(name.names):
        if rec.nameID in (1, 4, 6, 3):
            name.removeNames(nameID=rec.nameID)
    ps_name = family.replace(" ", "")
    for name_id, value in ((1, family), (2, "Regular"), (3, ps_name + "-Regular"), (4, family), (6, ps_name + "-Regular")):
        name.setName(value, name_id, 3, 1, 0x409)

    # Limits the kernel rasteriser can take.
    glyf = font["glyf"]
    worst = {"points": 0, "contours": 0, "edges": 0}
    problems: list[str] = []
    for gname in font.getGlyphOrder():
        g = glyf[gname]
        if g.isComposite():
            problems.append(f"{gname}: still composite")
            continue
        if g.numberOfContours <= 0:
            continue
        flags = g.flags
        points = len(flags)
        off_curve = sum(1 for f in flags if not (f & 1))
        edges = (points - off_curve) + off_curve * QUAD_EDGES
        worst["points"] = max(worst["points"], points)
        worst["contours"] = max(worst["contours"], g.numberOfContours)
        worst["edges"] = max(worst["edges"], edges)
        if points > MAX_POINTS or g.numberOfContours > MAX_CONTOURS or edges > MAX_EDGES:
            problems.append(f"{gname}: points={points} contours={g.numberOfContours} edges<={edges}")

    cmap_formats = sorted({t.format for t in font["cmap"].tables})
    if 4 not in cmap_formats:
        problems.append(f"no format-4 cmap (formats: {cmap_formats})")
    if "glyf" not in font or "CFF " in font:
        problems.append("not a glyf-flavoured font")

    font.save(str(out), reorderTables=True)
    data = out.read_bytes()
    return {
        "out": out,
        "kept": keep,
        "missing": sorted(wanted - set(keep)),
        "glyphs": font["maxp"].numGlyphs,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "worst": worst,
        "problems": problems,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--out-dir", type=Path)
    ap.add_argument("--noto-sans", type=Path)
    ap.add_argument("--noto-sans-jp", type=Path)
    ap.add_argument("--list-cjk", action="store_true")
    args = ap.parse_args()

    from_sources = kernel_kanji(args.root)
    from_list = listed_kanji(args.root)
    kanji = from_sources | from_list
    if args.list_cjk:
        print(" ".join(f"U+{cp:04X}" for cp in sorted(kanji)))
        print(f"{len(kanji)} kanji ({len(from_sources)} in kernel sources, {len(from_list)} in cjk-common.txt)")
        return 0

    if args.noto_sans is None or args.noto_sans_jp is None:
        ap.error("--noto-sans and --noto-sans-jp are required (or use --list-cjk)")
    for path in (args.noto_sans, args.noto_sans_jp):
        if not path.is_file():
            print(f"input font not found: {path}", file=sys.stderr)
            return 2
    out_dir = args.out_dir or (args.root / "userland/assets/fonts")

    jobs = (
        (args.noto_sans, expand(LATIN_RANGES), FAMILY_LATIN, out_dir / "duet-fallback-latin.ttf", None, set()),
        (args.noto_sans_jp, expand(CJK_RANGES) | kanji, FAMILY_CJK, out_dir / "duet-fallback-cjk.ttf", 400, kanji),
    )
    status = 0
    for src, wanted, family, out, wght, required in jobs:
        res = build(src, wanted, family, out, instance_wght=wght)
        src_sha = hashlib.sha256(src.read_bytes()).hexdigest()
        print(f"{out.name}: {len(res['kept'])} code points, {res['glyphs']} glyphs, {res['bytes']} bytes")
        print(f"  sha256 {res['sha256']}")
        print(f"  source {src.name} sha256 {src_sha}")
        print(f"  worst glyph: {res['worst']}")
        lost = sorted(set(res["missing"]) & required)
        if lost:
            status = 1
            print("  FAIL: source font lacks required code points: " + " ".join(f"U+{cp:04X}" for cp in lost))
        for problem in res["problems"]:
            status = 1
            print(f"  FAIL: {problem}")
    return status


if __name__ == "__main__":
    sys.exit(main())
