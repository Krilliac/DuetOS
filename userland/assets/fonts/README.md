# DuetOS chrome assets — fonts

## `duet-chrome.ttf`

**Liberation Sans Regular**, copied verbatim from the Debian `fonts-liberation` package (Red Hat, Google).

Liberation Sans is a metric-compatible drop-in for Arial / Helvetica
— the universally-readable modern sans-serif. Renders cleanly at
chrome sizes (16–32 px) on the 4× supersample rasterizer in
`kernel/drivers/video/ttf_raster.cpp`, and reads well across every
Duet-family theme (slate / light / blue / violet / green / classic).

- **Source**: `/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf`
- **Size**: 411 KiB
- **License**: SIL Open Font License 1.1 (see `LICENSE-Liberation.txt`)
- **Coverage**: full ASCII + Latin-1 + extensive Latin extended; cmap
  format 4 covers everything chrome paint needs

The font is embedded into the kernel image at build time via
`tools/build/embed-blob.py` (see `kernel/CMakeLists.txt`). At boot
the bytes are handed to `TtfLoad` and the resulting `TtfFont` is
registered via `TtfChromeFontSet`. The 5 Duet-family themes opt in
to TTF via their `Theme::FontKind` field; the bitmap fallback in
`FramebufferDrawStringScaled` stays available for the non-TTF
themes (Classic / Slate10 / Amber / DuetClassic / HighContrast).

## `duet-chrome-bold.ttf`

**Liberation Sans Bold**, the paired bold weight from the same
`fonts-liberation` package. Added in Pass C for the four-tier
typography hierarchy (Display / Title / Body / Caption); used
whenever `ChromeTextWeight::Bold` is requested — Display + Title
roles always, Body + Caption opt-in for emphasis.

- **Source**: `/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf`
- **Size**: 405 KiB
- **License**: SIL Open Font License 1.1 (see `LICENSE-Liberation.txt`)
- **Coverage**: identical to Regular — full ASCII + Latin-1 + Latin
  extended via cmap format 4

Embedded the same way as the Regular variant — `embed-blob.py`
produces `generated_chrome_font_bold.h` at build time with
`kBinChromeFontBoldBytes` in `duetos::drivers::video::generated`;
boot hands the bytes to `TtfLoad` and registers the resulting
`TtfFont` via `TtfChromeBoldSet`. Non-TTF themes still fall back to
the bitmap path (which double-paints at `(x+1, y)` for a
synthesized bold).

## `duet-fallback-latin.ttf` and `duet-fallback-cjk.ttf`

Fallback faces for what the chrome font cannot draw. The boot path
registers them, in this order, with `TtfChromeFallbackAdd`
(`kernel/drivers/video/ttf.h`); `TtfResolveFace` then picks, per code
point, the first face that has a drawable glyph. The 8x8 bitmap text
path asks the same fonts for one glyph per cell when its ROM font has
none.

| File | Built from | Coverage | Size |
|---|---|---|---|
| `duet-fallback-latin.ttf` | Noto Sans Regular (static, unhinted) | Latin-1 Supplement, Latin Extended-A/B, Latin Extended Additional, Greek, Cyrillic, punctuation, currency, letterlike symbols, arrows (1212 code points) | 143 KiB |
| `duet-fallback-cjk.ttf` | Noto Sans JP (variable, instanced at weight 400) | CJK punctuation, hiragana, katakana, half / full-width forms, 115 kanji (592 code points) | 92 KiB |

The Latin subset is needed even for plain accented letters: Liberation
Sans stores them as composite glyphs, which the kernel parser refuses.

The kanji set is every kanji that appears in a kernel source string (the
`ja-JP` catalog, the IME dictionary) plus the list in `cjk-common.txt`
(the 80 first-grade kanji). To add one, add its `U+XXXX` to
`cjk-common.txt`, or just use it in the catalog, and rebuild the fonts.

- **License**: SIL Open Font License 1.1 (`LICENSE-NotoSans.txt`,
  `LICENSE-NotoSansJP.txt`)
- **Upstream**: `notofonts/notofonts.github.io`
  (`fonts/NotoSans/unhinted/ttf/NotoSans-Regular.ttf`) and
  `google/fonts` (`ofl/notosansjp/NotoSansJP[wght].ttf`)

### Rebuilding

The fonts are checked in; a normal build does not run this.

```
pip install fonttools skia-pathops
python3 tools/build/subset-fallback-fonts.py \
    --noto-sans NotoSans-Regular.ttf --noto-sans-jp 'NotoSansJP[wght].ttf'
```

The tool subsets, instances the variable font, decomposes composite
glyphs, merges overlapping contours (the rasteriser fills even-odd),
renames the family, and refuses to write a glyph that exceeds the
rasteriser's scratch limits. Its output is byte-for-byte reproducible.
The checked-in files were built with fonttools 4.69.1 and skia-pathops
0.9.2 from these inputs:

| Input | sha256 |
|---|---|
| `NotoSans-Regular.ttf` | `f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8` |
| `NotoSansJP[wght].ttf` | `c2f3b4d463500a2ddcd3849cded1fceeb9fd6d1c32e6cbecd568453ba50fc68f` |

| Output | sha256 |
|---|---|
| `duet-fallback-latin.ttf` | `cd4642e1d51735fee357f232a358d60b8cd9a4dfe85defb8ce4ed6f58cd94273` |
| `duet-fallback-cjk.ttf` | `f7e5362751c3c2b6fb3c945a00890a56e981339929870c993d2e82711c03a88c` |

`tools/test/test-a11y-shortcut-wiring-contract.py` checks the two output
hashes against the files, so a font cannot change without this table.

## License compliance

The OFL's redistribution clauses are satisfied by:

1. The font file ships unmodified.
2. The full license text ships alongside the font in
   `LICENSE-Liberation.txt`.
3. The font is not bundled into a product whose **name** includes
   "Liberation" — DuetOS uses it as a chrome asset, not as a
   re-branded font product.

For the two Noto subsets (modified versions under the OFL):

1. Both license texts ship alongside the fonts
   (`LICENSE-NotoSans.txt`, `LICENSE-NotoSansJP.txt`), and the fonts'
   own copyright and license name records are kept.
2. The subsets are renamed ("Duet Fallback Latin", "Duet Fallback
   CJK"). The Noto Sans JP license reserves the font name "Source";
   neither subset uses it, or the upstream family names.
3. They stay under the OFL and are not sold by themselves.
