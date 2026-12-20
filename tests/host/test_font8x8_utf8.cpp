// test_font8x8_utf8.cpp - UTF-8 in the 8x8 text path.
//
// The 8x8 font used to draw one glyph per BYTE, so every accented letter of
// the UTF-8 i18n catalog drew as two Latin-1 cells ("Configuraci" + A-tilde
// + superscript-3 + "n"). Pins:
//   1. util::Utf8DecodeNext: well-formed sequences decode; malformed,
//      truncated, overlong and surrogate input consumes one byte and returns
//      it as a Latin-1 code point; never reads past a NUL or the byte bound.
//   2. The shared string walk (Font8x8NextCell / Font8x8CellCount) that
//      FramebufferDrawString*, StringPixelWidthScaled and ChromeTextMeasure
//      use: one cell per code point, the Latin-1 glyph for U+00A0..U+00FF,
//      one box for anything the font lacks.
//   3. Every non-ASCII string in the es / fr / de catalogs fits the font:
//      no boxes, one cell per code point.
//   4. Byte-bounded truncation never ends inside a sequence
//      (Utf8BackOffToBoundary, FormatTaskbarTooltipText).
//   5. The Settings locale cycle skips ja-JP, whose glyphs do not exist.

#include "drivers/video/font8x8.h"
#include "drivers/video/taskbar.h"
#include "host_test_helper.h"
#include "i18n/locale_table.h"
#include "sync/spinlock.h"
#include "util/utf8.h"

#include <cstring>

// locale_table.cpp guards its per-session table with a spinlock; the host
// build is single-threaded.
namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags) {}

} // namespace duetos::sync

namespace
{

using namespace duetos;
using duetos::drivers::video::Font8x8CellChar;
using duetos::drivers::video::Font8x8CellCount;
using duetos::drivers::video::Font8x8Lookup;
using duetos::drivers::video::Font8x8LookupCodePoint;
using duetos::drivers::video::Font8x8NextCell;
using duetos::util::kUtf8NulTerminated;
using duetos::util::Utf8BackOffToBoundary;
using duetos::util::Utf8DecodeNext;

// Compile-time proof the walk is usable in constant expressions.
static_assert(Font8x8CellCount("Configuraci\xC3\xB3n") == 13u);
static_assert(Font8x8CellCount("") == 0u);
static_assert(Font8x8CellCount(nullptr) == 0u);

struct Decoded
{
    u32 cp;
    u32 used;
};

Decoded Decode(const char* s, u32 avail = kUtf8NulTerminated)
{
    Decoded d{0u, 0u};
    d.cp = Utf8DecodeNext(s, avail, &d.used);
    return d;
}

void TestDecoder()
{
    EXPECT_EQ(Decode("A").cp, 0x41u);
    EXPECT_EQ(Decode("A").used, 1u);
    EXPECT_EQ(Decode("\xC3\xB3").cp, 0xF3u);
    EXPECT_EQ(Decode("\xC3\xB3").used, 2u);
    EXPECT_EQ(Decode("\xC2\xA0").cp, 0xA0u);
    EXPECT_EQ(Decode("\xDF\xBF").cp, 0x7FFu);
    EXPECT_EQ(Decode("\xE3\x81\x82").cp, 0x3042u);
    EXPECT_EQ(Decode("\xE3\x81\x82").used, 3u);
    EXPECT_EQ(Decode("\xE2\x82\xAC").cp, 0x20ACu);
    EXPECT_EQ(Decode("\xF0\x9F\x98\x80").cp, 0x1F600u);
    EXPECT_EQ(Decode("\xF0\x9F\x98\x80").used, 4u);
    EXPECT_EQ(Decode("\xF4\x8F\xBF\xBF").cp, 0x10FFFFu);
    // The used pointer is optional.
    EXPECT_EQ(Utf8DecodeNext("\xC3\xA9", kUtf8NulTerminated, nullptr), 0xE9u);

    // Malformed: one byte consumed, the byte itself returned (Latin-1).
    static const char* const kBad[] = {
        "\x80",             // stray continuation
        "\xBF",             // stray continuation
        "\xC3",             // lead, then NUL
        "\xC3\x41",         // lead, then ASCII
        "\xC0\xAF",         // overlong '/'
        "\xC1\xBF",         // overlong
        "\xE0\x80\xAF",     // overlong 3-byte
        "\xE0\x9F\xBF",     // overlong 3-byte (U+07FF)
        "\xED\xA0\x80",     // surrogate U+D800
        "\xED\xBF\xBF",     // surrogate U+DFFF
        "\xE3\x81",         // truncated 3-byte
        "\xF0\x80\x80\x80", // overlong 4-byte
        "\xF0\x9F\x98",     // truncated 4-byte
        "\xF4\x90\x80\x80", // above U+10FFFF
        "\xF5\x80\x80\x80", // invalid lead
        "\xFF",
    };
    for (const char* bad : kBad)
    {
        const Decoded d = Decode(bad);
        EXPECT_EQ(d.used, 1u);
        EXPECT_EQ(d.cp, static_cast<u32>(static_cast<u8>(bad[0])));
    }

    // Byte bound: a complete sequence in memory that the bound cuts short is
    // treated as truncated, and bytes past the bound are not read (the
    // arrays have no terminator, so ASan flags any over-read).
    const char two[2] = {'\xC3', '\xA9'};
    EXPECT_EQ(Decode(two, 2u).cp, 0xE9u);
    EXPECT_EQ(Decode(two, 1u).cp, 0xC3u);
    EXPECT_EQ(Decode(two, 1u).used, 1u);
    const char three[3] = {'\xE3', '\x81', '\x82'};
    EXPECT_EQ(Decode(three, 3u).cp, 0x3042u);
    EXPECT_EQ(Decode(three, 2u).used, 1u);
    const char lone[1] = {'\xF0'};
    EXPECT_EQ(Decode(lone, 1u).used, 1u);
}

void TestCellMapping()
{
    // ASCII and Latin-1 keep their own glyph.
    EXPECT_EQ(Font8x8CellChar('A'), 'A');
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0xF3u)), 0xF3u);
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0xA0u)), 0xA0u);
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0xFFu)), 0xFFu);
    // C1 controls and everything above Latin-1: the box.
    const u8* box = Font8x8Lookup(static_cast<char>(0x80));
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0x80u)), 0x80u);
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0x9Fu)), 0x80u);
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0x100u)), 0x80u);
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0x3042u)), 0x80u);
    EXPECT_EQ(static_cast<u8>(Font8x8CellChar(0x1F600u)), 0x80u);
    EXPECT_TRUE(Font8x8LookupCodePoint(0x3042u) == box);
    EXPECT_TRUE(Font8x8LookupCodePoint(0x20ACu) == box);
    EXPECT_TRUE(Font8x8LookupCodePoint(0x9Fu) == box);
    // U+00F3 draws the o-acute glyph: the same bitmap the Latin-1 byte had,
    // and neither the box nor a plain 'o'.
    const u8* o_acute = Font8x8LookupCodePoint(0xF3u);
    EXPECT_TRUE(o_acute == Font8x8Lookup(static_cast<char>(0xF3)));
    EXPECT_TRUE(o_acute != box);
    EXPECT_TRUE(std::memcmp(o_acute, Font8x8Lookup('o'), 8) != 0);
    EXPECT_TRUE(Font8x8LookupCodePoint('A') == Font8x8Lookup('A'));
}

void TestSharedStringWalk()
{
    // The headline case: 14 bytes, 13 cells, and the cell for the accented
    // letter is the o-acute glyph (byte-wise drawing gave 0xC3 then 0xB3).
    const char* s = "Configuraci\xC3\xB3n";
    EXPECT_EQ(std::strlen(s), std::size_t{14});
    EXPECT_EQ(Font8x8CellCount(s), 13u);
    EXPECT_EQ(Font8x8CellCount(s), Font8x8CellCount("Configuracion"));
    const char* p = s;
    char cells[16] = {};
    u32 n = 0u;
    while (*p != '\0' && n < 15u)
    {
        cells[n++] = Font8x8NextCell(p);
    }
    EXPECT_EQ(n, 13u);
    EXPECT_EQ(*p, '\0');
    EXPECT_EQ(std::memcmp(cells, "Configuraci", 11), 0);
    EXPECT_EQ(static_cast<u8>(cells[11]), 0xF3u);
    EXPECT_EQ(cells[12], 'n');

    // Kana: one box per code point, not three cells of garbage.
    EXPECT_EQ(Font8x8CellCount("\xE3\x81\x82\xE3\x81\x84"), 2u);
    p = "\xE3\x81\x82";
    EXPECT_EQ(static_cast<u8>(Font8x8NextCell(p)), 0x80u);
    EXPECT_EQ(*p, '\0');

    // The walk also hands back the code point, so a string draw can ask a
    // fallback font for the glyph the ROM font lacks. Same cells either way.
    p = "\xE3\x81\x82"
        "A\xC3\xB3";
    u32 cp = 0u;
    EXPECT_EQ(static_cast<u8>(Font8x8NextCell(p, cp)), 0x80u);
    EXPECT_EQ(cp, 0x3042u);
    EXPECT_FALSE(duetos::drivers::video::Font8x8HasGlyph(cp));
    EXPECT_EQ(Font8x8NextCell(p, cp), 'A');
    EXPECT_EQ(cp, static_cast<u32>('A'));
    EXPECT_TRUE(duetos::drivers::video::Font8x8HasGlyph(cp));
    EXPECT_EQ(static_cast<u8>(Font8x8NextCell(p, cp)), 0xF3u);
    EXPECT_EQ(cp, 0xF3u);
    EXPECT_TRUE(duetos::drivers::video::Font8x8HasGlyph(cp));
    EXPECT_EQ(*p, '\0');
    EXPECT_FALSE(duetos::drivers::video::Font8x8HasGlyph(0x80u));
    EXPECT_FALSE(duetos::drivers::video::Font8x8HasGlyph(0x9Fu));
    EXPECT_FALSE(duetos::drivers::video::Font8x8HasGlyph(0x100u));

    // Raw Latin-1 bytes (CharMap cells, legacy strings) keep one cell and
    // their own glyph each.
    const char raw_one[2] = {'\xE9', '\0'};
    EXPECT_EQ(Font8x8CellCount(raw_one), 1u);
    p = raw_one;
    EXPECT_EQ(static_cast<u8>(Font8x8NextCell(p)), 0xE9u);
    EXPECT_EQ(Font8x8CellCount("caf\xE9 au lait"), 12u);
    // A lead byte at the very end of the string does not run past the NUL.
    const char lead_at_end[3] = {'a', '\xC3', '\0'};
    EXPECT_EQ(Font8x8CellCount(lead_at_end), 2u);
    EXPECT_EQ(Font8x8CellCount("abc"), 3u);
}

void TestCatalogFitsTheFont()
{
    using namespace duetos::i18n;
    static const LocaleId kLatinLocales[] = {LocaleId::EnUs, LocaleId::EsEs, LocaleId::FrFr, LocaleId::DeDe};
    u32 non_ascii_strings = 0u;
    for (const LocaleId loc : kLatinLocales)
    {
        for (u32 m = 0u; m < kMsgCount; ++m)
        {
            const char* s = LookupString(loc, static_cast<MsgId>(m));
            EXPECT_TRUE(s != nullptr);
            if (s == nullptr)
            {
                continue;
            }
            u32 code_points = 0u;
            bool has_non_ascii = false;
            for (const char* p = s; *p != '\0';)
            {
                u32 used = 0u;
                const u32 cp = Utf8DecodeNext(p, kUtf8NulTerminated, &used);
                // Every code point has a real glyph: ASCII or Latin-1.
                if (!(cp < 0x80u || (cp >= 0xA0u && cp <= 0xFFu)))
                {
                    std::fprintf(stderr, "locale %u msg %u: U+%04X has no 8x8 glyph\n", static_cast<unsigned>(loc), m,
                                 static_cast<unsigned>(cp));
                    EXPECT_TRUE(false);
                }
                has_non_ascii = has_non_ascii || cp >= 0x80u;
                // A well-formed catalog never falls back to the 1-byte path.
                EXPECT_TRUE(cp < 0x80u || used >= 2u);
                p += used;
                ++code_points;
            }
            EXPECT_EQ(Font8x8CellCount(s), code_points);
            non_ascii_strings += has_non_ascii ? 1u : 0u;
        }
    }
    // The catalogs really do carry accented text (a count of 0 would mean
    // this test checked nothing).
    EXPECT_TRUE(non_ascii_strings >= 10u);
    // ja-JP is the catalog the font cannot draw: boxes only.
    const char* ja = LookupString(LocaleId::JaJp, MsgId::Settings);
    EXPECT_EQ(Font8x8CellCount(ja), 2u);
    const char* p = ja;
    EXPECT_EQ(static_cast<u8>(Font8x8NextCell(p)), 0x80u);
}

void TestTruncationBoundary()
{
    const char* s = "p\xC3\xA9riph";             // p, U+00E9, r, i, p, h
    EXPECT_EQ(Utf8BackOffToBoundary(s, 1u), 1u); // before the lead: boundary
    EXPECT_EQ(Utf8BackOffToBoundary(s, 2u), 1u); // inside the sequence: drop the lead
    EXPECT_EQ(Utf8BackOffToBoundary(s, 3u), 3u); // after it
    EXPECT_EQ(Utf8BackOffToBoundary(s, 7u), 7u); // source ended: nothing cut
    const char* kana = "a\xE3\x81\x82z";
    EXPECT_EQ(Utf8BackOffToBoundary(kana, 2u), 1u);
    EXPECT_EQ(Utf8BackOffToBoundary(kana, 3u), 1u);
    EXPECT_EQ(Utf8BackOffToBoundary(kana, 4u), 4u);
    // Raw Latin-1 continuation-range bytes with no lead are left alone.
    EXPECT_EQ(Utf8BackOffToBoundary("ab\x80\x80z", 3u), 3u);
    EXPECT_EQ(Utf8BackOffToBoundary("\x80\x80", 1u), 1u);
    EXPECT_EQ(Utf8BackOffToBoundary(nullptr, 0u), 0u);

    // Taskbar tooltip: "<title> (Active)". With cap 16 the title budget is
    // 16 - 9 - 1 = 6 bytes, which lands inside the U+00E9 of this title.
    using duetos::drivers::video::FormatTaskbarTooltipText;
    using duetos::drivers::video::TaskbarTabState;
    char out[16] = {};
    FormatTaskbarTooltipText("abcde\xC3\xA9xyz", TaskbarTabState::Active, out, sizeof(out));
    EXPECT_EQ(std::strcmp(out, "abcde (Active)"), 0);
    // One byte more budget: the whole code point fits and is kept.
    char out2[17] = {};
    FormatTaskbarTooltipText("abcde\xC3\xA9xyz", TaskbarTabState::Active, out2, sizeof(out2));
    EXPECT_EQ(std::strcmp(out2, "abcde\xC3\xA9 (Active)"), 0);
    // ASCII titles truncate exactly as before.
    char out3[16] = {};
    FormatTaskbarTooltipText("abcdefghij", TaskbarTabState::Active, out3, sizeof(out3));
    EXPECT_EQ(std::strcmp(out3, "abcdef (Active)"), 0);
}

void TestUiLocaleCycleSkipsUnreadableLocale()
{
    using namespace duetos::i18n;
    EXPECT_TRUE(LocaleUiSelectable(LocaleId::EnUs));
    EXPECT_TRUE(LocaleUiSelectable(LocaleId::DeDe));
    EXPECT_FALSE(LocaleUiSelectable(LocaleId::JaJp));
    EXPECT_FALSE(LocaleUiSelectable(LocaleId::Count));
    EXPECT_TRUE(NextUiSelectableLocale(LocaleId::EnUs) == LocaleId::EsEs);
    EXPECT_TRUE(NextUiSelectableLocale(LocaleId::EsEs) == LocaleId::FrFr);
    EXPECT_TRUE(NextUiSelectableLocale(LocaleId::FrFr) == LocaleId::DeDe);
    // de-DE wraps straight to en-US: ja-JP is not offered.
    EXPECT_TRUE(NextUiSelectableLocale(LocaleId::DeDe) == LocaleId::EnUs);
    // A session restored into ja-JP can still cycle out of it.
    EXPECT_TRUE(NextUiSelectableLocale(LocaleId::JaJp) == LocaleId::EnUs);
    EXPECT_TRUE(NextUiSelectableLocale(LocaleId::Count) == LocaleId::EnUs);
    // The full cycle from en-US visits every selectable locale once.
    LocaleId cur = LocaleId::EnUs;
    u32 steps = 0u;
    do
    {
        cur = NextUiSelectableLocale(cur);
        EXPECT_TRUE(LocaleUiSelectable(cur));
        ++steps;
    } while (cur != LocaleId::EnUs && steps < 16u);
    EXPECT_EQ(steps, kLocaleCount - 1u);
}

} // namespace

int main()
{
    TestDecoder();
    TestCellMapping();
    TestSharedStringWalk();
    TestCatalogFitsTheFont();
    TestTruncationBoundary();
    TestUiLocaleCycleSkipsUnreadableLocale();
    return duetos_host_test::finish_main("font8x8_utf8");
}
