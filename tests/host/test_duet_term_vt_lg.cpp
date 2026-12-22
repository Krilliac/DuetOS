// tests/host/test_duet_term_vt_lg.cpp
//
// The terminal core of the ring-3 terminal emulator
// (userland/native-apps/duet-term/vt.h), compiled here exactly as it ships:
//   - text, line wrap, scrolling and the scrollback ring;
//   - cursor movement, erase, insert / delete of characters and lines;
//   - SGR (16 / 256 / 24-bit colours, attributes, truncated forms);
//   - scroll regions, origin mode, reverse index;
//   - the alternate screen and cursor save / restore;
//   - UTF-8 decoding including malformed input;
//   - replies (cursor position, device attributes), OSC title, ignored
//     strings and unknown sequences;
//   - key encoding (cursor / editing / function keys, modifiers, Ctrl
//     and Alt characters);
//   - resize;
//   - a seeded random byte stream with random resizes: every cell array is
//     an exact-size heap block, so the sanitizer lane reports any write
//     outside the grid.

#include "host_test_helper.h"

#include "../../userland/native-apps/duet-term/vt.h"

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

// Compare an owned string with the expected text. (EXPECT_STREQ keeps only
// the pointer, which would dangle for a temporary std::string.)
#define EXPECT_TEXT(actual, expected)                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        const std::string _actual = (actual);                                                                          \
        const std::string _expected = (expected);                                                                      \
        if (_actual != _expected)                                                                                      \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FAIL: EXPECT_TEXT(%s) -- got \"%s\" vs \"%s\"\n", __FILE__, __LINE__,         \
                         #actual, _actual.c_str(), _expected.c_str());                                                 \
            ++::duetos_host_test::failure_count();                                                                     \
        }                                                                                                              \
    } while (0)

// Stop this (void) test function at the first broken invariant: the checks
// after it would index with the bad value.
#define VT_REQUIRE(cond)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: VT_REQUIRE(%s)\n", __FILE__, __LINE__, #cond);                         \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace
{

struct Term
{
    // Exact-size heap blocks (not one struct) so an out-of-range cell index
    // lands in a sanitizer red zone instead of a neighbouring member.
    std::unique_ptr<vt_cell_t[]> primary{new vt_cell_t[VT_SCREEN_CELLS]};
    std::unique_ptr<vt_cell_t[]> alternate{new vt_cell_t[VT_SCREEN_CELLS]};
    std::unique_ptr<vt_cell_t[]> scrollback;
    std::unique_ptr<vt_t> vt{new vt_t};

    Term(int rows, int cols, uint32_t sb_lines = 8)
    {
        if (sb_lines != 0)
        {
            scrollback.reset(new vt_cell_t[static_cast<std::size_t>(sb_lines) * VT_MAX_COLS]);
        }
        vt_init(vt.get(), primary.get(), alternate.get(), scrollback.get(), sb_lines, rows, cols);
    }

    void Feed(const std::string& s) { vt_feed(vt.get(), reinterpret_cast<const uint8_t*>(s.data()), s.size()); }

    // Row text with trailing blanks trimmed; code points above 0x7E as '?'.
    std::string Row(int row, uint32_t view_offset = 0)
    {
        const vt_cell_t* line = vt_view_row(vt.get(), view_offset, row);
        std::string out;
        for (int c = 0; c < vt->cols; ++c)
        {
            const uint32_t ch = line[c].ch;
            out.push_back((ch >= 0x20u && ch <= 0x7Eu) ? static_cast<char>(ch) : '?');
        }
        while (!out.empty() && out.back() == ' ')
        {
            out.pop_back();
        }
        return out;
    }

    const vt_cell_t& Cell(int row, int col) { return vt_view_row(vt.get(), 0, row)[col]; }

    std::string Reply()
    {
        uint8_t buf[VT_REPLY_CAP];
        const std::size_t n = vt_take_reply(vt.get(), buf, sizeof(buf));
        return std::string(reinterpret_cast<const char*>(buf), n);
    }
};

std::string Key(const vt_t* vt, int key, unsigned mods = 0)
{
    uint8_t buf[16];
    const std::size_t n = vt_encode_key(vt, key, mods, buf, sizeof(buf));
    return std::string(reinterpret_cast<const char*>(buf), n);
}

std::string Char(uint32_t ch, unsigned mods = 0)
{
    uint8_t buf[16];
    const std::size_t n = vt_encode_char(ch, mods, buf, sizeof(buf));
    return std::string(reinterpret_cast<const char*>(buf), n);
}

void TestTextWrapAndScroll()
{
    Term t(4, 20);
    EXPECT_EQ(t.vt->rows, 4);
    EXPECT_EQ(t.vt->cols, 20);
    t.Feed("hello\r\nworld");
    EXPECT_TEXT(t.Row(0), "hello");
    EXPECT_TEXT(t.Row(1), "world");
    EXPECT_EQ(t.vt->row, 1);
    EXPECT_EQ(t.vt->col, 5);

    // A bare LF keeps the column (the PTY's ONLCR is what adds the CR).
    t.Feed("\nx");
    EXPECT_TEXT(t.Row(2), "     x");

    // Filling the last column does not wrap until the next glyph arrives.
    Term w(4, 20);
    w.Feed("01234567890123456789");
    EXPECT_EQ(w.vt->row, 0);
    EXPECT_EQ(w.vt->col, 19);
    EXPECT_EQ(w.vt->wrap_pending, 1);
    w.Feed("\r");
    EXPECT_EQ(w.vt->row, 0);
    EXPECT_EQ(w.vt->wrap_pending, 0);
    w.Feed("01234567890123456789AB");
    EXPECT_TEXT(w.Row(0), "01234567890123456789");
    EXPECT_TEXT(w.Row(1), "AB");

    // Scrolling off the top lands in the scrollback, oldest first.
    Term s(4, 20, 3);
    s.Feed("L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6");
    EXPECT_TEXT(s.Row(0), "L3");
    EXPECT_TEXT(s.Row(3), "L6");
    EXPECT_EQ(s.vt->sb_count, 2u);
    EXPECT_EQ(s.vt->sb_pushed, 2u);
    EXPECT_TEXT(s.Row(0, 1), "L2");
    EXPECT_TEXT(s.Row(1, 1), "L3");
    EXPECT_TEXT(s.Row(0, 2), "L1");
    EXPECT_TEXT(s.Row(1, 2), "L2");
    EXPECT_TEXT(s.Row(3, 2), "L4");
    // An offset past the history is clamped to it.
    EXPECT_TEXT(s.Row(0, 99), "L1");

    // The ring keeps only the newest lines.
    s.Feed("\r\nL7\r\nL8\r\nL9");
    EXPECT_EQ(s.vt->sb_count, 3u);
    EXPECT_TEXT(s.Row(0), "L6");
    EXPECT_TEXT(s.Row(0, 3), "L3");
    EXPECT_TEXT(s.Row(2, 3), "L5");

    // Autowrap off: the last column is overwritten in place.
    Term nw(4, 20);
    nw.Feed("\x1b[?7l0123456789012345678XYZ");
    EXPECT_TEXT(nw.Row(0), "0123456789012345678Z");
    EXPECT_EQ(nw.vt->row, 0);

    // Tabs, backspace, and the shell's "erase one character" idiom.
    Term e(4, 20);
    e.Feed("a\tb");
    EXPECT_EQ(e.vt->col, 9);
    e.Feed("\r\x1b[2Kduet$ lz\b \bs");
    EXPECT_TEXT(e.Row(0), "duet$ ls");
    EXPECT_EQ(e.vt->col, 8);
}

void TestCursorAndErase()
{
    Term t(6, 20);
    t.Feed("\x1b[3;5HX");
    EXPECT_EQ(t.vt->row, 2);
    EXPECT_EQ(t.vt->col, 5);
    EXPECT_EQ(t.Cell(2, 4).ch, static_cast<uint32_t>('X'));

    t.Feed("\x1b[A\x1b[2D");
    EXPECT_EQ(t.vt->row, 1);
    EXPECT_EQ(t.vt->col, 3);
    t.Feed("\x1b[99B\x1b[99C");
    EXPECT_EQ(t.vt->row, 5);
    EXPECT_EQ(t.vt->col, 19);
    t.Feed("\x1b[99A\x1b[99D");
    EXPECT_EQ(t.vt->row, 0);
    EXPECT_EQ(t.vt->col, 0);
    t.Feed("\x1b[4G\x1b[5d");
    EXPECT_EQ(t.vt->row, 4);
    EXPECT_EQ(t.vt->col, 3);
    t.Feed("\x1b[H");
    EXPECT_EQ(t.vt->row, 0);
    EXPECT_EQ(t.vt->col, 0);
    // Out-of-range addresses clamp to the screen.
    t.Feed("\x1b[9999;9999H");
    EXPECT_EQ(t.vt->row, 5);
    EXPECT_EQ(t.vt->col, 19);

    Term e(4, 20);
    e.Feed("abcdefghij\r\nklmnopqrst\r\nuvwxyz");
    e.Feed("\x1b[2;4H\x1b[K");
    EXPECT_TEXT(e.Row(1), "klm");
    e.Feed("\x1b[1;4H\x1b[1K");
    EXPECT_TEXT(e.Row(0), "    efghij");
    e.Feed("\x1b[3;3H\x1b[2K");
    EXPECT_TEXT(e.Row(2), "");
    e.Feed("\x1b[2;2H\x1b[1J");
    EXPECT_TEXT(e.Row(0), "");
    EXPECT_TEXT(e.Row(1), "  m");
    e.Feed("\x1b[2J");
    EXPECT_TEXT(e.Row(1), "");
    // The shell's clear-screen: erase and home.
    e.Feed("junk\x1b[2J\x1b[Hduet$ ");
    EXPECT_TEXT(e.Row(0), "duet$");
    EXPECT_EQ(e.vt->row, 0);
    EXPECT_EQ(e.vt->col, 6);

    // Erase paints the current background.
    Term b(4, 20);
    b.Feed("\x1b[44m\x1b[K");
    EXPECT_EQ(b.Cell(0, 7).bg, 4);
    EXPECT_EQ(b.Cell(0, 7).attr & VT_ATTR_BG_DEFAULT, 0);

    // Insert / delete characters, erase characters.
    Term c(4, 20);
    c.Feed("abcdef\x1b[1;3H\x1b[2@");
    EXPECT_TEXT(c.Row(0), "ab  cdef");
    c.Feed("\x1b[3P");
    EXPECT_TEXT(c.Row(0), "abdef");
    c.Feed("\x1b[2X");
    EXPECT_TEXT(c.Row(0), "ab  f");
    c.Feed("\x1b[999P");
    EXPECT_TEXT(c.Row(0), "ab");
    // Insert mode shifts the tail right.
    c.Feed("\r\x1b[4hXY\x1b[4l");
    EXPECT_TEXT(c.Row(0), "XYab");

    // Insert / delete lines stay inside the region and keep the scrollback clean.
    Term l(5, 20, 4);
    l.Feed("r1\r\nr2\r\nr3\r\nr4\r\nr5\x1b[2;1H\x1b[L");
    EXPECT_TEXT(l.Row(0), "r1");
    EXPECT_TEXT(l.Row(1), "");
    EXPECT_TEXT(l.Row(2), "r2");
    EXPECT_TEXT(l.Row(4), "r4");
    l.Feed("\x1b[1;1H\x1b[2M");
    EXPECT_TEXT(l.Row(0), "r2");
    EXPECT_TEXT(l.Row(2), "r4");
    EXPECT_TEXT(l.Row(3), "");
    EXPECT_EQ(l.vt->sb_count, 0u);

    // REP repeats the last glyph; a huge count is bounded by the screen.
    Term r(3, 20, 0);
    r.Feed("=\x1b[5b");
    EXPECT_TEXT(r.Row(0), "======");
    r.Feed("\x1b[9999b");
    EXPECT_TEXT(r.Row(2), "====================");
}

void TestSgr()
{
    Term t(4, 40);
    t.Feed("\x1b[31mR\x1b[1;92;44mG\x1b[0mN\x1b[7mV\x1b[27;4mU\x1b[24;2mD\x1b[22;8mI\x1b[28m");
    EXPECT_EQ(t.Cell(0, 0).fg, 1);
    EXPECT_EQ(t.Cell(0, 0).attr & VT_ATTR_FG_DEFAULT, 0);
    EXPECT_TRUE((t.Cell(0, 0).attr & VT_ATTR_BG_DEFAULT) != 0);
    EXPECT_EQ(t.Cell(0, 1).fg, 10);
    EXPECT_EQ(t.Cell(0, 1).bg, 4);
    EXPECT_TRUE((t.Cell(0, 1).attr & VT_ATTR_BOLD) != 0);
    EXPECT_EQ(t.Cell(0, 2).attr, VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT);
    EXPECT_TRUE((t.Cell(0, 3).attr & VT_ATTR_REVERSE) != 0);
    EXPECT_EQ(t.Cell(0, 4).attr & (VT_ATTR_REVERSE | VT_ATTR_UNDERLINE), VT_ATTR_UNDERLINE);
    EXPECT_EQ(t.Cell(0, 5).attr & (VT_ATTR_UNDERLINE | VT_ATTR_DIM), VT_ATTR_DIM);
    EXPECT_EQ(t.Cell(0, 6).attr & (VT_ATTR_DIM | VT_ATTR_INVISIBLE), VT_ATTR_INVISIBLE);
    EXPECT_EQ(t.vt->attr & VT_ATTR_INVISIBLE, 0);

    // 256-colour and 24-bit forms, with ';' and ':' separators.
    Term c(4, 40);
    c.Feed("\x1b[38;5;196;48;5;21mA\x1b[38:5:46mB\x1b[38;2;255;0;0mC\x1b[48;2;0;0;255mD\x1b[39;49mE");
    EXPECT_EQ(c.Cell(0, 0).fg, 196);
    EXPECT_EQ(c.Cell(0, 0).bg, 21);
    EXPECT_EQ(c.Cell(0, 1).fg, 46);
    EXPECT_EQ(c.Cell(0, 2).fg, 196); // pure red in the 6x6x6 cube
    EXPECT_EQ(c.Cell(0, 3).bg, 21);  // pure blue
    EXPECT_EQ(c.Cell(0, 4).attr, VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT);

    // 24-bit colours take the nearest palette entry, grey ramp included.
    Term n(4, 40);
    n.Feed("\x1b[38;2;128;128;128mA\x1b[38;2;8;8;8mB\x1b[38;2;255;255;255mC\x1b[38;2;95;135;175mD");
    EXPECT_EQ(n.Cell(0, 0).fg, 244);
    EXPECT_EQ(n.Cell(0, 1).fg, 232);
    EXPECT_EQ(n.Cell(0, 2).fg, 231);
    EXPECT_EQ(n.Cell(0, 3).fg, 67); // an exact cube entry

    // ':' introduces sub-parameters of one parameter (ITU-T T.416): the colour
    // space field may be empty, and nothing in it runs as an SGR code of its own.
    Term s(4, 40);
    s.Feed("\x1b[1m\x1b[38:2::255:0:0mA\x1b[38:2:255:128:0mB\x1b[48:2::0:0:255mC\x1b[38:5:46mD");
    EXPECT_EQ(s.Cell(0, 0).fg, 196);
    EXPECT_TRUE((s.Cell(0, 0).attr & VT_ATTR_BOLD) != 0);
    EXPECT_EQ(s.Cell(0, 1).fg, 208);
    EXPECT_EQ(s.Cell(0, 2).bg, 21);
    EXPECT_EQ(s.Cell(0, 2).fg, 208);
    EXPECT_EQ(s.Cell(0, 3).fg, 46);
    EXPECT_TRUE((s.Cell(0, 3).attr & VT_ATTR_BOLD) != 0);

    // 4:3 is an underline style, 4:0 is underline off; neither is italic or reset.
    Term k(4, 40);
    k.Feed("\x1b[1;4mA\x1b[4:0mB\x1b[4:3mC\x1b[58:2::1:2:3mD");
    EXPECT_EQ(k.Cell(0, 1).attr & (VT_ATTR_BOLD | VT_ATTR_UNDERLINE), VT_ATTR_BOLD);
    EXPECT_EQ(k.Cell(0, 2).attr & (VT_ATTR_BOLD | VT_ATTR_UNDERLINE | VT_ATTR_ITALIC),
              VT_ATTR_BOLD | VT_ATTR_UNDERLINE);
    EXPECT_EQ(k.Cell(0, 3).attr, k.Cell(0, 2).attr);

    // A truncated extended colour changes nothing and does not eat the text.
    Term u(4, 40);
    u.Feed("\x1b[32m\x1b[38;5mA\x1b[38mB\x1b[38;2;1;2mC\x1b[38;9;1;1;1mD");
    EXPECT_TEXT(u.Row(0), "ABCD");
    EXPECT_EQ(u.Cell(0, 0).fg, 2);
    EXPECT_EQ(u.Cell(0, 3).fg, 2);

    // Palette spot checks against xterm's table.
    EXPECT_EQ(vt_palette_rgb(0), 0x000000u);
    EXPECT_EQ(vt_palette_rgb(15), 0xFFFFFFu);
    EXPECT_EQ(vt_palette_rgb(16), 0x000000u);
    EXPECT_EQ(vt_palette_rgb(196), 0xFF0000u);
    EXPECT_EQ(vt_palette_rgb(21), 0x0000FFu);
    EXPECT_EQ(vt_palette_rgb(231), 0xFFFFFFu);
    EXPECT_EQ(vt_palette_rgb(232), 0x080808u);
    EXPECT_EQ(vt_palette_rgb(255), 0xEEEEEEu);
}

void TestScrollRegionAndOrigin()
{
    Term t(6, 20, 4);
    t.Feed("a\r\nb\r\nc\r\nd\r\ne\r\nf");
    t.Feed("\x1b[2;4r");
    // Setting the region homes the cursor.
    EXPECT_EQ(t.vt->row, 0);
    EXPECT_EQ(t.vt->col, 0);
    t.Feed("\x1b[4;1H\nX");
    // Rows 2..4 scrolled; rows outside did not move, and nothing was history.
    EXPECT_TEXT(t.Row(0), "a");
    EXPECT_TEXT(t.Row(1), "c");
    EXPECT_TEXT(t.Row(2), "d");
    EXPECT_TEXT(t.Row(3), "X");
    EXPECT_TEXT(t.Row(4), "e");
    EXPECT_TEXT(t.Row(5), "f");
    EXPECT_EQ(t.vt->sb_count, 0u);

    // Reverse index at the top margin scrolls the region down.
    t.Feed("\x1b[2;1H\x1bMY");
    EXPECT_TEXT(t.Row(1), "Y");
    EXPECT_TEXT(t.Row(2), "c");
    EXPECT_TEXT(t.Row(3), "d");
    EXPECT_TEXT(t.Row(4), "e");

    // Origin mode: addresses are relative to the region and confined to it.
    t.Feed("\x1b[?6h");
    EXPECT_EQ(t.vt->row, 1);
    t.Feed("\x1b[99;1H");
    EXPECT_EQ(t.vt->row, 3);
    t.Feed("\x1b[6n");
    EXPECT_TEXT(t.Reply(), "\x1b[3;1R");
    t.Feed("\x1b[?6l\x1b[r");
    EXPECT_EQ(t.vt->top, 0);
    EXPECT_EQ(t.vt->bottom, 5);

    // An invalid region is refused.
    t.Feed("\x1b[5;2r");
    EXPECT_EQ(t.vt->top, 0);
    EXPECT_EQ(t.vt->bottom, 5);
    t.Feed("\x1b[3;99r");
    EXPECT_EQ(t.vt->bottom, 5);

    // SU / SD.
    Term s(4, 20, 4);
    s.Feed("1\r\n2\r\n3\r\n4\x1b[2S");
    EXPECT_TEXT(s.Row(0), "3");
    EXPECT_TEXT(s.Row(2), "");
    s.Feed("\x1b[1T");
    EXPECT_TEXT(s.Row(0), "");
    EXPECT_TEXT(s.Row(1), "3");
}

void TestAlternateScreen()
{
    Term t(4, 20, 4);
    t.Feed("shell$ vi\x1b[?1049h");
    EXPECT_EQ(t.vt->on_alt, 1);
    EXPECT_TEXT(t.Row(0), "");
    EXPECT_EQ(t.vt->row, 0);
    t.Feed("\x1b[31mA\r\nB\r\nC\r\nD\r\nE\r\nF");
    // The alternate screen has no history.
    EXPECT_EQ(t.vt->sb_count, 0u);
    EXPECT_TEXT(t.Row(3), "F");
    t.Feed("\x1b[?1049l");
    EXPECT_EQ(t.vt->on_alt, 0);
    EXPECT_TEXT(t.Row(0), "shell$ vi");
    EXPECT_EQ(t.vt->row, 0);
    EXPECT_EQ(t.vt->col, 9);
    // Attributes come back with the cursor.
    EXPECT_TRUE((t.vt->attr & VT_ATTR_FG_DEFAULT) != 0);

    // Re-entering starts from a clean alternate screen.
    t.Feed("\x1b[?1049h");
    EXPECT_TEXT(t.Row(3), "");
    t.Feed("\x1b[?1049l");

    // DECSC / DECRC.
    Term s(4, 20);
    s.Feed("\x1b[2;3H\x1b[35m\x1b"
           "7\x1b[H\x1b[0mzz\x1b"
           "8Q");
    EXPECT_EQ(s.Cell(1, 2).ch, static_cast<uint32_t>('Q'));
    EXPECT_EQ(s.Cell(1, 2).fg, 5);

    // Hard reset returns to the primary screen with defaults.
    Term r(4, 20);
    r.Feed("\x1b[?1049h\x1b[?25l\x1b[4hfoo\x1b"
           "c");
    EXPECT_EQ(r.vt->on_alt, 0);
    EXPECT_EQ(r.vt->mode_cursor_visible, 1);
    EXPECT_EQ(r.vt->mode_insert, 0);
    EXPECT_TEXT(r.Row(0), "");
    EXPECT_EQ(r.vt->col, 0);
}

void TestUtf8()
{
    Term t(4, 20);
    t.Feed("\xC3\xA9"
           "\xE2\x82\xAC"
           "\xF0\x9F\x98\x80"
           "z");
    EXPECT_EQ(t.Cell(0, 0).ch, 0xE9u);
    EXPECT_EQ(t.Cell(0, 1).ch, 0x20ACu);
    EXPECT_EQ(t.Cell(0, 2).ch, 0x1F600u);
    EXPECT_EQ(t.Cell(0, 3).ch, static_cast<uint32_t>('z'));
    EXPECT_EQ(t.vt->col, 4);

    // A sequence split across two feeds decodes the same.
    Term s(4, 20);
    s.Feed("\xE2\x82");
    s.Feed("\xAC");
    EXPECT_EQ(s.Cell(0, 0).ch, 0x20ACu);

    // Malformed input becomes U+FFFD and never swallows the next character.
    Term m(4, 20);
    m.Feed("\x80"
           "a"
           "\xC3"
           "b"
           "\xE0\x80\x80"
           "c"
           "\xED\xA0\x80"
           "d"
           "\xF5"
           "e"
           "\xC0\xAF"
           "f");
    EXPECT_EQ(m.Cell(0, 0).ch, VT_REPLACEMENT);
    EXPECT_EQ(m.Cell(0, 1).ch, static_cast<uint32_t>('a'));
    EXPECT_EQ(m.Cell(0, 2).ch, VT_REPLACEMENT);
    EXPECT_EQ(m.Cell(0, 3).ch, static_cast<uint32_t>('b'));
    EXPECT_EQ(m.Cell(0, 4).ch, VT_REPLACEMENT); // overlong U+0000
    EXPECT_EQ(m.Cell(0, 5).ch, static_cast<uint32_t>('c'));
    EXPECT_EQ(m.Cell(0, 6).ch, VT_REPLACEMENT); // surrogate
    EXPECT_EQ(m.Cell(0, 7).ch, static_cast<uint32_t>('d'));
    EXPECT_EQ(m.Cell(0, 8).ch, VT_REPLACEMENT);
    EXPECT_EQ(m.Cell(0, 9).ch, static_cast<uint32_t>('e'));
    EXPECT_TEXT(m.Row(0).substr(10), "??f");

    // An escape in the middle of a sequence abandons it cleanly.
    Term e(4, 20);
    e.Feed("\xE2\x82\x1b[2Cx");
    EXPECT_EQ(e.Cell(0, 2).ch, static_cast<uint32_t>('x'));

    // DEC special graphics maps to ASCII stand-ins; SI / SO switch sets.
    Term g(4, 20);
    g.Feed("\x1b(0lqk\x1b(Blqk\x1b)0\x0ex\x0fx");
    EXPECT_TEXT(g.Row(0), "+-+lqk|x");
}

void TestRepliesTitleAndIgnoredInput()
{
    Term t(6, 30);
    t.Feed("\x1b[3;7H\x1b[6n");
    EXPECT_TEXT(t.Reply(), "\x1b[3;7R");
    EXPECT_TEXT(t.Reply(), "");
    t.Feed("\x1b[5n\x1b[c\x1b[>c\x1b[18t");
    EXPECT_TEXT(t.Reply(), "\x1b[0n\x1b[?1;2c\x1b[>0;0;0c\x1b[8;6;30t");

    // A program that never reads its replies cannot overflow the queue.
    for (int i = 0; i < 200; ++i)
    {
        t.Feed("\x1b[6n");
    }
    EXPECT_TRUE(t.vt->reply_len <= VT_REPLY_CAP);
    uint8_t part[5];
    EXPECT_EQ(vt_take_reply(t.vt.get(), part, sizeof(part)), 5u);
    EXPECT_TRUE(std::memcmp(part, "\x1b[3;7", 5) == 0);
    (void)t.Reply();

    // OSC 0 / 2 set the title, with either terminator; other OSCs do not.
    t.Feed("\x1b]0;first\x07");
    EXPECT_STREQ(t.vt->title, "first");
    EXPECT_EQ(t.vt->title_changed, 1);
    t.vt->title_changed = 0;
    t.Feed("\x1b]2;second \x01title\x1b\\");
    EXPECT_STREQ(t.vt->title, "second ?title");
    t.Feed("\x1b]52;c;AAAA\x07");
    EXPECT_STREQ(t.vt->title, "second ?title");
    // An over-long title is truncated, never overrun.
    t.Feed("\x1b]0;" + std::string(500, 'T') + "\x07");
    EXPECT_EQ(std::strlen(t.vt->title), static_cast<std::size_t>(VT_TITLE_CAP - 1));

    // Strings and unknown sequences are consumed whole: no stray glyphs.
    Term q(4, 30);
    q.Feed("A\x1bP1$r0m\x1b\\B\x1b_app\x1b\\C\x1b[?2026hD\x1b[1;2;3zE\x1b[<0;1;1MF\x1b#3G\x1b[=5uH");
    EXPECT_TEXT(q.Row(0), "ABCDEFGH");

    // Too many parameters discards the sequence; a huge parameter is clamped.
    q.Feed("\r\x1b[2K\x1b[1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1;1mX\x1b[99999999999999999999CY");
    EXPECT_TEXT(q.Row(0).substr(0, 1), "X");
    EXPECT_EQ(q.Cell(0, 0).attr, VT_ATTR_FG_DEFAULT | VT_ATTR_BG_DEFAULT);
    EXPECT_EQ(q.Cell(0, 29).ch, static_cast<uint32_t>('Y'));

    // A control inside a CSI acts, and the sequence still completes.
    Term c(4, 30);
    c.Feed("ab\x1b[\r2Cx");
    EXPECT_TEXT(c.Row(0), "abx");
    // CAN aborts a sequence.
    c.Feed("\r\x1b[2K\x1b[3\x18"
           "Cz");
    EXPECT_TEXT(c.Row(0), "Cz");

    // Modes the client reads.
    Term m(4, 30);
    m.Feed("\x1b[?25l\x1b[?1h\x1b[?2004h\x1b[?1000h\x1b[5 q\x1b=");
    EXPECT_EQ(m.vt->mode_cursor_visible, 0);
    EXPECT_EQ(m.vt->mode_app_cursor, 1);
    EXPECT_EQ(m.vt->mode_bracketed_paste, 1);
    EXPECT_EQ(m.vt->mode_mouse, 1);
    EXPECT_EQ(m.vt->cursor_style, 5);
    EXPECT_EQ(m.vt->mode_app_keypad, 1);
    m.Feed("\x1b[?25h\x1b[?1l\x1b[?2004l\x1b[?1000l\x1b[!p");
    EXPECT_EQ(m.vt->mode_cursor_visible, 1);
    EXPECT_EQ(m.vt->mode_app_cursor, 0);
    EXPECT_EQ(m.vt->mode_bracketed_paste, 0);
    EXPECT_EQ(m.vt->mode_mouse, 0);

    // The bell is reported, not drawn.
    m.Feed("\x07");
    EXPECT_EQ(m.vt->bell, 1);
    EXPECT_TEXT(m.Row(0), "");
}

void TestKeyEncoding()
{
    Term t(4, 20);
    const vt_t* vt = t.vt.get();
    EXPECT_TEXT(Key(vt, VT_KEY_UP), "\x1b[A");
    EXPECT_TEXT(Key(vt, VT_KEY_LEFT), "\x1b[D");
    EXPECT_TEXT(Key(vt, VT_KEY_HOME), "\x1b[H");
    EXPECT_TEXT(Key(vt, VT_KEY_END), "\x1b[F");
    EXPECT_TEXT(Key(vt, VT_KEY_DELETE), "\x1b[3~");
    EXPECT_TEXT(Key(vt, VT_KEY_PAGE_UP), "\x1b[5~");
    EXPECT_TEXT(Key(vt, VT_KEY_INSERT), "\x1b[2~");
    EXPECT_TEXT(Key(vt, VT_KEY_F1), "\x1bOP");
    EXPECT_TEXT(Key(vt, VT_KEY_F4), "\x1bOS");
    EXPECT_TEXT(Key(vt, VT_KEY_F5), "\x1b[15~");
    EXPECT_TEXT(Key(vt, VT_KEY_F12), "\x1b[24~");
    EXPECT_TEXT(Key(vt, VT_KEY_ENTER), "\r");
    EXPECT_TEXT(Key(vt, VT_KEY_TAB), "\t");
    EXPECT_TEXT(Key(vt, VT_KEY_TAB, VT_MOD_SHIFT), "\x1b[Z");
    EXPECT_TEXT(Key(vt, VT_KEY_BACKSPACE), "\x7f");
    EXPECT_TEXT(Key(vt, VT_KEY_BACKSPACE, VT_MOD_CTRL), "\x08");
    EXPECT_TEXT(Key(vt, VT_KEY_ESCAPE), "\x1b");
    EXPECT_TEXT(Key(vt, VT_KEY_ENTER, VT_MOD_ALT), "\x1b\r");

    // xterm modifier parameters: 2 Shift, 3 Alt, 5 Ctrl, 6 Ctrl+Shift.
    EXPECT_TEXT(Key(vt, VT_KEY_RIGHT, VT_MOD_CTRL), "\x1b[1;5C");
    EXPECT_TEXT(Key(vt, VT_KEY_UP, VT_MOD_SHIFT), "\x1b[1;2A");
    EXPECT_TEXT(Key(vt, VT_KEY_F2, VT_MOD_ALT), "\x1b[1;3Q");
    EXPECT_TEXT(Key(vt, VT_KEY_DELETE, VT_MOD_CTRL | VT_MOD_SHIFT), "\x1b[3;6~");
    EXPECT_TEXT(Key(vt, VT_KEY_F5, VT_MOD_SHIFT), "\x1b[15;2~");

    // Application cursor mode switches the unmodified cursor keys to SS3.
    t.Feed("\x1b[?1h");
    EXPECT_TEXT(Key(vt, VT_KEY_UP), "\x1bOA");
    EXPECT_TEXT(Key(vt, VT_KEY_HOME), "\x1bOH");
    EXPECT_TEXT(Key(vt, VT_KEY_UP, VT_MOD_CTRL), "\x1b[1;5A");
    EXPECT_TEXT(Key(vt, VT_KEY_DELETE), "\x1b[3~");

    // Unknown key, and a buffer that is too small.
    EXPECT_TEXT(Key(vt, 9999), "");
    uint8_t tiny[2];
    EXPECT_EQ(vt_encode_key(vt, VT_KEY_F5, 0, tiny, sizeof(tiny)), 0u);

    // Characters.
    EXPECT_TEXT(Char('a'), "a");
    EXPECT_EQ(Char('c', VT_MOD_CTRL), std::string("\x03", 1));
    EXPECT_EQ(Char('C', VT_MOD_CTRL), std::string("\x03", 1));
    EXPECT_EQ(Char('d', VT_MOD_CTRL), std::string("\x04", 1));
    EXPECT_EQ(Char('[', VT_MOD_CTRL), std::string("\x1b", 1));
    EXPECT_EQ(Char(' ', VT_MOD_CTRL), std::string("\0", 1));
    EXPECT_EQ(Char('?', VT_MOD_CTRL), std::string("\x7f", 1));
    EXPECT_EQ(Char('z', VT_MOD_CTRL), std::string("\x1a", 1));
    EXPECT_EQ(Char('x', VT_MOD_ALT), std::string("\x1bx", 2));
    EXPECT_EQ(Char('l', VT_MOD_ALT | VT_MOD_CTRL), std::string("\x1b\x0c", 2));
    EXPECT_EQ(Char(0xE9), std::string("\xC3\xA9", 2));
    EXPECT_EQ(Char(0x20AC), std::string("\xE2\x82\xAC", 3));
    EXPECT_EQ(Char(0x1F600), std::string("\xF0\x9F\x98\x80", 4));
    EXPECT_TEXT(Char(0x110000), "");
    // Ctrl has no meaning for a digit like '1': it stays itself.
    EXPECT_TEXT(Char('1', VT_MOD_CTRL), "1");
}

void TestResizeAndCopy()
{
    Term t(6, 20, 8);
    t.Feed("one\r\ntwo\r\nthree\r\nfour\r\nfive\r\nsix");
    EXPECT_EQ(t.vt->row, 5);
    // Shrinking below the cursor row scrolls the top into history.
    vt_resize(t.vt.get(), 4, 20);
    EXPECT_EQ(t.vt->rows, 4);
    EXPECT_EQ(t.vt->row, 3);
    EXPECT_TEXT(t.Row(0), "three");
    EXPECT_TEXT(t.Row(3), "six");
    EXPECT_EQ(t.vt->sb_count, 2u);
    EXPECT_TEXT(t.Row(0, 2), "one");

    // Narrower clips; growing back shows blanks, not the clipped text.
    t.Feed("\x1b[1;1H0123456789ABCDEFGHIJ");
    vt_resize(t.vt.get(), 4, 20);
    vt_resize(t.vt.get(), 4, VT_MIN_COLS);
    vt_resize(t.vt.get(), 6, 30);
    EXPECT_TEXT(t.Row(0), "0123456789ABCDEFGHIJ");
    EXPECT_TEXT(t.Row(4), "");
    EXPECT_EQ(t.vt->bottom, 5);

    // Out-of-range geometry clamps to the supported box.
    vt_resize(t.vt.get(), 100000, 100000);
    EXPECT_EQ(t.vt->rows, VT_MAX_ROWS);
    EXPECT_EQ(t.vt->cols, VT_MAX_COLS);
    vt_resize(t.vt.get(), -5, 0);
    EXPECT_EQ(t.vt->rows, VT_MIN_ROWS);
    EXPECT_EQ(t.vt->cols, VT_MIN_COLS);
    EXPECT_TRUE(t.vt->row < t.vt->rows);
    EXPECT_TRUE(t.vt->col < t.vt->cols);

    // Shrinking columns really drops what no longer fits.
    Term n(4, 40);
    n.Feed("0123456789012345678901234567890123456789");
    vt_resize(n.vt.get(), 4, 25);
    vt_resize(n.vt.get(), 4, 40);
    EXPECT_TEXT(n.Row(0), "0123456789012345678901234");

    // Screen text for the clipboard.
    Term c(4, 20, 4);
    c.Feed("a b\r\n\r\n\xC3\xA9x  ");
    char text[128];
    const std::size_t len = vt_copy_view_text(c.vt.get(), 0, text, sizeof(text));
    EXPECT_STREQ(text, "a b\n\n?x\n\n");
    EXPECT_EQ(len, std::strlen(text));
    char small[6];
    (void)vt_copy_view_text(c.vt.get(), 0, small, sizeof(small));
    EXPECT_TRUE(std::strlen(small) < sizeof(small));
    char none[1] = {'x'};
    EXPECT_EQ(vt_copy_view_text(c.vt.get(), 0, none, 0), 0u);
    EXPECT_EQ(none[0], 'x');
}

// Seeded xorshift stream biased towards escape-sequence bytes, with random
// resizes and screen switches. The assertions are the invariants every
// renderer relies on; the memory-safety verdict comes from the sanitizers.
void TestRandomInputStaysInBounds()
{
    static const char kAlphabet[] =
        "\x1b\x1b\x1b[[[]]??;;;:0123456789hlmHJKABCDrLMPSTX@dGnbcst<>=!\" #()78DEM\\\x07\x08\t\n\r"
        "\x0e\x0f\x18\x9b\xc3\xa9\xe2\x82\xac\xf0\x9f\xffQq";
    uint64_t state = 0x9E3779B97F4A7C15ull;
    auto next = [&state]()
    {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        return state;
    };
    Term t(24, 80, 16);
    uint8_t chunk[97];
    for (int round = 0; round < 4000; ++round)
    {
        const std::size_t len = 1 + static_cast<std::size_t>(next() % sizeof(chunk));
        for (std::size_t i = 0; i < len; ++i)
        {
            const uint64_t r = next();
            chunk[i] = (r & 3u) == 0 ? static_cast<uint8_t>(r >> 8)
                                     : static_cast<uint8_t>(kAlphabet[(r >> 8) % (sizeof(kAlphabet) - 1)]);
        }
        vt_feed(t.vt.get(), chunk, len);
        if ((next() % 37u) == 0)
        {
            vt_resize(t.vt.get(), static_cast<int>(next() % 70u), static_cast<int>(next() % 200u));
        }
        const vt_t* vt = t.vt.get();
        VT_REQUIRE(vt->rows >= VT_MIN_ROWS && vt->rows <= VT_MAX_ROWS);
        VT_REQUIRE(vt->cols >= VT_MIN_COLS && vt->cols <= VT_MAX_COLS);
        VT_REQUIRE(vt->row >= 0 && vt->row < vt->rows);
        VT_REQUIRE(vt->col >= 0 && vt->col < vt->cols);
        VT_REQUIRE(vt->top >= 0 && vt->top <= vt->bottom && vt->bottom < vt->rows);
        VT_REQUIRE(vt->sb_count <= vt->sb_cap && vt->sb_head < vt->sb_cap);
        VT_REQUIRE(vt->reply_len <= VT_REPLY_CAP);
        VT_REQUIRE(vt->osc_len <= VT_OSC_CAP);
        VT_REQUIRE(vt->nparams <= VT_MAX_PARAMS);
        VT_REQUIRE(vt->title[VT_TITLE_CAP - 1] == '\0');
        // Every row of every view is readable (the sanitizers check the range).
        const uint32_t offset = static_cast<uint32_t>(next() % 24u);
        uint32_t sum = 0;
        for (int r = 0; r < vt->rows; ++r)
        {
            const vt_cell_t* line = vt_view_row(t.vt.get(), offset, r);
            for (int c = 0; c < vt->cols; ++c)
            {
                sum += line[c].ch;
            }
        }
        (void)sum;
        (void)t.Reply();
    }
    // The line map of each screen is still a permutation of the physical lines.
    for (int which = 0; which < 2; ++which)
    {
        std::vector<int> seen(VT_MAX_ROWS, 0);
        for (int r = 0; r < VT_MAX_ROWS; ++r)
        {
            const unsigned line = t.vt->screen[which].line_of_row[r];
            VT_REQUIRE(line < static_cast<unsigned>(VT_MAX_ROWS));
            ++seen[line];
        }
        for (int r = 0; r < VT_MAX_ROWS; ++r)
        {
            EXPECT_EQ(seen[static_cast<std::size_t>(r)], 1);
        }
    }
}

} // namespace

int main()
{
    TestTextWrapAndScroll();
    TestCursorAndErase();
    TestSgr();
    TestScrollRegionAndOrigin();
    TestAlternateScreen();
    TestUtf8();
    TestRepliesTitleAndIgnoredInput();
    TestKeyEncoding();
    TestResizeAndCopy();
    TestRandomInputStaysInBounds();
    return duetos_host_test::finish_main("duet_term_vt_lg");
}
