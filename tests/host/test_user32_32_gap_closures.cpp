/*
 * tests/host/test_user32_32_gap_closures.cpp
 *
 * Host regression tests for the GAP closures in the i386 (PE32) user32
 * companion (userland/libs/user32_32). The DLL itself is freestanding
 * i386 and cannot run on the host, so each closure keeps its logic in
 * a pure header that both the DLL and this test include:
 *
 *   user32_32_nls.h       Windows-1252 conversion (LoadStringA
 *                         narrowing), DBCS lead bytes and CharNextExA /
 *                         CharPrevExA stepping, surrogate-pair stepping
 *                         for CharNextW / CharPrevW, case mapping.
 *   user32_32_msg_pure.h  The SetTimer TIMERPROC table and the
 *                         disabled-window input classification.
 *   user32_32_image.h     LoadImage size rules (LR_DEFAULTSIZE), the
 *                         DIB renderer that lifts the 128x128 bitmap
 *                         bound, the .bmp / .ico / .cur parsers behind
 *                         LR_LOADFROMFILE, and the LR_SHARED cache.
 */

#include "host_test_helper.h"

#include "../../userland/libs/user32_32/user32_32_image.h"
#include "../../userland/libs/user32_32/user32_32_msg_pure.h"
#include "../../userland/libs/user32_32/user32_32_nls.h"

#include <cstdint>
#include <cstring>
#include <vector>

// Every value compared below is a small non-negative integer held in
// a mix of char / unsigned char / unsigned short / int / unsigned.
// Compare them as unsigned so no compiler sees a signed/unsigned or
// narrowing mismatch inside EXPECT_EQ.
#define EXPECT_U(a, b) EXPECT_EQ(static_cast<unsigned>(a), static_cast<unsigned>(b))

namespace
{

using Bytes = std::vector<unsigned char>;

void PutU16(Bytes& b, std::size_t off, unsigned v)
{
    b[off] = static_cast<unsigned char>(v & 0xFFu);
    b[off + 1] = static_cast<unsigned char>((v >> 8) & 0xFFu);
}

void PutU32(Bytes& b, std::size_t off, std::uint32_t v)
{
    PutU16(b, off, v & 0xFFFFu);
    PutU16(b, off + 2, (v >> 16) & 0xFFFFu);
}

// A BITMAPINFOHEADER at `off`. `height` is the raw biHeight.
void PutBih(Bytes& b, std::size_t off, unsigned width, std::int32_t height, unsigned bpp, unsigned clr_used = 0)
{
    PutU32(b, off + 0, 40);
    PutU32(b, off + 4, width);
    PutU32(b, off + 8, static_cast<std::uint32_t>(height));
    PutU16(b, off + 12, 1);
    PutU16(b, off + 14, bpp);
    PutU32(b, off + 16, 0); // BI_RGB
    PutU32(b, off + 32, clr_used);
}

// A 24-bpp .bmp file whose pixel (x, y) -- y counted from the TOP of
// the picture -- is B = x, G = y, R = 0x40.
Bytes MakeBmp24(unsigned w, unsigned h, bool top_down)
{
    const unsigned stride = ((w * 24u + 31u) / 32u) * 4u;
    Bytes f(14 + 40 + static_cast<std::size_t>(stride) * h, 0);
    f[0] = 'B';
    f[1] = 'M';
    PutU32(f, 2, static_cast<std::uint32_t>(f.size()));
    PutU32(f, 10, 54);
    PutBih(f, 14, w, top_down ? -static_cast<std::int32_t>(h) : static_cast<std::int32_t>(h), 24);
    for (unsigned y = 0; y < h; ++y)
    {
        const unsigned file_row = top_down ? y : h - 1u - y;
        unsigned char* row = f.data() + 54 + static_cast<std::size_t>(file_row) * stride;
        for (unsigned x = 0; x < w; ++x)
        {
            row[x * 3u + 0u] = static_cast<unsigned char>(x & 0xFFu);
            row[x * 3u + 1u] = static_cast<unsigned char>(y & 0xFFu);
            row[x * 3u + 2u] = 0x40;
        }
    }
    return f;
}

// One 32-bpp icon / cursor image body: BITMAPINFOHEADER (biHeight is
// doubled), the XOR rows, then the 1-bpp AND mask. Every pixel is
// B = `tag`, G = x, R = y(from top), A = 0xFF; the AND mask marks the
// top-left pixel transparent.
Bytes MakeIconDib(unsigned dim, unsigned char tag)
{
    const unsigned and_stride = ((dim + 31u) / 32u) * 4u;
    Bytes d(40 + static_cast<std::size_t>(dim) * dim * 4u + static_cast<std::size_t>(and_stride) * dim, 0);
    PutBih(d, 0, dim, static_cast<std::int32_t>(dim * 2u), 32);
    for (unsigned y = 0; y < dim; ++y)
    {
        unsigned char* row = d.data() + 40 + static_cast<std::size_t>(dim - 1u - y) * dim * 4u;
        for (unsigned x = 0; x < dim; ++x)
        {
            row[x * 4u + 0u] = tag;
            row[x * 4u + 1u] = static_cast<unsigned char>(x);
            row[x * 4u + 2u] = static_cast<unsigned char>(y);
            row[x * 4u + 3u] = 0xFF;
        }
    }
    // AND mask is bottom-up too: the picture's top row is the last one.
    d[40 + static_cast<std::size_t>(dim) * dim * 4u + static_cast<std::size_t>(dim - 1u) * and_stride] = 0x80;
    return d;
}

// An .ico (type 1) or .cur (type 2) file holding a 16x16 and a 32x32
// image. For a cursor the directory's planes / bit-count words are the
// hot spot.
Bytes MakeIcoFile(unsigned type)
{
    const Bytes small = MakeIconDib(16, 0x11);
    const Bytes large = MakeIconDib(32, 0x22);
    Bytes f(6 + 2 * 16, 0);
    PutU16(f, 2, type);
    PutU16(f, 4, 2);
    const Bytes* bodies[2] = {&small, &large};
    const unsigned dims[2] = {16, 32};
    for (unsigned i = 0; i < 2; ++i)
    {
        const std::size_t e = 6 + i * 16u;
        f[e + 0] = static_cast<unsigned char>(dims[i]);
        f[e + 1] = static_cast<unsigned char>(dims[i]);
        PutU16(f, e + 4, type == 2 ? 3u + i : 1u);  // xHot / planes
        PutU16(f, e + 6, type == 2 ? 5u + i : 32u); // yHot / bit count
        PutU32(f, e + 8, static_cast<std::uint32_t>(bodies[i]->size()));
        PutU32(f, e + 12, static_cast<std::uint32_t>(f.size()));
        f.insert(f.end(), bodies[i]->begin(), bodies[i]->end());
    }
    return f;
}

// ---------------------------------------------------------------- NLS

void TestCp1252Conversion()
{
    // LoadStringA narrowing: the 1252-only characters get their real
    // byte, not '?', and an unencodable one gets the default char.
    EXPECT_U(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x20AC)), 0x80u); // euro
    EXPECT_U(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x2019)), 0x92u); // right quote
    EXPECT_U(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x2122)), 0x99u); // trade mark
    EXPECT_U(static_cast<unsigned char>(user32_32_wide_to_acp_char(0x00E9)), 0xE9u); // e acute
    EXPECT_U(user32_32_wide_to_acp_char('A'), 'A');
    EXPECT_U(user32_32_wide_to_acp_char(0x0100), '?'); // A macron: not in 1252
    EXPECT_U(user32_32_wide_to_acp_char(0x4E2D), '?'); // CJK
    EXPECT_U(user32_32_wide_to_acp_char(0xD83D), '?'); // lone surrogate

    EXPECT_U(user32_32_cp1252_to_wide(0x80), 0x20ACu);
    EXPECT_U(user32_32_cp1252_to_wide(0x9F), 0x0178u);
    EXPECT_U(user32_32_cp1252_to_wide(0x81), 0x0081u); // undefined in 1252 -> C1
    EXPECT_U(user32_32_cp1252_to_wide(0xFF), 0x00FFu);

    // Every byte survives byte -> wide -> byte.
    for (unsigned b = 0; b < 256; ++b)
    {
        unsigned char back = 0;
        EXPECT_TRUE(user32_32_wide_to_cp1252(user32_32_cp1252_to_wide(static_cast<unsigned char>(b)), &back));
        EXPECT_U(static_cast<unsigned>(back), b);
    }
    // A failed conversion leaves the output alone.
    unsigned char keep = 0x5A;
    EXPECT_FALSE(user32_32_wide_to_cp1252(0x0416, &keep));
    EXPECT_U(keep, 0x5Au);
}

void TestDbcsLeadBytes()
{
    EXPECT_U(user32_32_resolve_code_page(USER32_32_CP_ACP), 1252u);
    EXPECT_U(user32_32_resolve_code_page(USER32_32_CP_THREAD_ACP), 1252u);
    EXPECT_U(user32_32_resolve_code_page(USER32_32_CP_OEMCP), 437u);
    EXPECT_U(user32_32_resolve_code_page(932u), 932u);

    // The ANSI code page is single-byte: no byte is a lead byte.
    for (unsigned b = 0; b < 256; ++b)
        EXPECT_FALSE(user32_32_is_dbcs_lead_byte(USER32_32_CP_ACP, static_cast<unsigned char>(b)));

    EXPECT_TRUE(user32_32_is_dbcs_lead_byte(932, 0x81));
    EXPECT_TRUE(user32_32_is_dbcs_lead_byte(932, 0x9F));
    EXPECT_FALSE(user32_32_is_dbcs_lead_byte(932, 0xA0)); // half-width katakana range
    EXPECT_FALSE(user32_32_is_dbcs_lead_byte(932, 0xDF));
    EXPECT_TRUE(user32_32_is_dbcs_lead_byte(932, 0xE0));
    EXPECT_TRUE(user32_32_is_dbcs_lead_byte(932, 0xFC));
    EXPECT_FALSE(user32_32_is_dbcs_lead_byte(932, 0xFD));
    EXPECT_FALSE(user32_32_is_dbcs_lead_byte(932, 0x80));
    EXPECT_TRUE(user32_32_is_dbcs_lead_byte(936, 0x81));
    EXPECT_TRUE(user32_32_is_dbcs_lead_byte(949, 0xFE));
    EXPECT_FALSE(user32_32_is_dbcs_lead_byte(950, 0xFF));
    EXPECT_FALSE(user32_32_is_dbcs_lead_byte(950, 0x7F));
    EXPECT_TRUE(user32_32_is_dbcs_lead_byte(1361, 0x84));
    EXPECT_FALSE(user32_32_is_dbcs_lead_byte(1361, 0xD4));
}

void TestCharNextPrevA()
{
    // Shift-JIS: 'A', U+30BD (0x83 0x5C -- the trail byte is '\\'), 'B'.
    const char sjis[] = {'A', '\x83', '\x5C', 'B', '\0'};
    EXPECT_TRUE(user32_32_char_next_a(932, sjis) == sjis + 1);
    EXPECT_TRUE(user32_32_char_next_a(932, sjis + 1) == sjis + 3); // lead + trail
    EXPECT_TRUE(user32_32_char_next_a(932, sjis + 3) == sjis + 4);
    EXPECT_TRUE(user32_32_char_next_a(932, sjis + 4) == sjis + 4); // stays on the NUL

    // Walking backwards must not mistake the 0x5C trail byte for '\\'.
    EXPECT_TRUE(user32_32_char_prev_a(932, sjis, sjis + 4) == sjis + 3);
    EXPECT_TRUE(user32_32_char_prev_a(932, sjis, sjis + 3) == sjis + 1);
    EXPECT_TRUE(user32_32_char_prev_a(932, sjis, sjis + 1) == sjis);
    EXPECT_TRUE(user32_32_char_prev_a(932, sjis, sjis) == sjis);

    // A lead byte with no trail byte before the terminator is one step
    // and never runs past the NUL.
    const char dangling[] = {'x', '\x83', '\0'};
    EXPECT_TRUE(user32_32_char_next_a(932, dangling + 1) == dangling + 2);

    // The same bytes in the ANSI code page are three one-byte chars.
    EXPECT_TRUE(user32_32_char_next_a(USER32_32_CP_ACP, sjis + 1) == sjis + 2);
    EXPECT_TRUE(user32_32_char_prev_a(USER32_32_CP_ACP, sjis, sjis + 3) == sjis + 2);
    EXPECT_TRUE(user32_32_char_prev_a(USER32_32_CP_ACP, sjis, sjis) == sjis);
}

void TestCharNextPrevW()
{
    // 'a', U+1F600 (D83D DE00), 'b'.
    const unsigned short s[] = {'a', 0xD83D, 0xDE00, 'b', 0};
    EXPECT_TRUE(user32_32_char_next_w(s) == s + 1);
    EXPECT_TRUE(user32_32_char_next_w(s + 1) == s + 3); // the pair is one character
    EXPECT_TRUE(user32_32_char_next_w(s + 3) == s + 4);
    EXPECT_TRUE(user32_32_char_next_w(s + 4) == s + 4);

    EXPECT_TRUE(user32_32_char_prev_w(s, s + 4) == s + 3);
    EXPECT_TRUE(user32_32_char_prev_w(s, s + 3) == s + 1); // back over the pair
    EXPECT_TRUE(user32_32_char_prev_w(s, s + 1) == s);
    EXPECT_TRUE(user32_32_char_prev_w(s, s) == s);
    // Starting inside the string must not reach before `start`.
    EXPECT_TRUE(user32_32_char_prev_w(s + 2, s + 3) == s + 2);

    // Unpaired surrogates are single code units.
    const unsigned short lone_high[] = {0xD83D, 'x', 0};
    EXPECT_TRUE(user32_32_char_next_w(lone_high) == lone_high + 1);
    const unsigned short lone_low[] = {'x', 0xDE00, 0};
    EXPECT_TRUE(user32_32_char_prev_w(lone_low, lone_low + 2) == lone_low + 1);
    const unsigned short high_at_end[] = {0xD83D, 0};
    EXPECT_TRUE(user32_32_char_next_w(high_at_end) == high_at_end + 1);
}

void TestCaseMapping()
{
    EXPECT_U(user32_32_wide_upper('a'), static_cast<unsigned short>('A'));
    EXPECT_U(user32_32_wide_lower('Z'), static_cast<unsigned short>('z'));
    EXPECT_U(user32_32_wide_upper('1'), static_cast<unsigned short>('1'));
    EXPECT_U(user32_32_wide_upper(0x00E9), 0x00C9u); // e acute
    EXPECT_U(user32_32_wide_lower(0x00C9), 0x00E9u);
    EXPECT_U(user32_32_wide_upper(0x00F7), 0x00F7u); // division sign
    EXPECT_U(user32_32_wide_lower(0x00D7), 0x00D7u); // multiplication sign
    EXPECT_U(user32_32_wide_upper(0x00DF), 0x00DFu); // sharp s: no simple capital
    EXPECT_U(user32_32_wide_upper(0x00FF), 0x0178u); // y diaeresis
    EXPECT_U(user32_32_wide_lower(0x0178), 0x00FFu);
    EXPECT_U(user32_32_wide_upper(0x0101), 0x0100u); // a macron
    EXPECT_U(user32_32_wide_upper(0x013A), 0x0139u); // l acute (odd-capital run)
    EXPECT_U(user32_32_wide_lower(0x017D), 0x017Eu); // z caron
    EXPECT_U(user32_32_wide_upper(0x03B1), 0x0391u); // alpha
    EXPECT_U(user32_32_wide_upper(0x03C2), 0x03A3u); // final sigma
    EXPECT_U(user32_32_wide_lower(0x03A3), 0x03C3u);
    EXPECT_U(user32_32_wide_upper(0x03AC), 0x0386u); // alpha tonos
    EXPECT_U(user32_32_wide_lower(0x038F), 0x03CEu); // omega tonos
    EXPECT_U(user32_32_wide_upper(0x0436), 0x0416u); // zhe
    EXPECT_U(user32_32_wide_lower(0x0401), 0x0451u); // io
    EXPECT_U(user32_32_wide_upper(0x04CF), 0x04C0u); // palochka
    EXPECT_U(user32_32_wide_upper(0x0561), 0x0531u); // armenian ayb
    EXPECT_U(user32_32_wide_upper(0x1E01), 0x1E00u);
    EXPECT_U(user32_32_wide_upper(0xFF41), 0xFF21u); // fullwidth a
    EXPECT_U(user32_32_wide_upper(0x4E2D), 0x4E2Du); // caseless

    // The two tables must be inverses of each other everywhere except
    // the documented many-to-one mappings.
    for (unsigned c = 0; c < 0x10000u; ++c)
    {
        const unsigned short w = static_cast<unsigned short>(c);
        const unsigned short lo = user32_32_wide_lower(w);
        const unsigned short up = user32_32_wide_upper(w);
        if (lo != w && c != 0x0130u) // I with dot lowers to plain i
            EXPECT_U(user32_32_wide_upper(lo), w);
        if (up != w && c != 0x00B5u && c != 0x0131u && c != 0x017Fu && c != 0x03C2u)
            EXPECT_U(user32_32_wide_lower(up), w);
        EXPECT_FALSE(lo != w && up != w); // nothing is both upper and lower case
    }

    // ANSI forms: 1252 letters above 0x7F map, and a result with no
    // 1252 byte leaves the input alone.
    EXPECT_U(static_cast<unsigned char>(user32_32_acp_upper(static_cast<char>(0xE9))), 0xC9u);
    EXPECT_U(static_cast<unsigned char>(user32_32_acp_lower(static_cast<char>(0xC9))), 0xE9u);
    EXPECT_U(static_cast<unsigned char>(user32_32_acp_upper(static_cast<char>(0xFF))), 0x9Fu); // -> Y diaeresis
    EXPECT_U(static_cast<unsigned char>(user32_32_acp_upper(static_cast<char>(0x9A))), 0x8Au); // s caron
    EXPECT_U(static_cast<unsigned char>(user32_32_acp_lower(static_cast<char>(0x8C))), 0x9Cu); // OE
    EXPECT_U(static_cast<unsigned char>(user32_32_acp_upper(static_cast<char>(0xB5))),
             0xB5u); // micro: capital is Greek
    EXPECT_U(user32_32_acp_upper('q'), 'Q');

    EXPECT_TRUE(user32_32_wide_is_alpha('x'));
    EXPECT_TRUE(user32_32_wide_is_alpha(0x00DF));
    EXPECT_TRUE(user32_32_wide_is_alpha(0x0416));
    EXPECT_FALSE(user32_32_wide_is_alpha('5'));
    EXPECT_FALSE(user32_32_wide_is_alpha(0x00D7));
    EXPECT_FALSE(user32_32_wide_is_alpha(0x20AC));
}

// ------------------------------------------------------ timers + input

void TestTimerProcTable()
{
    User32TimerProcTable tbl;
    std::memset(&tbl, 0, sizeof(tbl));

    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 7u), 0u);
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 7u, 0x401000u));
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 7u), 0x401000u);
    // Keyed on BOTH the window and the id.
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 8u), 0u);
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10003u, 7u), 0u);

    // Re-arming replaces the callback in place.
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 7u, 0x402000u));
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 7u), 0x402000u);
    // Re-arming with a NULL TIMERPROC turns it back into a plain timer.
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 7u, 0u));
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 7u), 0u);
    // A timer that never had a callback takes no slot.
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 9u, 0u));
    for (int i = 0; i < USER32_32_TIMER_PROC_CAP; ++i)
        EXPECT_U(tbl.slots[i].hwnd, 0u);

    // A NULL window has no timers here.
    EXPECT_FALSE(user32_32_timer_proc_set(&tbl, 0u, 1u, 0x401000u));
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0u, 1u), 0u);

    // KillTimer / window destruction.
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 1u, 0x401000u));
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 2u, 0x401010u));
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10005u, 1u, 0x401020u));
    EXPECT_TRUE(user32_32_timer_proc_clear(&tbl, 0x10002u, 1u));
    EXPECT_FALSE(user32_32_timer_proc_clear(&tbl, 0x10002u, 1u));
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 2u), 0x401010u);
    EXPECT_U(user32_32_timer_proc_clear_window(&tbl, 0x10002u), 1u);
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 2u), 0u);
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10005u, 1u), 0x401020u);
    EXPECT_U(user32_32_timer_proc_clear_window(&tbl, 0x10005u), 1u);

    // A full table refuses a new callback (SetTimer then fails rather
    // than arming a timer that would reach the wrong procedure), but
    // still lets an existing one be replaced or cleared.
    for (unsigned i = 0; i < static_cast<unsigned>(USER32_32_TIMER_PROC_CAP); ++i)
        EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 100u + i, 0x500000u + i));
    EXPECT_FALSE(user32_32_timer_proc_set(&tbl, 0x10002u, 999u, 0x600000u));
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 999u), 0u);
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 100u, 0x700000u));
    EXPECT_U(user32_32_timer_proc_lookup(&tbl, 0x10002u, 100u), 0x700000u);
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 101u, 0u));
    EXPECT_TRUE(user32_32_timer_proc_set(&tbl, 0x10002u, 999u, 0x600000u));
    EXPECT_U(user32_32_timer_proc_clear_window(&tbl, 0x10002u), static_cast<unsigned>(USER32_32_TIMER_PROC_CAP));
}

void TestInputClassification()
{
    EXPECT_TRUE(user32_32_is_keyboard_msg(0x0100)); // WM_KEYDOWN
    EXPECT_TRUE(user32_32_is_keyboard_msg(0x0102)); // WM_CHAR
    EXPECT_TRUE(user32_32_is_keyboard_msg(0x0105)); // WM_SYSKEYUP
    EXPECT_FALSE(user32_32_is_keyboard_msg(0x00FF));
    EXPECT_FALSE(user32_32_is_keyboard_msg(0x0111)); // WM_COMMAND
    EXPECT_TRUE(user32_32_is_mouse_msg(0x0200));     // WM_MOUSEMOVE
    EXPECT_TRUE(user32_32_is_mouse_msg(0x0201));     // WM_LBUTTONDOWN
    EXPECT_TRUE(user32_32_is_mouse_msg(0x020A));     // WM_MOUSEWHEEL
    EXPECT_FALSE(user32_32_is_mouse_msg(0x020F));
    EXPECT_FALSE(user32_32_is_mouse_msg(USER32_32_WM_TIMER));
    EXPECT_FALSE(user32_32_is_mouse_msg(0x000F)); // WM_PAINT is never filtered

    // Wheel messages carry screen coordinates and are not translated.
    EXPECT_TRUE(user32_32_mouse_msg_has_client_point(0x0201));
    EXPECT_FALSE(user32_32_mouse_msg_has_client_point(0x020A));
    EXPECT_FALSE(user32_32_mouse_msg_has_client_point(0x020E));
    EXPECT_FALSE(user32_32_mouse_msg_has_client_point(0x0100));

    // Re-addressing a click from a child at (30, 40) in its parent:
    // child-client (5, 6) becomes parent-client (35, 46).
    EXPECT_U(user32_32_lparam_offset_point((6u << 16) | 5u, 30, 40), (46u << 16) | 35u);
    // Coordinates are signed 16-bit and may go negative.
    EXPECT_U(user32_32_lparam_offset_point((2u << 16) | 3u, -10, -5), (0xFFFDu << 16) | 0xFFF9u);
    EXPECT_U(user32_32_lparam_offset_point((0xFFFDu << 16) | 0xFFF9u, 10, 5), (2u << 16) | 3u);
}

// -------------------------------------------------------------- images

void TestLoadImageSizeRules()
{
    const unsigned kDef = USER32_32_LR_DEFAULTSIZE;
    // An explicit size always wins.
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_ICON, 48, 0, 32), 48u);
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_ICON, 48, kDef, 32), 48u);
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_BITMAP, 200, 0, 0), 200u);
    // Zero + LR_DEFAULTSIZE -> the system metric, icons and cursors only.
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_ICON, 0, kDef, 32), 32u);
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_CURSOR, 0, kDef, 24), 24u);
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_BITMAP, 0, kDef, 32), 0u);
    // Zero without the flag -> the resource's own size.
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_ICON, 0, 0, 32), 0u);
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_CURSOR, 0, USER32_32_LR_SHARED, 32), 0u);
    // A negative request is not a size.
    EXPECT_U(user32_32_lr_axis(USER32_32_IMAGE_BITMAP, -5, 0, 0), 0u);
}

void TestScaleStep()
{
    const unsigned pairs[][2] = {{1, 1},    {7, 7},     {3, 10},    {10, 3},   {200, 64},
                                 {64, 200}, {16384, 5}, {5, 16384}, {255, 256}};
    for (const auto& p : pairs)
    {
        User32ScaleStep st;
        user32_32_scale_step_init(&st, p[0], p[1]);
        for (unsigned i = 0; i < p[1]; ++i)
        {
            EXPECT_U(st.index, static_cast<unsigned>((static_cast<unsigned long long>(i) * p[0]) / p[1]));
            EXPECT_TRUE(st.index < p[0]);
            user32_32_scale_step_next(&st);
        }
    }
}

void TestBmpFileAndRender()
{
    // Bigger than the old 128x128 ceiling, bottom-up, odd width so the
    // rows are padded.
    const unsigned w = 201, h = 150;
    const Bytes file = MakeBmp24(w, h, false);
    EXPECT_TRUE(user32_32_bmp_file_extent(file.data(), 54) == static_cast<unsigned long long>(file.size()));

    User32DibView dib;
    EXPECT_TRUE(user32_32_bmp_file_view(file.data(), static_cast<unsigned>(file.size()), &dib));
    EXPECT_U(dib.width, w);
    EXPECT_U(dib.height, h);
    EXPECT_U(dib.bpp, 24u);
    EXPECT_U(dib.top_down, 0);
    EXPECT_U(dib.palette_entries, 0u);

    Bytes row(w * 4u), out(static_cast<std::size_t>(w) * h * 4u, 0xEE);
    EXPECT_TRUE(user32_32_dib_render(&dib, row.data(), out.data(), w, h));
    bool ok = true;
    for (unsigned y = 0; y < h && ok; ++y)
        for (unsigned x = 0; x < w && ok; ++x)
        {
            const unsigned char* px = &out[(static_cast<std::size_t>(y) * w + x) * 4u];
            ok = px[0] == (x & 0xFFu) && px[1] == y && px[2] == 0x40 && px[3] == 0xFF;
        }
    EXPECT_TRUE(ok); // top-down output, opaque alpha, every pixel

    // A top-down file renders to the same picture.
    const Bytes td = MakeBmp24(w, h, true);
    User32DibView dib_td;
    EXPECT_TRUE(user32_32_bmp_file_view(td.data(), static_cast<unsigned>(td.size()), &dib_td));
    EXPECT_U(dib_td.top_down, 1);
    Bytes out_td(out.size(), 0);
    EXPECT_TRUE(user32_32_dib_render(&dib_td, row.data(), out_td.data(), w, h));
    EXPECT_TRUE(out == out_td);

    // LoadImage cxDesired / cyDesired: nearest-neighbour stretch.
    const unsigned dw = 67, dh = 300;
    Bytes scaled(static_cast<std::size_t>(dw) * dh * 4u, 0);
    EXPECT_TRUE(user32_32_dib_render(&dib, row.data(), scaled.data(), dw, dh));
    ok = true;
    for (unsigned y = 0; y < dh && ok; ++y)
        for (unsigned x = 0; x < dw && ok; ++x)
        {
            const unsigned sx = x * w / dw, sy = y * h / dh;
            const unsigned char* px = &scaled[(static_cast<std::size_t>(y) * dw + x) * 4u];
            ok = px[0] == (sx & 0xFFu) && px[1] == sy && px[3] == 0xFF;
        }
    EXPECT_TRUE(ok);
    EXPECT_FALSE(user32_32_dib_render(&dib, row.data(), scaled.data(), 0, dh));

    // Malformed files fail closed.
    User32DibView bad;
    EXPECT_FALSE(user32_32_bmp_file_view(file.data(), static_cast<unsigned>(file.size() - 1), &bad)); // truncated
    EXPECT_FALSE(user32_32_bmp_file_view(file.data(), 40, &bad));
    Bytes f2 = file;
    f2[0] = 'X';
    EXPECT_FALSE(user32_32_bmp_file_view(f2.data(), static_cast<unsigned>(f2.size()), &bad)); // not "BM"
    f2 = file;
    PutU32(f2, 30, 1); // BI_RLE8
    EXPECT_FALSE(user32_32_bmp_file_view(f2.data(), static_cast<unsigned>(f2.size()), &bad));
    f2 = file;
    PutU16(f2, 28, 16); // unsupported depth
    EXPECT_FALSE(user32_32_bmp_file_view(f2.data(), static_cast<unsigned>(f2.size()), &bad));
    f2 = file;
    PutU32(f2, 10, 20); // pixel offset inside the header
    EXPECT_FALSE(user32_32_bmp_file_view(f2.data(), static_cast<unsigned>(f2.size()), &bad));
    f2 = file;
    PutU32(f2, 18, 0x7FFFFFFFu); // absurd width
    EXPECT_FALSE(user32_32_bmp_file_view(f2.data(), static_cast<unsigned>(f2.size()), &bad));
    f2 = file;
    PutU32(f2, 22, 0x80000000u); // INT_MIN height
    EXPECT_FALSE(user32_32_bmp_file_view(f2.data(), static_cast<unsigned>(f2.size()), &bad));
    f2 = file;
    PutU32(f2, 14, 12); // OS/2 core header
    EXPECT_FALSE(user32_32_bmp_file_view(f2.data(), static_cast<unsigned>(f2.size()), &bad));
}

void TestBmpFilePalette()
{
    // 3x2, 8 bpp, two-entry palette (biClrUsed = 2), bottom-up.
    Bytes f(14 + 40 + 8 + 2 * 4, 0);
    f[0] = 'B';
    f[1] = 'M';
    PutU32(f, 10, 14 + 40 + 8);
    PutBih(f, 14, 3, 2, 8, 2);
    const unsigned char pal[8] = {0x10, 0x20, 0x30, 0, 0xA0, 0xB0, 0xC0, 0};
    std::memcpy(&f[54], pal, 8);
    const unsigned char bottom[4] = {0, 1, 0, 0}, top[4] = {1, 1, 0, 0};
    std::memcpy(&f[62], bottom, 4);
    std::memcpy(&f[66], top, 4);

    User32DibView dib;
    EXPECT_TRUE(user32_32_bmp_file_view(f.data(), static_cast<unsigned>(f.size()), &dib));
    EXPECT_U(dib.palette_entries, 2u);
    unsigned char row[12], out[24];
    EXPECT_TRUE(user32_32_dib_render(&dib, row, out, 3, 2));
    // Top row of the picture is the LAST row in the file: 1, 1, 0.
    EXPECT_U(out[0], 0xA0u);
    EXPECT_U(out[1], 0xB0u);
    EXPECT_U(out[2], 0xC0u);
    EXPECT_U(out[3], 0xFFu);
    EXPECT_U(out[8], 0x10u);  // (2, 0) -> index 0
    EXPECT_U(out[12], 0x10u); // (0, 1) -> index 0
    EXPECT_U(out[16], 0xA0u); // (1, 1) -> index 1
    EXPECT_U(out[16 + 2], 0xC0u);
}

void TestBgraScale()
{
    // 2x2 -> 4x4 doubles every pixel; alpha is carried through.
    const unsigned char src[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0};
    unsigned char dst[64];
    EXPECT_TRUE(user32_32_bgra_scale(src, 2, 2, dst, 4, 4));
    for (unsigned y = 0; y < 4; ++y)
        for (unsigned x = 0; x < 4; ++x)
            EXPECT_U(std::memcmp(&dst[(y * 4 + x) * 4], &src[((y / 2) * 2 + x / 2) * 4], 4), 0);
    unsigned char down[4];
    EXPECT_TRUE(user32_32_bgra_scale(dst, 4, 4, down, 1, 1));
    EXPECT_U(std::memcmp(down, src, 4), 0);
    EXPECT_FALSE(user32_32_bgra_scale(src, 2, 2, dst, 0, 4));
}

void TestIcoFile()
{
    const Bytes ico = MakeIcoFile(1);
    const unsigned size = static_cast<unsigned>(ico.size());
    User32IcoImage img;

    EXPECT_TRUE(user32_32_ico_file_pick(ico.data(), size, 0, 32, 32, &img));
    EXPECT_U(img.width, 32u);
    EXPECT_U(img.height, 32u);
    EXPECT_U(img.x_hot, 0u);
    EXPECT_TRUE(user32_32_ico_file_pick(ico.data(), size, 0, 16, 16, &img));
    EXPECT_U(img.width, 16u);
    // No exact match: the next image at least as large.
    EXPECT_TRUE(user32_32_ico_file_pick(ico.data(), size, 0, 24, 24, &img));
    EXPECT_U(img.width, 32u);
    // Nothing large enough: the largest there is.
    EXPECT_TRUE(user32_32_ico_file_pick(ico.data(), size, 0, 128, 128, &img));
    EXPECT_U(img.width, 32u);
    // An .ico is not a .cur, and a short buffer is refused.
    EXPECT_FALSE(user32_32_ico_file_pick(ico.data(), size, 1, 32, 32, &img));
    EXPECT_FALSE(user32_32_ico_file_pick(ico.data(), 20, 0, 32, 32, &img));
    // An entry that points past the end of the file is skipped; with
    // both entries bad there is nothing to pick.
    Bytes cut(ico.begin(), ico.begin() + 6 + 32 + 100);
    EXPECT_FALSE(user32_32_ico_file_pick(cut.data(), static_cast<unsigned>(cut.size()), 0, 32, 32, &img));

    EXPECT_TRUE(user32_32_ico_file_pick(ico.data(), size, 0, 16, 16, &img));
    Bytes px(16 * 16 * 4, 0xEE);
    EXPECT_TRUE(user32_32_icon_dib_decode(img.dib, img.dib_size, img.width, img.height, px.data(), 16 * 16));
    // Top-left: masked transparent by the AND mask.
    EXPECT_U(px[0], 0x11u);
    EXPECT_U(px[3], 0u);
    // (3, 5): colour intact, alpha from the 32-bpp image.
    const unsigned char* p = &px[(5 * 16 + 3) * 4];
    EXPECT_U(p[0], 0x11u);
    EXPECT_U(p[1], 3u);
    EXPECT_U(p[2], 5u);
    EXPECT_U(p[3], 0xFFu);
    // Refusals: buffer too small, wrong claimed size, truncated body.
    EXPECT_FALSE(user32_32_icon_dib_decode(img.dib, img.dib_size, img.width, img.height, px.data(), 16 * 16 - 1));
    EXPECT_FALSE(user32_32_icon_dib_decode(img.dib, img.dib_size, 32, 32, px.data(), 32 * 32));
    EXPECT_FALSE(user32_32_icon_dib_decode(img.dib, img.dib_size - 1, img.width, img.height, px.data(), 16 * 16));

    // A .cur carries the hot spot in the directory entry.
    const Bytes cur = MakeIcoFile(2);
    EXPECT_TRUE(user32_32_ico_file_pick(cur.data(), static_cast<unsigned>(cur.size()), 1, 32, 32, &img));
    EXPECT_U(img.width, 32u);
    EXPECT_U(img.x_hot, 4u);
    EXPECT_U(img.y_hot, 6u);
    EXPECT_FALSE(user32_32_ico_file_pick(cur.data(), static_cast<unsigned>(cur.size()), 0, 32, 32, &img));
}

void TestLrSharedCache()
{
    static User32LrSharedTable tbl;
    std::memset(&tbl, 0, sizeof(tbl));

    const DUET_RES_KEY id7 = duet_res_key_id(7);
    const DUET_RES_KEY id8 = duet_res_key_id(8);
    const unsigned short upper[] = {'L', 'O', 'G', 'O'};
    const unsigned short lower[] = {'l', 'o', 'g', 'o'};
    const unsigned short other[] = {'L', 'O', 'G', 'X'};
    const DUET_RES_KEY name_upper = duet_res_key_name(upper, 4);
    const DUET_RES_KEY name_lower = duet_res_key_name(lower, 4);
    const DUET_RES_KEY name_other = duet_res_key_name(other, 4);
    const DUET_RES_KEY name_short = duet_res_key_name(upper, 3);
    const unsigned kMod = 0x400000u;

    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 32, 32, &id7), 0u);
    EXPECT_TRUE(user32_32_lr_shared_insert(&tbl, kMod, USER32_32_IMAGE_ICON, 32, 32, &id7, 0x02000011u));
    // Same module + type + resource + size -> the same handle.
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 32, 32, &id7), 0x02000011u);
    // Any one of them differing is a different image.
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 16, 16, &id7), 0u);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 32, 32, &id8), 0u);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_BITMAP, 32, 32, &id7), 0u);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod + 0x10000u, USER32_32_IMAGE_ICON, 32, 32, &id7), 0u);

    // Named resources compare case-insensitively and by full length;
    // an ordinal never matches a name.
    EXPECT_TRUE(user32_32_lr_shared_insert(&tbl, kMod, USER32_32_IMAGE_CURSOR, 0, 0, &name_upper, 300u));
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_CURSOR, 0, 0, &name_lower), 300u);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_CURSOR, 0, 0, &name_other), 0u);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_CURSOR, 0, 0, &name_short), 0u);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_CURSOR, 0, 0, &id7), 0u);

    // DestroyIcon / DestroyCursor must leave a shared handle alone --
    // but only for the matching type.
    EXPECT_TRUE(user32_32_lr_shared_owns(&tbl, USER32_32_IMAGE_ICON, 0x02000011u));
    EXPECT_FALSE(user32_32_lr_shared_owns(&tbl, USER32_32_IMAGE_CURSOR, 0x02000011u));
    EXPECT_TRUE(user32_32_lr_shared_owns(&tbl, USER32_32_IMAGE_CURSOR, 300u));
    EXPECT_FALSE(user32_32_lr_shared_owns(&tbl, USER32_32_IMAGE_ICON, 0x02000012u));
    EXPECT_FALSE(user32_32_lr_shared_owns(&tbl, USER32_32_IMAGE_ICON, 0u));

    // A failed load is never recorded.
    EXPECT_FALSE(user32_32_lr_shared_insert(&tbl, kMod, USER32_32_IMAGE_ICON, 32, 32, &id8, 0u));
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 32, 32, &id8), 0u);

    // Past the cap the oldest entry is replaced; it stops being shared
    // (so DestroyIcon frees it normally) and everything newer stays.
    std::memset(&tbl, 0, sizeof(tbl));
    for (unsigned i = 0; i < USER32_32_LR_SHARED_CAP; ++i)
    {
        const DUET_RES_KEY k = duet_res_key_id(100u + i);
        EXPECT_TRUE(user32_32_lr_shared_insert(&tbl, kMod, USER32_32_IMAGE_ICON, 0, 0, &k, 0x02000100u + i));
    }
    const DUET_RES_KEY extra = duet_res_key_id(900);
    EXPECT_TRUE(user32_32_lr_shared_insert(&tbl, kMod, USER32_32_IMAGE_ICON, 0, 0, &extra, 0x02000900u));
    const DUET_RES_KEY first = duet_res_key_id(100);
    const DUET_RES_KEY second = duet_res_key_id(101);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 0, 0, &first), 0u);
    EXPECT_FALSE(user32_32_lr_shared_owns(&tbl, USER32_32_IMAGE_ICON, 0x02000100u));
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 0, 0, &second), 0x02000101u);
    EXPECT_U(user32_32_lr_shared_find(&tbl, kMod, USER32_32_IMAGE_ICON, 0, 0, &extra), 0x02000900u);
}

} // namespace

int main()
{
    TestCp1252Conversion();
    TestDbcsLeadBytes();
    TestCharNextPrevA();
    TestCharNextPrevW();
    TestCaseMapping();
    TestTimerProcTable();
    TestInputClassification();
    TestLoadImageSizeRules();
    TestScaleStep();
    TestBmpFileAndRender();
    TestBmpFilePalette();
    TestBgraScale();
    TestIcoFile();
    TestLrSharedCache();
    return duetos_host_test::finish_main("user32_32_gap_closures");
}
