// tests/host/test_user32_casemap.cpp
//
// Hosted regression tests for userland/libs/user32/user32_casemap.h and its
// generated table user32_casemap_tbl.h (tools/build/gen-user32-casemap.py):
// the Unicode simple case mapping behind CharUpper / CharLower /
// CharUpperBuff / CharLowerBuff and the letter classes behind IsCharUpper /
// IsCharLower / IsCharAlpha in userland/libs/user32/user32.c and
// userland/libs/user32_32/user32_32_util.c.
//
// The expected values are Unicode Character Database facts (UnicodeData.txt
// simple mappings), written out here independently of the generator.

#include "host_test_helper.h"

#include <cstring>

#include "../../userland/libs/user32/user32_casemap.h"

namespace
{

void test_ascii_and_latin1()
{
    EXPECT_EQ(user32_case_upper_cp('a'), static_cast<unsigned>('A'));
    EXPECT_EQ(user32_case_upper_cp('z'), static_cast<unsigned>('Z'));
    EXPECT_EQ(user32_case_lower_cp('A'), static_cast<unsigned>('a'));
    EXPECT_EQ(user32_case_upper_cp('1'), static_cast<unsigned>('1'));
    EXPECT_EQ(user32_case_upper_cp('{'), static_cast<unsigned>('{'));
    EXPECT_EQ(user32_case_upper_cp(0x00E9u), 0x00C9u); // e acute
    EXPECT_EQ(user32_case_lower_cp(0x00C9u), 0x00E9u);
    EXPECT_EQ(user32_case_upper_cp(0x00F7u), 0x00F7u); // division sign: not a letter
    EXPECT_EQ(user32_case_lower_cp(0x00D7u), 0x00D7u); // multiplication sign
    EXPECT_EQ(user32_case_upper_cp(0x00FFu), 0x0178u); // y diaeresis -> Latin Ext-A
    EXPECT_EQ(user32_case_lower_cp(0x0178u), 0x00FFu);
    EXPECT_EQ(user32_case_upper_cp(0x00B5u), 0x039Cu); // micro sign -> Greek capital mu
    // Sharp s has no SIMPLE upper mapping; the one-to-many "SS" is not applied.
    EXPECT_EQ(user32_case_upper_cp(0x00DFu), 0x00DFu);
    EXPECT_EQ(user32_case_lower_cp(0x1E9Eu), 0x00DFu); // capital sharp s lowers to it
}

void test_latin_extended()
{
    // Latin Extended-A alternating pairs.
    EXPECT_EQ(user32_case_upper_cp(0x0101u), 0x0100u);
    EXPECT_EQ(user32_case_lower_cp(0x0100u), 0x0101u);
    EXPECT_EQ(user32_case_upper_cp(0x0100u), 0x0100u);
    EXPECT_EQ(user32_case_lower_cp(0x0101u), 0x0101u);
    EXPECT_EQ(user32_case_upper_cp(0x017Fu), 0x0053u); // long s -> S
    EXPECT_EQ(user32_case_upper_cp(0x0131u), 0x0049u); // dotless i -> I
    EXPECT_EQ(user32_case_lower_cp(0x0130u), 0x0069u); // I with dot above -> i
    EXPECT_EQ(user32_case_upper_cp(0x0138u), 0x0138u); // kra: lower-case, no capital
    // Latin Extended-B (previously returned unchanged).
    EXPECT_EQ(user32_case_upper_cp(0x0180u), 0x0243u);
    EXPECT_EQ(user32_case_lower_cp(0x0243u), 0x0180u);
    EXPECT_EQ(user32_case_lower_cp(0x0181u), 0x0253u);
    EXPECT_EQ(user32_case_upper_cp(0x0253u), 0x0181u);
    EXPECT_EQ(user32_case_lower_cp(0x018Eu), 0x01DDu);
    EXPECT_EQ(user32_case_upper_cp(0x01DDu), 0x018Eu);
    // The DZ digraph triple: capital, titlecase, small.
    EXPECT_EQ(user32_case_lower_cp(0x01C4u), 0x01C6u);
    EXPECT_EQ(user32_case_upper_cp(0x01C5u), 0x01C4u);
    EXPECT_EQ(user32_case_lower_cp(0x01C5u), 0x01C6u);
    EXPECT_EQ(user32_case_upper_cp(0x01C6u), 0x01C4u);
    EXPECT_EQ(user32_case_lower_cp(0x0220u), 0x019Eu);
    EXPECT_EQ(user32_case_upper_cp(0x0250u), 0x2C6Fu); // IPA turned a -> Latin Ext-C
    EXPECT_EQ(user32_case_lower_cp(0x2C6Fu), 0x0250u);
    EXPECT_EQ(user32_case_upper_cp(0x1E01u), 0x1E00u); // Latin Extended Additional
}

void test_greek_cyrillic_armenian()
{
    EXPECT_EQ(user32_case_upper_cp(0x03B1u), 0x0391u);
    EXPECT_EQ(user32_case_lower_cp(0x0391u), 0x03B1u);
    EXPECT_EQ(user32_case_upper_cp(0x03C2u), 0x03A3u); // final sigma
    EXPECT_EQ(user32_case_lower_cp(0x03A3u), 0x03C3u);
    EXPECT_EQ(user32_case_upper_cp(0x0430u), 0x0410u);
    EXPECT_EQ(user32_case_upper_cp(0x0450u), 0x0400u);
    EXPECT_EQ(user32_case_lower_cp(0x0531u), 0x0561u);
    // Greek Extended, including the iota-subscript letters whose FULL
    // upper mapping expands: the simple mapping is the titlecase form.
    EXPECT_EQ(user32_case_upper_cp(0x1F00u), 0x1F08u);
    EXPECT_EQ(user32_case_lower_cp(0x1F08u), 0x1F00u);
    EXPECT_EQ(user32_case_upper_cp(0x1F80u), 0x1F88u);
    EXPECT_EQ(user32_case_lower_cp(0x1F88u), 0x1F80u);
    EXPECT_EQ(user32_case_upper_cp(0x1F88u), 0x1F88u);
    EXPECT_EQ(user32_case_upper_cp(0x1FB3u), 0x1FBCu);
    EXPECT_EQ(user32_case_upper_cp(0x1FF3u), 0x1FFCu);
    EXPECT_EQ(user32_case_upper_cp(0x1F70u), 0x1FBAu);
    EXPECT_EQ(user32_case_upper_cp(0x1FB6u), 0x1FB6u); // no simple mapping
}

void test_georgian_cherokee_and_friends()
{
    // Georgian: Mkhedruli <-> Mtavruli, Asomtavruli -> Nuskhuri.
    EXPECT_EQ(user32_case_upper_cp(0x10D0u), 0x1C90u);
    EXPECT_EQ(user32_case_lower_cp(0x1C90u), 0x10D0u);
    EXPECT_EQ(user32_case_lower_cp(0x10A0u), 0x2D00u);
    EXPECT_EQ(user32_case_upper_cp(0x2D00u), 0x10A0u);
    // Cherokee: the small letters live at U+AB70 and U+13F8.
    EXPECT_EQ(user32_case_upper_cp(0xAB70u), 0x13A0u);
    EXPECT_EQ(user32_case_lower_cp(0x13A0u), 0xAB70u);
    EXPECT_EQ(user32_case_upper_cp(0x13F8u), 0x13F0u);
    EXPECT_EQ(user32_case_lower_cp(0x13F0u), 0x13F8u);
    // Glagolitic, Coptic, fullwidth Latin, enclosed alphanumerics.
    EXPECT_EQ(user32_case_lower_cp(0x2C00u), 0x2C30u);
    EXPECT_EQ(user32_case_upper_cp(0x2C81u), 0x2C80u);
    EXPECT_EQ(user32_case_upper_cp(0xFF41u), 0xFF21u);
    EXPECT_EQ(user32_case_lower_cp(0x24B6u), 0x24D0u);
    EXPECT_EQ(user32_case_lower_cp(0x2160u), 0x2170u); // Roman numeral one
    // Kelvin sign and Angstrom sign fold onto ordinary letters.
    EXPECT_EQ(user32_case_lower_cp(0x212Au), 0x006Bu);
    EXPECT_EQ(user32_case_lower_cp(0x212Bu), 0x00E5u);
    // CJK, digits and symbols have no case.
    EXPECT_EQ(user32_case_upper_cp(0x4E2Du), 0x4E2Du);
    EXPECT_EQ(user32_case_lower_cp(0x3042u), 0x3042u);
}

void test_supplementary_planes()
{
    EXPECT_EQ(user32_case_upper_cp(0x10428u), 0x10400u); // Deseret
    EXPECT_EQ(user32_case_lower_cp(0x10400u), 0x10428u);
    EXPECT_EQ(user32_case_lower_cp(0x10427u), 0x1044Fu);
    EXPECT_EQ(user32_case_upper_cp(0x104D8u), 0x104B0u); // Osage
    EXPECT_EQ(user32_case_lower_cp(0x10C80u), 0x10CC0u); // Old Hungarian
    EXPECT_EQ(user32_case_lower_cp(0x118A0u), 0x118C0u); // Warang Citi
    EXPECT_EQ(user32_case_upper_cp(0x1E922u), 0x1E900u); // Adlam
    EXPECT_EQ(user32_case_upper_cp(0x1F600u), 0x1F600u); // emoji: no case
    EXPECT_EQ(user32_case_upper_cp(0x10FFFFu), 0x10FFFFu);
    EXPECT_EQ(user32_case_upper_cp(0x110000u), 0x110000u); // past the last plane: unchanged
    // A lone surrogate half never maps.
    EXPECT_EQ(user32_case_upper_unit(0xD801), 0xD801);
    EXPECT_EQ(user32_case_lower_unit(0xDC28), 0xDC28);
}

void test_buffer_walk_surrogate_pairs()
{
    // "a" + Deseret small long I (U+10428 = D801 DC28) + "z" + lone high surrogate.
    unsigned short s[] = {'a', 0xD801, 0xDC28, 'z', 0xD801, 0};
    user32_case_map_string(s, 1);
    EXPECT_EQ(s[0], static_cast<unsigned short>('A'));
    EXPECT_EQ(s[1], 0xD801); // U+10400 = D801 DC00
    EXPECT_EQ(s[2], 0xDC00);
    EXPECT_EQ(s[3], static_cast<unsigned short>('Z'));
    EXPECT_EQ(s[4], 0xD801); // unpaired: untouched
    EXPECT_EQ(s[5], 0);
    user32_case_map_string(s, 0);
    EXPECT_EQ(s[0], static_cast<unsigned short>('a'));
    EXPECT_EQ(s[1], 0xD801);
    EXPECT_EQ(s[2], 0xDC28);
    EXPECT_EQ(s[3], static_cast<unsigned short>('z'));

    // A pair split by the buffer end is not combined: CharUpperBuff(s, 2)
    // must not read or write the low half at index 2.
    unsigned short t[] = {'q', 0xD801, 0xDC28};
    user32_case_map_buffer(t, 2u, 1);
    EXPECT_EQ(t[0], static_cast<unsigned short>('Q'));
    EXPECT_EQ(t[1], 0xD801);
    EXPECT_EQ(t[2], 0xDC28);

    // Adlam (U+1E922 = D83A DD22 -> U+1E900 = D83A DD00): the high half is unchanged here too,
    // while Old Hungarian exercises a pair where only the low half moves by 0x40.
    unsigned short u[] = {0xD83A, 0xDD22, 0xD803, 0xDCC0};
    user32_case_map_buffer(u, 4u, 1);
    EXPECT_EQ(u[0], 0xD83A);
    EXPECT_EQ(u[1], 0xDD00);
    EXPECT_EQ(u[2], 0xD803);
    EXPECT_EQ(u[3], 0xDC80);

    user32_case_map_string(nullptr, 1); // must not fault
}

void test_round_trip_invariants()
{
    // For every BMP code point: a mapped result is stable in its own direction
    // (upper(upper(c)) == upper(c)), and the table never emits a surrogate.
    unsigned changed_upper = 0;
    unsigned changed_lower = 0;
    for (unsigned c = 0; c < 0x10000u; ++c)
    {
        const unsigned u = user32_case_upper_cp(c);
        const unsigned l = user32_case_lower_cp(c);
        if (c >= 0xD800u && c <= 0xDFFFu)
        {
            EXPECT_EQ(u, c);
            EXPECT_EQ(l, c);
            continue;
        }
        if (u != c)
        {
            ++changed_upper;
            if (user32_case_upper_cp(u) != u || u >= 0x10000u || (u >= 0xD800u && u <= 0xDFFFu))
                EXPECT_EQ(c, 0xFFFFFFFFu); // report the offending code point
        }
        if (l != c)
        {
            ++changed_lower;
            if (user32_case_lower_cp(l) != l || l >= 0x10000u || (l >= 0xD800u && l <= 0xDFFFu))
                EXPECT_EQ(c, 0xFFFFFFFFu);
        }
    }
    // Unicode 15.0 has 1190 BMP code points with a simple upper mapping and
    // 1173 with a simple lower mapping (16.0: 1195 / 1178); later versions
    // only add. A table that lost a block, or matched nothing, falls below.
    EXPECT_TRUE(changed_upper >= 1190u);
    EXPECT_TRUE(changed_lower >= 1173u);
    EXPECT_TRUE(changed_upper < 2000u);
    EXPECT_TRUE(changed_lower < 2000u);
    for (unsigned c = 0x10000u; c < 0x110000u; ++c)
    {
        const unsigned u = user32_case_upper_cp(c);
        if (u != c && (u < 0x10000u || u > 0x10FFFFu))
            EXPECT_EQ(c, 0xFFFFFFFFu);
    }
}

void test_letter_classes()
{
    EXPECT_TRUE(user32_case_is_upper_unit('A'));
    EXPECT_FALSE(user32_case_is_upper_unit('a'));
    EXPECT_TRUE(user32_case_is_lower_unit('a'));
    EXPECT_FALSE(user32_case_is_lower_unit('A'));
    EXPECT_FALSE(user32_case_is_upper_unit('5'));
    EXPECT_FALSE(user32_case_is_alpha_unit('5'));
    EXPECT_FALSE(user32_case_is_alpha_unit('_'));
    EXPECT_TRUE(user32_case_is_alpha_unit('q'));
    // Sharp s and kra are lower-case letters WITHOUT an upper mapping: a
    // classifier derived from "has a mapping" would get these wrong.
    EXPECT_TRUE(user32_case_is_lower_unit(0x00DF));
    EXPECT_TRUE(user32_case_is_lower_unit(0x0138));
    EXPECT_TRUE(user32_case_is_upper_unit(0x00C9));
    EXPECT_TRUE(user32_case_is_lower_unit(0x00E9));
    EXPECT_FALSE(user32_case_is_alpha_unit(0x00D7)); // multiplication sign
    EXPECT_FALSE(user32_case_is_alpha_unit(0x00F7)); // division sign
    EXPECT_TRUE(user32_case_is_upper_unit(0x01C5));  // titlecase counts as upper
    EXPECT_TRUE(user32_case_is_upper_unit(0x0391));
    EXPECT_TRUE(user32_case_is_lower_unit(0x03B1));
    EXPECT_TRUE(user32_case_is_upper_unit(0x1C90)); // Georgian Mtavruli
    EXPECT_TRUE(user32_case_is_lower_unit(0xAB70)); // Cherokee small
    EXPECT_TRUE(user32_case_is_upper_unit(0x13A0));
    // Caseless letters are alphabetic but neither upper nor lower.
    EXPECT_TRUE(user32_case_is_alpha_unit(0x4E2D)); // CJK
    EXPECT_FALSE(user32_case_is_upper_unit(0x4E2D));
    EXPECT_FALSE(user32_case_is_lower_unit(0x4E2D));
    EXPECT_TRUE(user32_case_is_alpha_unit(0x05D0));  // Hebrew alef
    EXPECT_TRUE(user32_case_is_alpha_unit(0x3042));  // Hiragana a
    EXPECT_FALSE(user32_case_is_alpha_unit(0x0660)); // Arabic-Indic digit
    EXPECT_FALSE(user32_case_is_alpha_unit(0x2603)); // snowman
    EXPECT_FALSE(user32_case_is_alpha_unit(0xD801)); // surrogate half
    EXPECT_FALSE(user32_case_is_alpha_unit(0x0000));
    EXPECT_FALSE(user32_case_is_alpha_unit(0xFFFF));
}

void test_table_shape()
{
    // The lookup is a binary search: every table must be sorted and disjoint.
    for (unsigned i = 1; i < USER32_CASE_UPPER_BMP_COUNT; ++i)
        EXPECT_TRUE(user32_case_upper_bmp[i - 1].last < user32_case_upper_bmp[i].first);
    for (unsigned i = 1; i < USER32_CASE_LOWER_BMP_COUNT; ++i)
        EXPECT_TRUE(user32_case_lower_bmp[i - 1].last < user32_case_lower_bmp[i].first);
    for (unsigned i = 1; i < USER32_CASE_UPPER_SUP_COUNT; ++i)
        EXPECT_TRUE(user32_case_upper_sup[i - 1].last < user32_case_upper_sup[i].first);
    for (unsigned i = 1; i < USER32_CASE_LOWER_SUP_COUNT; ++i)
        EXPECT_TRUE(user32_case_lower_sup[i - 1].last < user32_case_lower_sup[i].first);
    for (unsigned i = 1; i < USER32_CLASS_ALPHA_COUNT; ++i)
        EXPECT_TRUE(user32_class_alpha[i - 1].last < user32_class_alpha[i].first);
    for (unsigned i = 0; i < USER32_CASE_UPPER_BMP_COUNT; ++i)
    {
        EXPECT_TRUE(user32_case_upper_bmp[i].first <= user32_case_upper_bmp[i].last);
        EXPECT_TRUE(user32_case_upper_bmp[i].stride == 1 || user32_case_upper_bmp[i].stride == 2);
    }
    EXPECT_TRUE(std::strcmp(USER32_CASEMAP_UNICODE_VERSION, "15.0.0") >= 0);
    EXPECT_TRUE(USER32_CASE_UPPER_SUP_COUNT >= 6u);
}

void test_ansi_cp1252()
{
    // ASCII and Latin-1 letters.
    EXPECT_EQ(user32_case_ansi_upper('a'), 'A');
    EXPECT_EQ(user32_case_ansi_lower('Z'), 'z');
    EXPECT_EQ(user32_case_ansi_upper(0xE9), 0xC9); // e acute
    EXPECT_EQ(user32_case_ansi_lower(0xC9), 0xE9);
    EXPECT_EQ(user32_case_ansi_upper(0xF7), 0xF7); // division sign
    EXPECT_EQ(user32_case_ansi_lower(0xD7), 0xD7); // multiplication sign
    // The 0x80..0x9F block is not Latin-1: s/z caron, oe ligature, y diaeresis.
    EXPECT_EQ(user32_case_ansi_upper(0x9A), 0x8A);
    EXPECT_EQ(user32_case_ansi_lower(0x8A), 0x9A);
    EXPECT_EQ(user32_case_ansi_upper(0x9C), 0x8C);
    EXPECT_EQ(user32_case_ansi_upper(0x9E), 0x8E);
    EXPECT_EQ(user32_case_ansi_upper(0xFF), 0x9F);
    EXPECT_EQ(user32_case_ansi_lower(0x9F), 0xFF);
    // Mappings that leave the code page keep the byte.
    EXPECT_EQ(user32_case_ansi_upper(0xB5), 0xB5); // micro sign -> GREEK CAPITAL MU
    EXPECT_EQ(user32_case_ansi_upper(0xDF), 0xDF); // sharp s
    EXPECT_EQ(user32_case_ansi_upper(0x83), 0x83); // florin
    // Unassigned and punctuation bytes.
    EXPECT_EQ(user32_case_ansi_upper(0x81), 0x81);
    EXPECT_EQ(user32_case_ansi_lower(0x80), 0x80);
    EXPECT_FALSE(user32_case_ansi_is_alpha(0x81));
    EXPECT_FALSE(user32_case_ansi_is_alpha(0x80));
    EXPECT_TRUE(user32_case_ansi_is_alpha(0x8A));
    EXPECT_TRUE(user32_case_ansi_is_upper(0x8A));
    EXPECT_TRUE(user32_case_ansi_is_lower(0x9A));
    EXPECT_TRUE(user32_case_ansi_is_lower(0xDF));
    EXPECT_FALSE(user32_case_ansi_is_upper(0xD7));
    EXPECT_TRUE(user32_case_ansi_is_alpha(0xAA)); // feminine ordinal: Lo
    EXPECT_EQ(user32_case_cp_to_ansi(0x20ACu), 0x80);
    EXPECT_EQ(user32_case_cp_to_ansi(0x0391u), -1);
    EXPECT_EQ(user32_case_cp_to_ansi(0u), 0);
    // Every byte round-trips through the code-point view.
    for (unsigned b = 0; b < 256; ++b)
    {
        const unsigned cp = user32_case_ansi_to_cp(static_cast<unsigned char>(b));
        if (cp != 0u || b == 0u)
            EXPECT_EQ(user32_case_cp_to_ansi(cp), static_cast<int>(b));
    }
}

} // namespace

int main()
{
    test_ascii_and_latin1();
    test_latin_extended();
    test_greek_cyrillic_armenian();
    test_georgian_cherokee_and_friends();
    test_supplementary_planes();
    test_buffer_walk_surrogate_pairs();
    test_round_trip_invariants();
    test_letter_classes();
    test_table_shape();
    test_ansi_cp1252();
    return ::duetos_host_test::finish_main("user32_casemap");
}
