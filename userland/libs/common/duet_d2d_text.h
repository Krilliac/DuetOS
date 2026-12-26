/*
 * userland/libs/common/duet_d2d_text.h
 *
 * Text for SYS_D2D_CALL: one byte per UTF-16 unit, in the Windows-1252 code
 * page (kernel/subsystems/graphics/d2d_glyph.h draws it). Shared by d2d1.dll
 * and dwrite.dll, so that what is measured is what is drawn.
 */

#ifndef DUETOS_COMMON_DUET_D2D_TEXT_H
#define DUETOS_COMMON_DUET_D2D_TEXT_H

/* '?' for a character the code page does not have. */
static inline char duet_d2d_text_byte(unsigned short c)
{
    /* 0x80..0x9F; 0 where nothing is assigned. */
    static const unsigned short kHigh[32] = {
        0x20AC, 0,      0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0,      0x017D, 0,      0,      0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
        0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0,      0x017E, 0x0178,
    };
    if (c < 0x80 || (c >= 0xA0 && c <= 0xFF))
        return (char)c;
    for (unsigned i = 0; i < 32u; ++i)
        if (kHigh[i] == c)
            return (char)(0x80u + i);
    return '?';
}

#endif /* DUETOS_COMMON_DUET_D2D_TEXT_H */
