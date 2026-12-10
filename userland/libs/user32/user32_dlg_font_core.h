/*
 * userland/libs/user32/user32_dlg_font_core.h
 *
 * Pure DS_SETFONT support for the dialog manager: decoding the font
 * block of a DLGTEMPLATE / DLGTEMPLATEEX header, turning its point
 * size into a pixel height, and deriving the per-dialog base units
 * that dialog-unit geometry is scaled by. Pinned by
 * tests/host/test_user32_dlg_focus.cpp.
 *
 * Base units, as Win32 defines them, are the average character width
 * and the cell height of the font the dialog actually draws with
 * (GetTextMetrics on the dialog DC). user32_dlg_font_base_units takes
 * those realized metrics when the GDI font pipeline supplies them.
 * DuetOS's kernel font registry currently realizes every request with
 * a fixed-cell bitmap font (8 x 8 or 8 x 16), which can be SMALLER than
 * the size a template asked for; laying the dialog out on that cell
 * alone would collapse an "8 pt MS Shell Dlg" dialog to half its
 * designed height. So each axis is floored at the nominal cell of the
 * requested size (the metrics a scalable face of that point size has):
 * text always fits horizontally because the realized advance is never
 * undercut, and the vertical rhythm of the template is preserved. When
 * no realized metrics are available at all, the nominal cell is used
 * as is.
 *
 * Ownership / threading: every function is reentrant and touches only
 * its arguments. Nothing allocates.
 */
#pragma once

#define USER32_DLG_FONT_FACE_MAX 32u

/* Logical DPI the dialog manager converts points with (96 = 100%). */
#define USER32_DLG_FONT_DPI 96

typedef struct
{
    int present; /* 1 when the template carries DS_SETFONT data */
    unsigned int point_size;
    unsigned int weight;  /* FW_* (0 = don't care); EX templates only */
    unsigned int italic;  /* EX templates only */
    unsigned int charset; /* EX templates only; 1 = DEFAULT_CHARSET */
    char face[USER32_DLG_FONT_FACE_MAX];
} User32DlgFont;

/* a*b/c rounded to nearest (half away from zero), c > 0. */
static inline int user32_dlg_font_muldiv(int a, int b, int c)
{
    long long n = (long long)a * (long long)b;
    n += (n >= 0) ? (c / 2) : -(c / 2);
    return (int)(n / c);
}

/* Character height in pixels of a `point_size` pt font: the magnitude
 * of the (negative) lfHeight Win32 computes as
 * -MulDiv(pt, LOGPIXELSY, 72). */
static inline int user32_dlg_font_px_height(unsigned int point_size)
{
    if (point_size == 0u || point_size > 1638u)
        return 0;
    return user32_dlg_font_muldiv((int)point_size, USER32_DLG_FONT_DPI, 72);
}

static inline int user32_dlg_font_ascii_ieq(const char* a, const char* b)
{
    for (;; ++a, ++b)
    {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + 32);
        if (ca != cb)
            return 0;
        if (ca == '\0')
            return 1;
    }
}

/* 1 for the fixed-pitch faces Windows ships. */
static inline int user32_dlg_font_is_fixed_pitch(const char* face)
{
    static const char* const k_fixed[] = {"Courier",  "Courier New", "Consolas", "Lucida Console",
                                          "Fixedsys", "Terminal",    "System",   "Cascadia Mono"};
    if (!face)
        return 0;
    for (unsigned int i = 0u; i < sizeof(k_fixed) / sizeof(k_fixed[0]); ++i)
    {
        if (user32_dlg_font_ascii_ieq(face, k_fixed[i]))
            return 1;
    }
    return 0;
}

/* Nominal cell of a scalable face at `point_size`: the cell height is
 * the character height plus ~20% internal leading (8 pt -> 11 px
 * characters in a 13 px cell, the classic "MS Shell Dlg 8" metrics),
 * the average width 55% of the character height for a proportional
 * face (8 pt -> 6 px) and 60% for a fixed-pitch one. Bold adds one
 * pixel of advance. Returns 0 for an unusable point size. */
static inline int user32_dlg_font_nominal_cell(const User32DlgFont* f, int* out_ave_w, int* out_height)
{
    int px;
    int ave;
    if (!f || !f->present)
        return 0;
    px = user32_dlg_font_px_height(f->point_size);
    if (px <= 0)
        return 0;
    ave = user32_dlg_font_muldiv(px, user32_dlg_font_is_fixed_pitch(f->face) ? 60 : 55, 100);
    if (f->weight >= 600u)
        ++ave;
    if (ave < 1)
        ave = 1;
    if (out_ave_w)
        *out_ave_w = ave;
    if (out_height)
        *out_height = user32_dlg_font_muldiv(px, 120, 100);
    return 1;
}

/* Per-dialog base units.
 *   f               the decoded DS_SETFONT block (may be absent)
 *   realized_ave_w  tmAveCharWidth of the font selected into the
 *   realized_height dialog DC / its tmHeight; pass 0 for both when the
 *                   font could not be created or measured
 *   sys_x, sys_y    the system-font base units (GetDialogBaseUnits),
 *                   used unchanged when the template has no font
 * Writes the base units to *out_x / *out_y (both always > 0). */
static inline void user32_dlg_font_base_units(const User32DlgFont* f, int realized_ave_w, int realized_height,
                                              int sys_x, int sys_y, int* out_x, int* out_y)
{
    int bx = sys_x;
    int by = sys_y;
    int nom_w = 0;
    int nom_h = 0;
    if (user32_dlg_font_nominal_cell(f, &nom_w, &nom_h))
    {
        bx = nom_w;
        by = nom_h;
        if (realized_ave_w > 0 && realized_height > 0)
        {
            if (realized_ave_w > bx)
                bx = realized_ave_w;
            if (realized_height > by)
                by = realized_height;
        }
    }
    if (bx < 1)
        bx = 1;
    if (by < 1)
        by = 1;
    *out_x = bx;
    *out_y = by;
}

/* Dialog units -> pixels on explicit base units (MulDiv semantics). */
static inline int user32_dlg_font_du_x(int du, int base_x)
{
    return user32_dlg_font_muldiv(du, base_x, 4);
}
static inline int user32_dlg_font_du_y(int du, int base_y)
{
    return user32_dlg_font_muldiv(du, base_y, 8);
}

/* Decode the font block that follows the title of a dialog template
 * whose style has DS_SETFONT. `p` / `size` bound the template bytes
 * and `*off` is the offset of the block; on success `*off` is advanced
 * past the NUL-terminated face name and 1 is returned. Classic
 * templates carry { WORD pointsize; WCHAR face[]; }, DIALOGEX ones
 * { WORD pointsize; WORD weight; BYTE italic; BYTE charset; WCHAR
 * face[]; }. A block that runs off the end returns 0 and leaves *out
 * marked absent. `size` 0 means "unbounded" (an Indirect template
 * handed over without a length): the walk then stops only at the
 * terminator, as every other field of such a template does. */
static inline int user32_dlg_font_parse(const unsigned char* p, unsigned int size, unsigned int* off, int is_ex,
                                        User32DlgFont* out)
{
    unsigned int o = *off;
    unsigned int n = 0u;
    const unsigned int fixed = is_ex ? 6u : 2u;
    out->present = 0;
    out->point_size = 0u;
    out->weight = 0u;
    out->italic = 0u;
    out->charset = 1u;
    out->face[0] = '\0';
    if (size != 0u && (o > size || fixed > size - o))
        return 0;
    out->point_size = (unsigned int)p[o] | ((unsigned int)p[o + 1u] << 8);
    if (is_ex)
    {
        out->weight = (unsigned int)p[o + 2u] | ((unsigned int)p[o + 3u] << 8);
        out->italic = p[o + 4u];
        out->charset = p[o + 5u];
    }
    o += fixed;
    for (;;)
    {
        unsigned int wc;
        if (size != 0u && (o > size || 2u > size - o))
            return 0;
        wc = (unsigned int)p[o] | ((unsigned int)p[o + 1u] << 8);
        o += 2u;
        if (wc == 0u)
            break;
        if (n + 1u < USER32_DLG_FONT_FACE_MAX)
            out->face[n++] = (wc < 0x80u) ? (char)wc : '?';
    }
    out->face[n] = '\0';
    /* 0x7FFF is the DIALOGEX "use the system message font" sentinel
     * that some resource compilers emit; treat it and 0 as "no size". */
    out->present = (out->point_size != 0u && out->point_size != 0x7FFFu) ? 1 : 0;
    *off = o;
    return 1;
}
