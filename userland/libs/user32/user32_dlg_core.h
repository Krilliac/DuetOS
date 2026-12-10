/*
 * userland/libs/user32/user32_dlg_core.h
 *
 * Pure dialog-manager helpers for user32.dll, pinned by the hosted test
 * tests/host/test_user32_child_scroll_dlg.cpp: dialog-unit conversion
 * and '&' mnemonic matching.
 *
 * Ownership / threading: every function is reentrant and touches only
 * its arguments. Nothing allocates.
 */
#pragma once

/* Dialog base units of the system font (the only dialog font user32
 * has): an 8 px average character width and a 16 px cell height. This
 * is the value GetDialogBaseUnits reports. */
#define USER32_DLG_BASE_UNIT_X 8
#define USER32_DLG_BASE_UNIT_Y 16

/* MulDiv-style a*b/c rounded to nearest (half away from zero), c > 0. */
static inline int user32_dlg_muldiv(int a, int b, int c)
{
    long long n = (long long)a * (long long)b;
    n += (n >= 0) ? (c / 2) : -(c / 2);
    return (int)(n / c);
}

/* Win32 dialog-unit conversion: one horizontal unit is 1/4 of the base
 * width, one vertical unit is 1/8 of the base height. */
static inline int user32_dlg_du_to_px_x(int du)
{
    return user32_dlg_muldiv(du, USER32_DLG_BASE_UNIT_X, 4);
}
static inline int user32_dlg_du_to_px_y(int du)
{
    return user32_dlg_muldiv(du, USER32_DLG_BASE_UNIT_Y, 8);
}

static inline unsigned int user32_dlg_ascii_upper(unsigned int c)
{
    return (c >= 'a' && c <= 'z') ? (c - 'a' + 'A') : c;
}

/* Return the mnemonic character of a control label (uppercased ASCII),
 * or 0 when it has none. The mnemonic is the character after a single
 * '&'; "&&" is a literal ampersand and a trailing '&' is ignored. */
static inline unsigned int user32_dlg_mnemonic_of(const char* text)
{
    if (!text)
        return 0u;
    for (unsigned int i = 0; text[i] != '\0'; ++i)
    {
        if (text[i] != '&')
            continue;
        if (text[i + 1] == '\0')
            return 0u;
        if (text[i + 1] == '&')
        {
            ++i;
            continue;
        }
        return user32_dlg_ascii_upper((unsigned int)(unsigned char)text[i + 1]);
    }
    return 0u;
}

/* Case-insensitive test of a WM_SYSCHAR character code against a label. */
static inline int user32_dlg_mnemonic_match(const char* text, unsigned int ch)
{
    const unsigned int m = user32_dlg_mnemonic_of(text);
    return m != 0u && m == user32_dlg_ascii_upper(ch & 0xFFFFu);
}
