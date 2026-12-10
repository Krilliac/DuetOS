/*
 * userland/libs/kernel32_32/kernel32_32_nls.c
 *
 * __stdcall export wrappers for the code-page / collation core in
 * kernel32_32_nls.h. Every wrapper is calling-convention glue plus
 * the argument handling Win32 specifies at the API edge (the
 * lpUsedDefaultChar out-flag, the ignored locale / flag words); all
 * of the actual conversion lives in the header so it can be unit
 * tested on the host — see tests/host/test_kernel32_32_nls.cpp.
 */

#include "kernel32_32_internal.h"
#include "kernel32_32_nls.h"

#define DUET32_CP_UTF8 65001u
#define DUET32_MB_ERR_INVALID_CHARS 0x00000008u
#define DUET32_WC_ERR_INVALID_CHARS 0x00000080u
#define DUET32_ERR_INSUFFICIENT_BUFFER 122u
#define DUET32_ERR_INVALID_PARAMETER 87u
#define DUET32_ERR_NO_UNICODE_TRANSLATION 1113u

/* Decode one UTF-8 scalar at s[0..n). Returns the byte length consumed
 * (>= 1) and stores the scalar in *cp, or returns 0 when s[0] does not
 * start a well-formed sequence (truncated, bad continuation, overlong,
 * surrogate, or above U+10FFFF). */
static int Duet32Utf8Decode(const unsigned char* s, int n, unsigned* cp)
{
    const unsigned b0 = s[0];
    if (b0 < 0x80u)
    {
        *cp = b0;
        return 1;
    }
    int len;
    unsigned v;
    unsigned min;
    if (b0 >= 0xC2u && b0 <= 0xDFu)
    {
        len = 2;
        v = b0 & 0x1Fu;
        min = 0x80u;
    }
    else if (b0 >= 0xE0u && b0 <= 0xEFu)
    {
        len = 3;
        v = b0 & 0x0Fu;
        min = 0x800u;
    }
    else if (b0 >= 0xF0u && b0 <= 0xF4u)
    {
        len = 4;
        v = b0 & 0x07u;
        min = 0x10000u;
    }
    else
        return 0;
    if (n < len)
        return 0;
    for (int i = 1; i < len; ++i)
    {
        if ((s[i] & 0xC0u) != 0x80u)
            return 0;
        v = (v << 6) | (s[i] & 0x3Fu);
    }
    if (v < min || v > 0x10FFFFu || (v >= 0xD800u && v <= 0xDFFFu))
        return 0;
    *cp = v;
    return len;
}

/* CP_UTF8 MultiByteToWideChar with Win32 size-query, buffer and
 * invalid-sequence semantics. Ill-formed bytes become U+FFFD one byte
 * at a time unless MB_ERR_INVALID_CHARS asks for failure. */
static int Duet32MbToWcUtf8(DWORD flags, const char* src, int cb, wchar_t16* dst, int cch)
{
    if (src == (const char*)0 || cch < 0 || cb == 0 || (dst == (wchar_t16*)0 && cch != 0))
    {
        SetLastError(DUET32_ERR_INVALID_PARAMETER);
        return 0;
    }
    const int in_len = Duet32NlsInputLenA(src, cb);
    const unsigned char* s = (const unsigned char*)src;
    int needed = 0;
    for (int pos = 0; pos < in_len;)
    {
        unsigned cp = 0xFFFDu;
        int used = Duet32Utf8Decode(s + pos, in_len - pos, &cp);
        if (used == 0)
        {
            if ((flags & DUET32_MB_ERR_INVALID_CHARS) != 0u)
            {
                SetLastError(DUET32_ERR_NO_UNICODE_TRANSLATION);
                return 0;
            }
            used = 1;
            cp = 0xFFFDu;
        }
        const int units = cp >= 0x10000u ? 2 : 1;
        if (cch != 0)
        {
            if (needed + units > cch)
            {
                SetLastError(DUET32_ERR_INSUFFICIENT_BUFFER);
                return 0;
            }
            if (units == 2)
            {
                const unsigned v = cp - 0x10000u;
                dst[needed] = (wchar_t16)(0xD800u + (v >> 10));
                dst[needed + 1] = (wchar_t16)(0xDC00u + (v & 0x3FFu));
            }
            else
                dst[needed] = (wchar_t16)cp;
        }
        needed += units;
        pos += used;
    }
    return needed;
}

/* CP_UTF8 WideCharToMultiByte. Win32 requires the default-char
 * parameters to be NULL and only WC_ERR_INVALID_CHARS as a flag for
 * this code page. An unpaired surrogate becomes U+FFFD, or fails with
 * ERROR_NO_UNICODE_TRANSLATION under WC_ERR_INVALID_CHARS. */
static int Duet32WcToMbUtf8(DWORD flags, const wchar_t16* src, int cch, char* dst, int cb)
{
    if (src == (const wchar_t16*)0 || cb < 0 || cch == 0 || (dst == (char*)0 && cb != 0) ||
        (flags & ~DUET32_WC_ERR_INVALID_CHARS) != 0u)
    {
        SetLastError(DUET32_ERR_INVALID_PARAMETER);
        return 0;
    }
    const int in_len = Duet32NlsInputLenW((const unsigned short*)src, cch);
    int needed = 0;
    for (int pos = 0; pos < in_len; ++pos)
    {
        unsigned cp = src[pos];
        if (cp >= 0xD800u && cp <= 0xDBFFu && pos + 1 < in_len && src[pos + 1] >= 0xDC00u && src[pos + 1] <= 0xDFFFu)
        {
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (src[pos + 1] - 0xDC00u);
            ++pos;
        }
        else if (cp >= 0xD800u && cp <= 0xDFFFu)
        {
            if ((flags & DUET32_WC_ERR_INVALID_CHARS) != 0u)
            {
                SetLastError(DUET32_ERR_NO_UNICODE_TRANSLATION);
                return 0;
            }
            cp = 0xFFFDu;
        }
        unsigned char enc[4];
        int n;
        if (cp < 0x80u)
        {
            enc[0] = (unsigned char)cp;
            n = 1;
        }
        else if (cp < 0x800u)
        {
            enc[0] = (unsigned char)(0xC0u | (cp >> 6));
            enc[1] = (unsigned char)(0x80u | (cp & 0x3Fu));
            n = 2;
        }
        else if (cp < 0x10000u)
        {
            enc[0] = (unsigned char)(0xE0u | (cp >> 12));
            enc[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
            enc[2] = (unsigned char)(0x80u | (cp & 0x3Fu));
            n = 3;
        }
        else
        {
            enc[0] = (unsigned char)(0xF0u | (cp >> 18));
            enc[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
            enc[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
            enc[3] = (unsigned char)(0x80u | (cp & 0x3Fu));
            n = 4;
        }
        if (cb != 0)
        {
            if (needed + n > cb)
            {
                SetLastError(DUET32_ERR_INSUFFICIENT_BUFFER);
                return 0;
            }
            for (int i = 0; i < n; ++i)
                dst[needed + i] = (char)enc[i];
        }
        needed += n;
    }
    return needed;
}

/* CP_UTF8 is transcoded for real; every other code page is the 1:1
 * Latin-1 / Windows-1252 model documented in kernel32_32_nls.h (the
 * only single-byte page the process reports, GetACP() == 1252). */
__declspec(dllexport) int __stdcall MultiByteToWideChar(UINT CodePage, DWORD dwFlags, const char* lpMultiByteStr,
                                                        int cbMultiByte, wchar_t16* lpWideCharStr, int cchWideChar)
{
    if (CodePage == DUET32_CP_UTF8)
        return Duet32MbToWcUtf8(dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar);
    (void)dwFlags; /* MB_PRECOMPOSED / MB_ERR_INVALID_CHARS are moot for 1:1. */
    return Duet32MultiByteToWideChar(lpMultiByteStr, cbMultiByte, (unsigned short*)lpWideCharStr, cchWideChar);
}

__declspec(dllexport) int __stdcall WideCharToMultiByte(UINT CodePage, DWORD dwFlags, const wchar_t16* lpWideCharStr,
                                                        int cchWideChar, char* lpMultiByteStr, int cbMultiByte,
                                                        const char* lpDefaultChar, BOOL* lpUsedDefaultChar)
{
    if (CodePage == DUET32_CP_UTF8)
    {
        /* Win32: lpDefaultChar / lpUsedDefaultChar must be NULL for UTF-8. */
        if (lpDefaultChar != (const char*)0 || lpUsedDefaultChar != (BOOL*)0)
        {
            SetLastError(DUET32_ERR_INVALID_PARAMETER);
            return 0;
        }
        return Duet32WcToMbUtf8(dwFlags, lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte);
    }
    (void)dwFlags;
    (void)lpDefaultChar; /* Never consulted: the 1:1 mapping is total. */
    if (lpUsedDefaultChar != (BOOL*)0)
        *lpUsedDefaultChar = 0;
    return Duet32WideCharToMultiByte((const unsigned short*)lpWideCharStr, cchWideChar, lpMultiByteStr, cbMultiByte);
}

__declspec(dllexport) int __stdcall CompareStringW(unsigned long Locale, DWORD dwCmpFlags, const wchar_t16* lpString1,
                                                   int cchCount1, const wchar_t16* lpString2, int cchCount2)
{
    (void)Locale; /* Locale-invariant ordinal / Latin-1 collation: the only locale reported is en-US. */
    return Duet32CompareStringW(dwCmpFlags, (const unsigned short*)lpString1, cchCount1,
                                (const unsigned short*)lpString2, cchCount2);
}
