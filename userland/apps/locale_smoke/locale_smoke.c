/*
 * locale_smoke — exercise locale-info APIs.
 *
 * Probes the localization surface every internationalised app
 * touches. Many of these will be STUB on v0 since DuetOS has
 * no real locale tables yet:
 *   GetUserDefaultLCID / GetSystemDefaultLCID
 *   GetUserDefaultLangID / GetSystemDefaultLangID
 *   GetThreadLocale / SetThreadLocale
 *   GetLocaleInfoW (LOCALE_SISO639LANGNAME, LOCALE_SCOUNTRY, …)
 *   IsValidLocale
 *   EnumSystemLocalesW (skipped — long callback chain)
 */
#include "smoke_common.h"

#ifndef LOCALE_RETURN_NUMBER
#define LOCALE_RETURN_NUMBER 0x20000000
#endif
#ifndef LOCALE_IDIGITS
#define LOCALE_IDIGITS 0x00000011
#endif
#ifndef LOCALE_S1159
#define LOCALE_S1159 0x00000028
#endif

static void OutHex(unsigned long long v)
{
    static const char hex[] = "0123456789abcdef";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
        buf[2 + i] = hex[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = '\0';
    SmokeOut(buf);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[locale_smoke] starting\r\n");

    LCID user = GetUserDefaultLCID();
    SmokeOut("[locale_smoke] GetUserDefaultLCID    = ");
    if (user != 0)
    {
        SmokeOut("PASS lcid=");
        OutHex((unsigned long long)user);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    LCID sys = GetSystemDefaultLCID();
    SmokeOut("[locale_smoke] GetSystemDefaultLCID  = ");
    SmokeExpect(sys != 0, "PASS\r\n", "FAIL\r\n");

    LANGID ulang = GetUserDefaultLangID();
    SmokeOut("[locale_smoke] GetUserDefaultLangID  = ");
    SmokeExpect(ulang != 0, "PASS\r\n", "FAIL\r\n");

    LANGID slang = GetSystemDefaultLangID();
    SmokeOut("[locale_smoke] GetSystemDefaultLangID= ");
    SmokeExpect(slang != 0, "PASS\r\n", "FAIL\r\n");

    LCID t = GetThreadLocale();
    SmokeOut("[locale_smoke] GetThreadLocale       = ");
    SmokeExpect(t != 0, "PASS\r\n", "FAIL\r\n");

    /* GetLocaleInfoW LOCALE_SISO639LANGNAME — 2-3 letter ISO code. */
    {
        WCHAR buf[16] = {0};
        int n = GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SISO639LANGNAME, buf, 16);
        SmokeOut("[locale_smoke] GetLocaleInfoW(ISO639)= ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetLocaleInfoW LOCALE_IDIGITS | LOCALE_RETURN_NUMBER — must write a
     * binary DWORD (2) and return 2 WCHAR units, not the string "2". */
    {
        DWORD num = 0xFFFFFFFF;
        int n = GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_IDIGITS | LOCALE_RETURN_NUMBER, (WCHAR*)&num,
                               (int)(sizeof(num) / sizeof(WCHAR)));
        SmokeOut("[locale_smoke] GetLocaleInfo(NUMBER) = ");
        SmokeExpect((n == 2 && num == 2), "PASS\r\n", "FAIL\r\n");
    }

    /* GetLocaleInfoW LOCALE_S1159 — AM designator (en-US). */
    {
        WCHAR buf[8] = {0};
        GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_S1159, buf, 8);
        SmokeOut("[locale_smoke] GetLocaleInfo(S1159) = ");
        SmokeExpect((buf[0] == 'A' && buf[1] == 'M' && buf[2] == 0), "PASS\r\n", "FAIL\r\n");
    }

    /* IsValidLocale on user default. */
    {
        BOOL ok = IsValidLocale(user, LCID_INSTALLED);
        SmokeOut("[locale_smoke] IsValidLocale(user)   = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[locale_smoke] done\r\n");
    SmokeFinish("ring3-locale-smoke");
}
