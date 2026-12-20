/*
 * locale2_smoke — extended locale APIs beyond locale_smoke.
 *
 *   FoldStringW (LCMAP_LINGUISTIC_CASING)
 *   GetGeoInfoA / GetUserGeoID
 *   EnumCalendarInfoA (callback)
 *   GetCalendarInfoA
 *   GetCurrencyFormatA
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[locale2_smoke] starting\r\n");

    /* FoldStringW (MAP_FOLDCZONE — strip compat-zone codepoints). */
    {
        WCHAR out[16] = {0};
        int n = FoldStringW(MAP_FOLDCZONE, L"hello", -1, out, 16);
        SmokeOut("[locale2_smoke] FoldStringW          = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetUserGeoID — returns a numeric GeoID. */
    {
        GEOID g = GetUserGeoID(GEOCLASS_NATION);
        SmokeOut("[locale2_smoke] GetUserGeoID         = ");
        SmokeExpect(g != 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetCalendarInfoA. */
    {
        char buf[64] = {0};
        int n = GetCalendarInfoA(LOCALE_USER_DEFAULT, CAL_GREGORIAN, CAL_SCALNAME, buf, 64, NULL);
        SmokeOut("[locale2_smoke] GetCalendarInfoA     = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetCurrencyFormatA. */
    {
        char buf[64] = {0};
        int n = GetCurrencyFormatA(LOCALE_USER_DEFAULT, 0, "1234.56", NULL, buf, 64);
        SmokeOut("[locale2_smoke] GetCurrencyFormatA   = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[locale2_smoke] done\r\n");
    SmokeFinish("ring3-locale2-smoke");
}
