/*
 * intl_smoke — international format APIs.
 *
 *   GetUserGeoID / GetSystemGeoID
 *   EnumLanguageGroupLocalesW (skipped)
 *   GetGeoInfoW
 *   GetCalendarInfoEx
 *   IdnToAscii (skipped)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[intl_smoke] starting\r\n");

    GEOID g = GetUserGeoID(GEOCLASS_NATION);
    SmokeOut("[intl_smoke] GetUserGeoID         = ");
    SmokeExpect(g != 0, "PASS\r\n", "FAIL\r\n");

    /* GetGeoInfoW for ISO 3166 country code. */
    {
        WCHAR buf[16] = {0};
        int n = GetGeoInfoW(g, GEO_ISO2, buf, 16, 0);
        SmokeOut("[intl_smoke] GetGeoInfoW(ISO2)    = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetCalendarInfoEx. */
    {
        WCHAR buf[64] = {0};
        int n = GetCalendarInfoEx(L"en-US", CAL_GREGORIAN, NULL, CAL_SCALNAME, buf, 64, NULL);
        SmokeOut("[intl_smoke] GetCalendarInfoEx    = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[intl_smoke] done\r\n");
    SmokeFinish("ring3-intl-smoke");
}
