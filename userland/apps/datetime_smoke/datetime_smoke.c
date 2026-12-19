/*
 * datetime_smoke — exercise date / time conversion APIs.
 *
 * Probes the conversion paths between FILETIME, SYSTEMTIME, and
 * tick counters. Real Win32 apps shuffle these constantly when
 * formatting timestamps:
 *   GetSystemTime / GetLocalTime
 *   SystemTimeToFileTime / FileTimeToSystemTime
 *   GetSystemTimeAsFileTime
 *   FileTimeToLocalFileTime / LocalFileTimeToFileTime
 *   CompareFileTime
 *   GetTimeZoneInformation
 */
#include "smoke_common.h"

static void OutDec(unsigned long long v)
{
    char buf[24];
    int len = 0;
    if (v == 0)
        buf[len++] = '0';
    else
    {
        char rev[24];
        int r = 0;
        while (v != 0)
        {
            rev[r++] = (char)('0' + (v % 10));
            v /= 10;
        }
        for (int j = 0; j < r; ++j)
            buf[len++] = rev[r - 1 - j];
    }
    buf[len] = '\0';
    SmokeOut(buf);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[datetime_smoke] starting\r\n");

    /* GetSystemTime — UTC SYSTEMTIME. */
    SYSTEMTIME st = {0};
    GetSystemTime(&st);
    SmokeOut("[datetime_smoke] GetSystemTime         = ");
    if (st.wYear > 1900 && st.wMonth >= 1 && st.wMonth <= 12)
    {
        SmokeOut("PASS Y=");
        OutDec((unsigned long long)st.wYear);
        SmokeOut(" M=");
        OutDec((unsigned long long)st.wMonth);
        SmokeOut(" D=");
        OutDec((unsigned long long)st.wDay);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    /* GetLocalTime — should match in DuetOS (no time zone yet). */
    SYSTEMTIME lt = {0};
    GetLocalTime(&lt);
    SmokeOut("[datetime_smoke] GetLocalTime          = ");
    SmokeExpect(lt.wYear > 1900, "PASS\r\n", "FAIL\r\n");

    /* SystemTimeToFileTime + FileTimeToSystemTime round-trip. */
    {
        FILETIME ft = {0};
        BOOL ok = SystemTimeToFileTime(&st, &ft);
        SmokeOut("[datetime_smoke] SystemTimeToFileTime  = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

        if (ok)
        {
            SYSTEMTIME st2 = {0};
            BOOL ok2 = FileTimeToSystemTime(&ft, &st2);
            SmokeOut("[datetime_smoke] FileTimeToSystemTime  = ");
            SmokeExpect(ok2 && st2.wYear == st.wYear && st2.wMonth == st.wMonth, "PASS (round-trip)\r\n", "FAIL\r\n");
        }
    }

    /* CompareFileTime — compare ft to itself = 0. */
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        FILETIME ft_copy = ft;
        LONG r = CompareFileTime(&ft, &ft_copy);
        SmokeOut("[datetime_smoke] CompareFileTime self  = ");
        SmokeExpect(r == 0, "PASS (equal)\r\n", "FAIL\r\n");
    }

    /* GetTimeZoneInformation. */
    {
        TIME_ZONE_INFORMATION tzi = {0};
        DWORD r = GetTimeZoneInformation(&tzi);
        SmokeOut("[datetime_smoke] GetTimeZoneInformation= ");
        SmokeExpect(r != TIME_ZONE_ID_INVALID, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[datetime_smoke] done\r\n");
    SmokeFinish("ring3-datetime-smoke");
}
