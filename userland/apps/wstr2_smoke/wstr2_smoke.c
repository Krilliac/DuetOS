/*
 * wstr2_smoke — second-tier wide-string APIs.
 *
 *   _wtoi / _wtol
 *   _itow_s
 *   wcsftime (skipped — needs tm)
 *   _wfopen (skipped — heavy)
 *   wcstoul / wcstol
 */
#include "smoke_common.h"
#include <wchar.h>
#include <stdlib.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[wstr2_smoke] starting\r\n");

    SmokeOut("[wstr2_smoke] _wtoi(L\"-42\")    = ");
    SmokeExpect(_wtoi(L"-42") == -42, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[wstr2_smoke] _wtol(L\"123456\") = ");
    SmokeExpect(_wtol(L"123456") == 123456, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[wstr2_smoke] wcstoul(L\"42\")   = ");
    {
        wchar_t* end = NULL;
        unsigned long v = wcstoul(L"42", &end, 10);
        SmokeExpect(v == 42, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[wstr2_smoke] wcstol(L\"-7\")    = ");
    {
        wchar_t* end = NULL;
        long v = wcstol(L"-7", &end, 10);
        SmokeExpect(v == -7, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[wstr2_smoke] done\r\n");
    SmokeFinish("ring3-wstr2-smoke");
}
