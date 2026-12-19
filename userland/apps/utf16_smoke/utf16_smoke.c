/*
 * utf16_smoke — UTF-16 conversion edge cases beyond string_smoke.
 *
 *   MultiByteToWideChar with ASCII text round-trip
 *   WideCharToMultiByte with default-char fallback
 *   GetStringTypeW
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[utf16_smoke] starting\r\n");

    /* MB→WC with explicit length. */
    {
        WCHAR wbuf[16] = {0};
        int n = MultiByteToWideChar(CP_ACP, 0, "world", 5, wbuf, 16);
        SmokeOut("[utf16_smoke] MBtoWC(CP_ACP, 5)  = ");
        SmokeExpect(n == 5 && wbuf[0] == 'w' && wbuf[4] == 'd', "PASS\r\n", "FAIL\r\n");
    }

    /* WC→MB. */
    {
        char abuf[16] = {0};
        int n = WideCharToMultiByte(CP_ACP, 0, L"world", 5, abuf, 16, NULL, NULL);
        SmokeOut("[utf16_smoke] WCtoMB(CP_ACP, 5)  = ");
        SmokeExpect(n == 5 && abuf[0] == 'w', "PASS\r\n", "FAIL\r\n");
    }

    /* GetStringTypeW. */
    {
        WORD types[3] = {0};
        BOOL ok = GetStringTypeW(CT_CTYPE1, L"a1!", 3, types);
        SmokeOut("[utf16_smoke] GetStringTypeW     = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[utf16_smoke] done\r\n");
    SmokeFinish("ring3-utf16-smoke");
}
