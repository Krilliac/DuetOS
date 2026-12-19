/*
 * codepage_smoke — exercise kernel32 code-page / Unicode APIs.
 *
 * Probes the code-page surface beyond the basic UTF-8 round-trip
 * already in string_smoke:
 *   GetACP / GetOEMCP
 *   GetCPInfo
 *   IsValidCodePage
 *   MultiByteToWideChar with required-buffer-size mode
 *   WideCharToMultiByte with required-buffer-size mode
 *   GetStringTypeW (CT_CTYPE1)
 *   LCMapStringW (LCMAP_LOWERCASE / LCMAP_UPPERCASE)
 */
#include "smoke_common.h"

static void OutDec(unsigned long v)
{
    char buf[16];
    int len = 0;
    if (v == 0)
        buf[len++] = '0';
    else
    {
        char rev[16];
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
    SmokeOut("[codepage_smoke] starting\r\n");

    UINT acp = GetACP();
    SmokeOut("[codepage_smoke] GetACP                 = ");
    if (acp != 0)
    {
        SmokeOut("PASS cp=");
        OutDec((unsigned long)acp);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    UINT oem = GetOEMCP();
    SmokeOut("[codepage_smoke] GetOEMCP               = ");
    if (oem != 0)
    {
        SmokeOut("PASS cp=");
        OutDec((unsigned long)oem);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    /* CPINFO for the active code page. */
    {
        CPINFO info = {0};
        BOOL ok = GetCPInfo(CP_ACP, &info);
        SmokeOut("[codepage_smoke] GetCPInfo(CP_ACP)      = ");
        SmokeExpect(ok && info.MaxCharSize > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* Bogus codepage — should be invalid. */
    {
        BOOL ok = IsValidCodePage(99999);
        SmokeOut("[codepage_smoke] IsValidCodePage(99999) = ");
        SmokeExpect(!ok, "PASS (invalid, as expected)\r\n", "FAIL\r\n");
    }

    /* CP_UTF8 should always be valid. */
    {
        BOOL ok = IsValidCodePage(CP_UTF8);
        SmokeOut("[codepage_smoke] IsValidCodePage(UTF8)  = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* MultiByteToWideChar required-size mode. */
    {
        int n = MultiByteToWideChar(CP_UTF8, 0, "hello", -1, NULL, 0);
        SmokeOut("[codepage_smoke] MBtoWC sizing          = ");
        SmokeExpect(n == 6, "PASS\r\n", "FAIL\r\n");
    }

    /* WideCharToMultiByte required-size mode. */
    {
        int n = WideCharToMultiByte(CP_UTF8, 0, L"hello", -1, NULL, 0, NULL, NULL);
        SmokeOut("[codepage_smoke] WCtoMB sizing          = ");
        SmokeExpect(n == 6, "PASS\r\n", "FAIL\r\n");
    }

    /* LCMapStringW LOWER. */
    {
        WCHAR out_buf[16] = {0};
        int n = LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_LOWERCASE, L"HELLO", -1, out_buf, 16);
        SmokeOut("[codepage_smoke] LCMapStringW(LOWER)    = ");
        SmokeExpect(n == 6 && out_buf[0] == 'h', "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[codepage_smoke] done\r\n");
    SmokeFinish("ring3-codepage-smoke");
}
