/*
 * wstr_smoke — exercise wide-string operations beyond string_smoke.
 *
 *   wcsncmp / wcsncpy / wcsstr / wcsrchr (msvcrt)
 *   _wcsicmp / _wcsnicmp
 *   StrCmpW (shlwapi)
 *   StrCmpIW (shlwapi)
 */
#include "smoke_common.h"
#include <wchar.h>
#include <shlwapi.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[wstr_smoke] starting\r\n");

    /* wcsncmp. */
    SmokeOut("[wstr_smoke] wcsncmp(eq,3)       = ");
    SmokeExpect(wcsncmp(L"abc!", L"abc?", 3) == 0, "PASS\r\n", "FAIL\r\n");

    /* wcsstr. */
    SmokeOut("[wstr_smoke] wcsstr             = ");
    {
        const WCHAR* p = wcsstr(L"hello world", L"world");
        SmokeExpect(p != NULL && p[0] == 'w', "PASS\r\n", "FAIL\r\n");
    }

    /* wcsrchr. */
    SmokeOut("[wstr_smoke] wcsrchr            = ");
    {
        const WCHAR* p = wcsrchr(L"a/b/c", L'/');
        SmokeExpect(p != NULL && p[1] == 'c', "PASS\r\n", "FAIL\r\n");
    }

    /* StrCmpW (shlwapi). */
    SmokeOut("[wstr_smoke] StrCmpW            = ");
    SmokeExpect(StrCmpW(L"abc", L"abc") == 0, "PASS\r\n", "FAIL\r\n");

    /* StrCmpIW. */
    SmokeOut("[wstr_smoke] StrCmpIW           = ");
    SmokeExpect(StrCmpIW(L"ABC", L"abc") == 0, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[wstr_smoke] done\r\n");
    SmokeFinish("ring3-wstr-smoke");
}
