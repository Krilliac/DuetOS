/*
 * fs3_smoke — third-tier file APIs.
 *
 *   GetCurrentDirectoryW (already covered) — verify here too
 *   SetEndOfFile (skipped — RO)
 *   GetTempPath2W (skipped — newer API)
 *   GetFileTitleW
 *   PathCanonicalizeW (shlwapi)
 */
#include "smoke_common.h"
#include <shlwapi.h>

static int StrEqW(const WCHAR* a, const WCHAR* b)
{
    int i = 0;
    while (a[i] && b[i])
    {
        if (a[i] != b[i])
            return 0;
        ++i;
    }
    return a[i] == b[i];
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[fs3_smoke] starting\r\n");

    /* GetCurrentDirectoryW. */
    {
        WCHAR buf[260] = {0};
        DWORD n = GetCurrentDirectoryW(260, buf);
        SmokeOut("[fs3_smoke] GetCurrentDirectoryW = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* PathCanonicalizeW: collapse "..". */
    {
        WCHAR out_buf[260] = {0};
        BOOL ok = PathCanonicalizeW(out_buf, L"C:\\a\\..\\b");
        SmokeOut("[fs3_smoke] PathCanonicalizeW   = ");
        SmokeExpect(ok && StrEqW(out_buf, L"C:\\b"), "PASS\r\n", "FAIL\r\n");
    }

    /* (GetFileTitleW lives in comdlg32 — skipped in v0) */

    SmokeOut("[fs3_smoke] done\r\n");
    SmokeFinish("ring3-fs3-smoke");
}
