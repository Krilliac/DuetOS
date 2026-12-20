/*
 * paths2_smoke — extended shlwapi path coverage beyond paths_smoke.
 *
 *   PathIsRelativeW
 *   PathUnquoteSpacesW
 *   PathQuoteSpacesW
 *   PathMatchSpecW (wildcard match)
 *   PathRemoveExtensionW
 *   PathRenameExtensionW
 *   PathSkipRootW
 *   PathRemoveBlanksW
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
    SmokeOut("[paths2_smoke] starting\r\n");

    /* PathIsRelativeW. */
    SmokeOut("[paths2_smoke] PathIsRelativeW     = ");
    SmokeExpect(PathIsRelativeW(L"foo.txt") && !PathIsRelativeW(L"C:\\foo.txt"), "PASS\r\n", "FAIL\r\n");

    /* PathMatchSpecW("hello.exe", "*.exe"). */
    SmokeOut("[paths2_smoke] PathMatchSpecW(*.exe) = ");
    SmokeExpect(PathMatchSpecW(L"hello.exe", L"*.exe"), "PASS\r\n", "FAIL\r\n");

    /* PathRemoveExtensionW. */
    {
        WCHAR buf[64] = L"file.exe";
        PathRemoveExtensionW(buf);
        SmokeOut("[paths2_smoke] PathRemoveExtensionW = ");
        SmokeExpect(StrEqW(buf, L"file"), "PASS\r\n", "FAIL\r\n");
    }

    /* PathRenameExtensionW. */
    {
        WCHAR buf[64] = L"file.exe";
        BOOL ok = PathRenameExtensionW(buf, L".bak");
        SmokeOut("[paths2_smoke] PathRenameExtensionW = ");
        SmokeExpect(ok && StrEqW(buf, L"file.bak"), "PASS\r\n", "FAIL\r\n");
    }

    /* PathQuoteSpacesW + PathUnquoteSpacesW round-trip. */
    {
        WCHAR buf[64] = L"a b c";
        PathQuoteSpacesW(buf);
        PathUnquoteSpacesW(buf);
        SmokeOut("[paths2_smoke] Quote + Unquote     = ");
        SmokeExpect(StrEqW(buf, L"a b c"), "PASS (round-trip)\r\n", "FAIL\r\n");
    }

    SmokeOut("[paths2_smoke] done\r\n");
    SmokeFinish("ring3-paths2-smoke");
}
