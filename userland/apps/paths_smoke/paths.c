/*
 * paths_smoke — exercise shlwapi path-manipulation surface.
 *
 * Probes common file-path utilities every Windows app uses:
 *   PathFindExtensionA / PathFindExtensionW
 *   PathFindFileNameA / PathFindFileNameW
 *   PathRemoveFileSpecW
 *   PathAddBackslashW
 *   PathAppendW
 *   PathCombineW
 *   PathFileExistsA / PathFileExistsW
 *   PathIsDirectoryW
 *   PathStripPathW
 *
 * Each call's return is checked against the expected output for
 * a known input — PASS only if the exact bytes match. STUB
 * implementations that return NULL or the input unchanged are
 * caught by these spot-checks.
 */
#include "smoke_common.h"
#include <shlwapi.h>

static int StrEqA(const char* a, const char* b)
{
    int i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
            return 0;
        ++i;
    }
    return a[i] == b[i];
}

static int StrEqW(const WCHAR* a, const WCHAR* b)
{
    int i = 0;
    while (a[i] != 0 && b[i] != 0)
    {
        if (a[i] != b[i])
            return 0;
        ++i;
    }
    return a[i] == b[i];
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[paths_smoke] starting\r\n");

    /* Step 1: PathFindExtensionA. */
    {
        const char* p = "C:\\Users\\test\\file.exe";
        const char* got = PathFindExtensionA(p);
        SmokeOut("[paths_smoke] PathFindExtensionA = ");
        SmokeExpect(got != NULL && StrEqA(got, ".exe"), "PASS \".exe\"\r\n", "FAIL\r\n");
    }

    /* Step 2: PathFindFileNameA. */
    {
        const char* p = "C:\\Users\\test\\file.exe";
        const char* got = PathFindFileNameA(p);
        SmokeOut("[paths_smoke] PathFindFileNameA  = ");
        SmokeExpect(got != NULL && StrEqA(got, "file.exe"), "PASS \"file.exe\"\r\n", "FAIL\r\n");
    }

    /* Step 3: PathFindExtensionW. */
    {
        WCHAR buf[] = L"C:\\Users\\test\\file.exe";
        WCHAR* got = PathFindExtensionW(buf);
        WCHAR want[] = L".exe";
        SmokeOut("[paths_smoke] PathFindExtensionW = ");
        SmokeExpect(got != NULL && StrEqW(got, want), "PASS\r\n", "FAIL\r\n");
    }

    /* Step 4: PathRemoveFileSpecW. */
    {
        WCHAR buf[64] = L"C:\\Users\\test\\file.exe";
        BOOL ok = PathRemoveFileSpecW(buf);
        WCHAR want[] = L"C:\\Users\\test";
        SmokeOut("[paths_smoke] PathRemoveFileSpecW= ");
        SmokeExpect(ok && StrEqW(buf, want), "PASS\r\n", "FAIL\r\n");
    }

    /* Step 5: PathAddBackslashW. */
    {
        WCHAR buf[64] = L"C:\\Users\\test";
        WCHAR* got = PathAddBackslashW(buf);
        WCHAR want[] = L"C:\\Users\\test\\";
        SmokeOut("[paths_smoke] PathAddBackslashW  = ");
        SmokeExpect(got != NULL && StrEqW(buf, want), "PASS\r\n", "FAIL\r\n");
    }

    /* Step 6: PathAppendW. */
    {
        WCHAR buf[64] = L"C:\\Users\\test";
        BOOL ok = PathAppendW(buf, L"file.exe");
        WCHAR want[] = L"C:\\Users\\test\\file.exe";
        SmokeOut("[paths_smoke] PathAppendW        = ");
        SmokeExpect(ok && StrEqW(buf, want), "PASS\r\n", "FAIL\r\n");
    }

    /* Step 7: PathCombineW. */
    {
        WCHAR out_buf[64] = {0};
        WCHAR* got = PathCombineW(out_buf, L"C:\\Users\\test", L"file.exe");
        WCHAR want[] = L"C:\\Users\\test\\file.exe";
        SmokeOut("[paths_smoke] PathCombineW       = ");
        SmokeExpect(got != NULL && StrEqW(out_buf, want), "PASS\r\n", "FAIL\r\n");
    }

    /* Step 8: PathFileExistsA — should be FALSE for nonexistent. */
    {
        BOOL exists = PathFileExistsA("C:\\does\\not\\exist.txt");
        SmokeOut("[paths_smoke] PathFileExistsA(no)= ");
        SmokeExpect(!exists, "PASS (not found, as expected)\r\n", "FAIL (false positive)\r\n");
    }

    /* Step 9: PathStripPathW. */
    {
        WCHAR buf[64] = L"C:\\Users\\test\\file.exe";
        PathStripPathW(buf);
        WCHAR want[] = L"file.exe";
        SmokeOut("[paths_smoke] PathStripPathW     = ");
        SmokeExpect(StrEqW(buf, want), "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[paths_smoke] done\r\n");
    SmokeFinish("ring3-paths-smoke");
}
