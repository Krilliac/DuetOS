/*
 * find_smoke — exercise FindXxx file/dir search APIs in depth.
 *
 *   FindFirstFileExW
 *   FindFirstFileW
 *   FindNextFileW (multi-iteration)
 *   FindFirstFileNameW (skipped — needs hardlinks)
 *   FindClose
 */
#include "smoke_common.h"

static void OutDec(unsigned int v)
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
    int all_ok = 1;
    SmokeOut("[find_smoke] starting\r\n");

    /* FindFirstFileW + FindNextFileW iteration. */
    {
        WIN32_FIND_DATAW fd = {0};
        HANDLE h = FindFirstFileW(L"\\\\?\\GLOBALROOT\\etc\\*", &fd);
        SmokeOut("[find_smoke] FindFirstFileW(/etc) = ");
        if (h == INVALID_HANDLE_VALUE)
        {
            SmokeFail("FAIL\r\n");
            all_ok = 0;
        }
        else
        {
            int count = 1;
            while (FindNextFileW(h, &fd))
                ++count;
            SmokeOut("PASS entries=");
            OutDec((unsigned int)count);
            SmokeOut("\r\n");
            if (!FindClose(h))
                all_ok = 0;
        }
    }

    /* FindFirstFileExW. */
    {
        WIN32_FIND_DATAW fd = {0};
        HANDLE h =
            FindFirstFileExW(L"\\\\?\\GLOBALROOT\\etc\\*", FindExInfoStandard, &fd, FindExSearchNameMatch, NULL, 0);
        SmokeOut("[find_smoke] FindFirstFileExW    = ");
        SmokeExpect(h != INVALID_HANDLE_VALUE, "PASS\r\n", "FAIL\r\n");
        if (h == INVALID_HANDLE_VALUE || !FindClose(h))
            all_ok = 0;
    }

    /* Find on missing pattern. */
    {
        WIN32_FIND_DATAW fd = {0};
        HANDLE h = FindFirstFileW(L"\\\\?\\GLOBALROOT\\does\\not\\exist\\*", &fd);
        SmokeOut("[find_smoke] FindFirstFileW(?)    = ");
        SmokeExpect(h == INVALID_HANDLE_VALUE, "PASS (INVALID, as expected)\r\n", "FAIL\r\n");
        if (h != INVALID_HANDLE_VALUE)
        {
            FindClose(h);
            all_ok = 0;
        }
    }

    {
        WIN32_FIND_DATAW fd = {0};
        HANDLE h = FindFirstFileW(L"\\\\?\\GLOBALROOT\\etc\\version", &fd);
        int exact = h != INVALID_HANDLE_VALUE;
        if (exact)
        {
            exact = lstrcmpW(fd.cFileName, L"version") == 0 && !FindNextFileW(h, &fd);
            if (!FindClose(h))
                exact = 0;
        }
        if (!exact)
        {
            SmokeFail("[find_smoke] FAIL exact /etc/version match\r\n");
            all_ok = 0;
        }
    }

    SmokeOut("[find_smoke] done\r\n");
    if (!all_ok)
    {
        SmokeAbort("ring3-find-smoke", "");
    }
    SmokeFinish("ring3-find-smoke");
}
