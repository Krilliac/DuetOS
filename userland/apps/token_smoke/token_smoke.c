/*
 * token_smoke — exercise advapi32 access-token APIs.
 *
 *   OpenProcessToken
 *   GetTokenInformation
 *   DuplicateTokenEx (skipped — heavy)
 *   GetUserNameA
 *   LookupAccountSidW (skipped)
 *   AdjustTokenPrivileges (skipped)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[token_smoke] starting\r\n");

    HANDLE token = NULL;
    BOOL ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
    SmokeOut("[token_smoke] OpenProcessToken     = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    if (ok && token != NULL)
    {
        /* GetTokenInformation TokenUser. */
        char buf[256];
        DWORD got = 0;
        BOOL g = GetTokenInformation(token, TokenUser, buf, sizeof(buf), &got);
        SmokeOut("[token_smoke] GetTokenInformation = ");
        SmokeExpect(g || got > 0, "PASS\r\n", "FAIL\r\n");

        CloseHandle(token);
    }

    /* GetUserNameA. */
    {
        char buf[64] = {0};
        DWORD sz = 64;
        BOOL u = GetUserNameA(buf, &sz);
        SmokeOut("[token_smoke] GetUserNameA        = ");
        SmokeExpect(u && sz > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[token_smoke] done\r\n");
    SmokeFinish("ring3-token-smoke");
}
