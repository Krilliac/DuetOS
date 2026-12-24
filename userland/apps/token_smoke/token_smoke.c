/*
 * token_smoke — exercise advapi32 access-token APIs.
 *
 *   OpenProcessToken
 *   GetTokenInformation
 *   DuplicateTokenEx (skipped — heavy)
 *   GetUserNameA
 *   LookupAccountSidW (skipped)
 *   AdjustTokenPrivileges: SeBackup and SeRestore off, on, and disable-all
 *   leave ordinary file access as it is
 */
#include "smoke_common.h"

static int ReadsAFile(void)
{
    char buf[4];
    DWORD got = 0;
    HANDLE f =
        CreateFileW(L"/etc/version", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE)
        return 0;
    const BOOL ok = ReadFile(f, buf, sizeof(buf), &got, NULL);
    CloseHandle(f);
    return ok && got > 0;
}

/* Set SeBackup (17) and SeRestore (18); 1 = both assigned. */
static int SetBackupRestore(HANDLE token, DWORD attributes)
{
    struct
    {
        DWORD count;
        LUID_AND_ATTRIBUTES privs[2];
    } tp = {2, {{{17, 0}, attributes}, {{18, 0}, attributes}}};
    SetLastError(0);
    return AdjustTokenPrivileges(token, FALSE, (TOKEN_PRIVILEGES*)&tp, 0, NULL, NULL) && GetLastError() == 0;
}

static void CheckBackupPrivileges(void)
{
    HANDLE token = NULL;
    SmokeOut("[token_smoke] file access without SeBackup = ");
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
    {
        SmokeFail("FAIL no token\r\n");
        return;
    }
    SmokeExpect(ReadsAFile() && SetBackupRestore(token, 0) && ReadsAFile(), "PASS\r\n", "FAIL\r\n");
    SmokeOut("[token_smoke] SeBackup on again      = ");
    SmokeExpect(SetBackupRestore(token, SE_PRIVILEGE_ENABLED) && ReadsAFile(), "PASS\r\n", "FAIL\r\n");
    SmokeOut("[token_smoke] disable all            = ");
    SmokeExpect(AdjustTokenPrivileges(token, TRUE, NULL, 0, NULL, NULL) && ReadsAFile(), "PASS\r\n", "FAIL\r\n");
    CloseHandle(token);
}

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

    CheckBackupPrivileges();

    SmokeOut("[token_smoke] done\r\n");
    SmokeFinish("ring3-token-smoke");
}
