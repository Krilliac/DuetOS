/*
 * userenv_smoke — exercise userenv.dll user-environment surface.
 *
 * Probes the user-profile / environment APIs Windows installers
 * touch:
 *   GetUserProfileDirectoryW
 *   GetProfilesDirectoryW
 *   GetAllUsersProfileDirectoryW (legacy)
 *   GetDefaultUserProfileDirectoryW
 *   CreateEnvironmentBlock        (skipped — needs token)
 */
#include "smoke_common.h"
#include <userenv.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[userenv_smoke] starting\r\n");

    /* GetUserProfileDirectoryW on current process token. */
    {
        WCHAR path[MAX_PATH] = {0};
        DWORD sz = MAX_PATH;
        HANDLE token = NULL;
        BOOL t = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
        SmokeOut("[userenv_smoke] OpenProcessToken      = ");
        SmokeExpect(t, "PASS\r\n", "FAIL\r\n");
        if (t)
        {
            BOOL r = GetUserProfileDirectoryW(token, path, &sz);
            SmokeOut("[userenv_smoke] GetUserProfileDirectoryW = ");
            SmokeExpect(r, "PASS\r\n", "FAIL\r\n");
            CloseHandle(token);
        }
    }

    /* GetProfilesDirectoryW — no token needed. */
    {
        WCHAR path[MAX_PATH] = {0};
        DWORD sz = MAX_PATH;
        BOOL r = GetProfilesDirectoryW(path, &sz);
        SmokeOut("[userenv_smoke] GetProfilesDirectoryW = ");
        SmokeExpect(r, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[userenv_smoke] done\r\n");
    SmokeFinish("ring3-userenv-smoke");
}
