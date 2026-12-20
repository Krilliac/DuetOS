/*
 * profile_smoke — exercise legacy INI-file profile APIs.
 *
 * Win32 still ships the INI-file API for backwards compat with
 * Windows 3.1 era programs. It writes to %WINDIR%\\$file.ini:
 *   GetPrivateProfileStringA / W
 *   WritePrivateProfileStringA
 *   GetPrivateProfileIntA
 *   GetProfileStringA (system win.ini)
 *
 * v0 likely STUB across the board — registry replaced this in
 * the 2000s and DuetOS doesn't have win.ini. Smoke value =
 * "doesn't trap, returns sane sentinels".
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[profile_smoke] starting\r\n");

    /* GetPrivateProfileString on missing INI → returns default. */
    {
        char buf[64] = {0};
        DWORD n = GetPrivateProfileStringA("section", "key", "DEFAULT", buf, 64, "C:\\does\\not\\exist.ini");
        SmokeOut("[profile_smoke] GetPrivateProfileStringA = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetPrivateProfileIntA on missing INI → returns the supplied default. */
    {
        UINT v = GetPrivateProfileIntA("section", "key", 42, "C:\\nope.ini");
        SmokeOut("[profile_smoke] GetPrivateProfileIntA    = ");
        SmokeExpect(v == 42, "PASS (default returned)\r\n", "FAIL\r\n");
    }

    /* GetProfileStringA (win.ini fallback). */
    {
        char buf[64] = {0};
        DWORD n = GetProfileStringA("section", "key", "DEFAULT", buf, 64);
        SmokeOut("[profile_smoke] GetProfileStringA        = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[profile_smoke] done\r\n");
    SmokeFinish("ring3-profile-smoke");
}
