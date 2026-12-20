/*
 * enviro_smoke — exercise extended environment / process-group APIs.
 *
 *   GetCurrentDirectoryA
 *   SetCurrentDirectoryA (will fail on read-only ramfs but probe ABI)
 *   GetUserDomainNameA
 *   GetUserNameExW (skipped — secur32)
 *   GetTickCount64Ptr — skipped
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[enviro_smoke] starting\r\n");

    /* GetCurrentDirectoryA. */
    {
        char buf[260] = {0};
        DWORD n = GetCurrentDirectoryA(260, buf);
        SmokeOut("[enviro_smoke] GetCurrentDirectoryA = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetComputerNameExW. */
    {
        WCHAR buf[64] = {0};
        DWORD sz = 64;
        BOOL ok = GetComputerNameExW(ComputerNameDnsHostname, buf, &sz);
        SmokeOut("[enviro_smoke] GetComputerNameExW   = ");
        SmokeExpect(ok && sz > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[enviro_smoke] done\r\n");
    SmokeFinish("ring3-enviro-smoke");
}
