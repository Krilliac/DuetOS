/*
 * wow64_smoke — exercise Wow64 / arch-detection APIs.
 *
 * Even on a native x86_64-only system, every Win32 PE that
 * cares about installer logic touches these:
 *   IsWow64Process / IsWow64Process2
 *   GetNativeSystemInfo
 *   IsProcessorFeaturePresent
 *   GetSystemFirmwareTable
 *   ImageNtHeader  (skipped — needs valid PE base)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[wow64_smoke] starting\r\n");

    BOOL is_wow = TRUE;
    BOOL ok = IsWow64Process(GetCurrentProcess(), &is_wow);
    SmokeOut("[wow64_smoke] IsWow64Process       = ");
    SmokeExpect(ok && !is_wow, "PASS (FALSE, native)\r\n", "FAIL\r\n");

    /* IsWow64Process2 (Win10+). */
    {
        USHORT proc = 0, native = 0;
        BOOL ok2 = IsWow64Process2(GetCurrentProcess(), &proc, &native);
        SmokeOut("[wow64_smoke] IsWow64Process2      = ");
        if (ok2)
        {
            SmokeOut("PASS native=0x");
            char hex[8];
            const char* h = "0123456789abcdef";
            for (int i = 3; i >= 0; --i)
                hex[3 - i] = h[(native >> (i * 4)) & 0xF];
            hex[4] = '\0';
            SmokeOut(hex);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
        }
    }

    /* GetNativeSystemInfo — should match GetSystemInfo on native. */
    {
        SYSTEM_INFO si = {0};
        GetNativeSystemInfo(&si);
        SmokeOut("[wow64_smoke] GetNativeSystemInfo  = ");
        SmokeExpect(si.wProcessorArchitecture == 9 /*PROCESSOR_ARCHITECTURE_AMD64*/, "PASS (AMD64)\r\n", "FAIL\r\n");
    }

    /* IsProcessorFeaturePresent — SSE2 should be present on x86_64. */
    {
        BOOL sse2 = IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE);
        SmokeOut("[wow64_smoke] IsProcessorFeaturePresent(SSE2) = ");
        SmokeExpect(sse2, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[wow64_smoke] done\r\n");
    SmokeFinish("ring3-wow64-smoke");
}
