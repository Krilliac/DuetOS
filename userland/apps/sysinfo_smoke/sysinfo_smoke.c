/*
 * sysinfo_smoke — exercise extended system-info APIs.
 *
 *   GlobalMemoryStatusEx
 *   GetPhysicallyInstalledSystemMemory
 *   GetLogicalProcessorInformation (skipped — heavy)
 *   GetActiveProcessorCount
 *   GetMaximumProcessorCount
 *   GetSystemFirmwareTable (skipped)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[sysinfo_smoke] starting\r\n");

    /* GlobalMemoryStatusEx. */
    {
        MEMORYSTATUSEX ms = {0};
        ms.dwLength = sizeof(ms);
        BOOL ok = GlobalMemoryStatusEx(&ms);
        SmokeOut("[sysinfo_smoke] GlobalMemoryStatusEx = ");
        SmokeExpect(ok && ms.ullTotalPhys > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetPhysicallyInstalledSystemMemory. */
    {
        ULONGLONG kb = 0;
        BOOL ok = GetPhysicallyInstalledSystemMemory(&kb);
        SmokeOut("[sysinfo_smoke] GetPhysicallyInstalledSystemMemory = ");
        SmokeExpect(ok && kb > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetActiveProcessorCount. */
    {
        DWORD c = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
        SmokeOut("[sysinfo_smoke] GetActiveProcessorCount = ");
        SmokeExpect(c > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetMaximumProcessorCount. */
    {
        DWORD c = GetMaximumProcessorCount(ALL_PROCESSOR_GROUPS);
        SmokeOut("[sysinfo_smoke] GetMaximumProcessorCount = ");
        SmokeExpect(c > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[sysinfo_smoke] done\r\n");
    SmokeFinish("ring3-sysinfo-smoke");
}
