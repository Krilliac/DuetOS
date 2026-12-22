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

/* SYS_MEM_STATUS, bypassing kernel32. */
static long long NativeMemStatus(void* status)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(47LL), "D"(status) : "memory");
    return rv;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[sysinfo_smoke] starting\r\n");

    /* GlobalMemoryStatusEx must repeat what the kernel itself reports. The
     * available figure moves between the two calls, so allow 16 MiB there. */
    MEMORYSTATUSEX native = {0};
    native.dwLength = sizeof(native);
    const BOOL native_ok = NativeMemStatus(&native) == 0;
    {
        MEMORYSTATUSEX ms = {0};
        ms.dwLength = sizeof(ms);
        BOOL ok = GlobalMemoryStatusEx(&ms);
        const ULONGLONG drift = (ms.ullAvailPhys > native.ullAvailPhys) ? ms.ullAvailPhys - native.ullAvailPhys
                                                                        : native.ullAvailPhys - ms.ullAvailPhys;
        SmokeOut("[sysinfo_smoke] GlobalMemoryStatusEx = ");
        SmokeExpect(ok && native_ok && ms.ullTotalPhys == native.ullTotalPhys && drift <= (16ull << 20), "PASS\r\n",
                    "FAIL\r\n");
    }

    /* GetPhysicallyInstalledSystemMemory. */
    {
        ULONGLONG kb = 0;
        BOOL ok = GetPhysicallyInstalledSystemMemory(&kb);
        SmokeOut("[sysinfo_smoke] GetPhysicallyInstalledSystemMemory = ");
        /* Never less than the usable total, and not the old fixed 8 GiB. */
        SmokeExpect(ok && native_ok && kb * 1024u >= native.ullTotalPhys && kb != 8ull * 1024 * 1024, "PASS\r\n",
                    "FAIL\r\n");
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
