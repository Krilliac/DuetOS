/*
 * process_smoke — exercise kernel32 process / environment APIs.
 *
 * Probes the per-process state surface every Win32 app reads:
 *   GetCurrentProcess / GetCurrentProcessId
 *   GetCurrentThreadId
 *   GetCommandLineA / GetCommandLineW
 *   GetEnvironmentStringsW (block of L-strings, double-null term)
 *   GetEnvironmentVariableW (single var lookup)
 *   GetSystemInfo
 *   GetVersionExW (legacy version)
 *   GetComputerNameW
 *   GetSystemDirectoryW / GetWindowsDirectoryW
 *
 * Each call is checked for sane return value; for IDs we just
 * verify they're non-zero (process 0 is the kernel, so a userland
 * PE should always see > 0).
 */
#include "smoke_common.h"

static void OutHex(unsigned long long v)
{
    static const char hex[] = "0123456789abcdef";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
        buf[2 + i] = hex[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = '\0';
    SmokeOut(buf);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[process_smoke] starting\r\n");

    HANDLE proc = GetCurrentProcess();
    SmokeOut("[process_smoke] GetCurrentProcess     = ");
    SmokeExpect(proc != NULL, "PASS\r\n", "FAIL\r\n");

    DWORD pid = GetCurrentProcessId();
    SmokeOut("[process_smoke] GetCurrentProcessId   = ");
    if (pid != 0)
    {
        SmokeOut("PASS pid=");
        OutHex((unsigned long long)pid);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    DWORD tid = GetCurrentThreadId();
    SmokeOut("[process_smoke] GetCurrentThreadId    = ");
    if (tid != 0)
    {
        SmokeOut("PASS tid=");
        OutHex((unsigned long long)tid);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    LPSTR cmd = GetCommandLineA();
    SmokeOut("[process_smoke] GetCommandLineA       = ");
    if (cmd != NULL && cmd[0] != '\0')
    {
        SmokeOut("PASS \"");
        SmokeOut(cmd);
        SmokeOut("\"\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
    }

    LPWSTR cmdw = GetCommandLineW();
    SmokeOut("[process_smoke] GetCommandLineW       = ");
    SmokeExpect(cmdw != NULL && cmdw[0] != 0, "PASS\r\n", "FAIL\r\n");

    /* GetEnvironmentVariableW — typically PATH or USERNAME. */
    {
        WCHAR vbuf[64] = {0};
        DWORD got = GetEnvironmentVariableW(L"PATH", vbuf, 64);
        SmokeOut("[process_smoke] GetEnvironmentVar PATH = ");
        SmokeExpect(got > 0, "PASS\r\n", "FAIL/empty\r\n");
    }

    /* GetEnvironmentStringsW — block. */
    {
        LPWCH env = GetEnvironmentStringsW();
        SmokeOut("[process_smoke] GetEnvironmentStringsW = ");
        SmokeExpect(env != NULL, "PASS\r\n", "FAIL\r\n");
        if (env != NULL)
            FreeEnvironmentStringsW(env);
    }

    /* GetSystemInfo. */
    {
        SYSTEM_INFO si = {0};
        GetSystemInfo(&si);
        SmokeOut("[process_smoke] GetSystemInfo         = ");
        if (si.dwPageSize > 0 && si.dwNumberOfProcessors > 0)
        {
            SmokeOut("PASS pgsz=");
            OutHex((unsigned long long)si.dwPageSize);
            SmokeOut(" cpus=");
            OutHex((unsigned long long)si.dwNumberOfProcessors);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
        }
    }

    /* GetVersionExW. */
    {
        OSVERSIONINFOW vi = {0};
        vi.dwOSVersionInfoSize = sizeof(vi);
        BOOL ok = GetVersionExW(&vi);
        SmokeOut("[process_smoke] GetVersionExW         = ");
        if (ok)
        {
            SmokeOut("PASS major=");
            OutHex((unsigned long long)vi.dwMajorVersion);
            SmokeOut(" minor=");
            OutHex((unsigned long long)vi.dwMinorVersion);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
        }
    }

    /* GetComputerNameW. */
    {
        WCHAR name[64] = {0};
        DWORD sz = 64;
        BOOL ok = GetComputerNameW(name, &sz);
        SmokeOut("[process_smoke] GetComputerNameW      = ");
        SmokeExpect(ok && sz > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetSystemDirectoryW / GetWindowsDirectoryW. */
    {
        WCHAR dir[260] = {0};
        UINT n = GetSystemDirectoryW(dir, 260);
        SmokeOut("[process_smoke] GetSystemDirectoryW   = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }
    {
        WCHAR dir[260] = {0};
        UINT n = GetWindowsDirectoryW(dir, 260);
        SmokeOut("[process_smoke] GetWindowsDirectoryW  = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[process_smoke] done\r\n");
    SmokeFinish("ring3-process-smoke");
}
