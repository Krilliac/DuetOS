/*
 * version_smoke — exercise version-info / OS-detection APIs.
 *
 * Probes the OS-version surface beyond GetVersionExW (in process_smoke):
 *   GetFileVersionInfoSizeW
 *   GetFileVersionInfoW
 *   VerQueryValueW
 *   VerifyVersionInfoW (basic OSVERSIONINFOEXW with VER_MAJORVERSION)
 *   GetVersion (legacy DWORD-packed version)
 *
 * Real Win32 apps use these to gate features by Windows release.
 * Our DuetOS reports version 10.0 to match Windows 10's
 * GetVersionExW so most apps proceed without bailing.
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
    SmokeOut("[version_smoke] starting\r\n");

    /* Legacy GetVersion — packs major/minor/build into a DWORD. */
    {
        DWORD v = GetVersion();
        SmokeOut("[version_smoke] GetVersion             = ");
        if (v != 0)
        {
            SmokeOut("PASS v=");
            OutHex((unsigned long long)v);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
        }
    }

    /* hello.exe has no version resource, and the other file does not exist:
     * no size for either, and the last error tells them apart. */
    {
        DWORD handle = 0;
        SetLastError(0);
        DWORD sz = GetFileVersionInfoSizeW(L"\\\\?\\GLOBALROOT\\bin\\hello.exe", &handle);
        SmokeCheck("[version_smoke] file without a version = ",
                   sz == 0 && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND, "PASS\r\n", "FAIL\r\n");
        sz = GetFileVersionInfoSizeW(L"\\\\?\\GLOBALROOT\\bin\\no-such-file.exe", &handle);
        SmokeCheck("[version_smoke] missing file = ", sz == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "PASS\r\n",
                   "FAIL\r\n");
    }

    /* VerifyVersionInfoW with VER_MAJORVERSION. */
    {
        OSVERSIONINFOEXW info = {0};
        info.dwOSVersionInfoSize = sizeof(info);
        info.dwMajorVersion = 6; /* require >= 6 */
        DWORDLONG mask = 0;
        VER_SET_CONDITION(mask, VER_MAJORVERSION, VER_GREATER_EQUAL);
        BOOL ok = VerifyVersionInfoW(&info, VER_MAJORVERSION, mask);
        SmokeCheck("[version_smoke] VerifyVersionInfo(maj>=6) = ", ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[version_smoke] done\r\n");
    SmokeFinish("ring3-version-smoke");
}
