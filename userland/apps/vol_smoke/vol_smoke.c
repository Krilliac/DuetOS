/*
 * vol_smoke — exercise volume / disk-space APIs.
 *
 *   GetVolumeInformationW
 *   GetDiskFreeSpaceW / GetDiskFreeSpaceExW
 *   GetDriveTypeW
 *   GetLogicalDrives
 *   GetLogicalDriveStringsA
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[vol_smoke] starting\r\n");

    DWORD drives = GetLogicalDrives();
    SmokeOut("[vol_smoke] GetLogicalDrives    = ");
    SmokeExpect(drives != 0, "PASS\r\n", "FAIL\r\n");

    /* GetLogicalDriveStringsA. */
    {
        char buf[128] = {0};
        DWORD n = GetLogicalDriveStringsA(128, buf);
        SmokeOut("[vol_smoke] GetLogicalDriveStringsA = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetDriveTypeW on C:\\ */
    {
        UINT t = GetDriveTypeW(L"C:\\");
        SmokeOut("[vol_smoke] GetDriveTypeW       = ");
        SmokeExpect(t != DRIVE_UNKNOWN && t != DRIVE_NO_ROOT_DIR, "PASS\r\n", "FAIL\r\n");
    }

    /* GetVolumeInformationW. */
    {
        WCHAR vol[64] = {0};
        WCHAR fs[64] = {0};
        DWORD serial = 0, max_comp = 0, fs_flags = 0;
        BOOL ok = GetVolumeInformationW(L"C:\\", vol, 64, &serial, &max_comp, &fs_flags, fs, 64);
        SmokeOut("[vol_smoke] GetVolumeInformationW = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetDiskFreeSpaceExW. */
    {
        ULARGE_INTEGER avail = {0}, total = {0}, free = {0};
        BOOL ok = GetDiskFreeSpaceExW(L"C:\\", &avail, &total, &free);
        SmokeOut("[vol_smoke] GetDiskFreeSpaceExW = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[vol_smoke] done\r\n");
    SmokeFinish("ring3-vol-smoke");
}
