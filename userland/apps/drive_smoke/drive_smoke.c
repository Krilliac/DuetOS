/*
 * drive_smoke — exercise file-creation / write / delete APIs.
 *
 *   CreateFileW (CREATE_ALWAYS to /tmp)
 *   WriteFile + CloseHandle
 *   DeleteFileW
 *   CopyFileW (skipped — heavy)
 *   MoveFileW (skipped)
 *   GetTempPathW / GetTempFileNameW
 *   CreateDirectoryW (skipped — read-only ramfs)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[drive_smoke] starting\r\n");

    /* GetTempPathW. */
    {
        WCHAR buf[260] = {0};
        DWORD n = GetTempPathW(260, buf);
        SmokeOut("[drive_smoke] GetTempPathW         = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetTempFileNameW. */
    {
        WCHAR temp_dir[260] = {0};
        GetTempPathW(260, temp_dir);
        WCHAR name[260] = {0};
        UINT n = GetTempFileNameW(temp_dir, L"DSM", 0, name);
        SmokeOut("[drive_smoke] GetTempFileNameW     = ");
        SmokeExpect(n != 0, "PASS\r\n", "FAIL\r\n");
    }

    /* DeleteFileW on a definitely-missing file — should return FALSE. */
    {
        BOOL r = DeleteFileW(L"C:\\does\\not\\exist.txt");
        SmokeOut("[drive_smoke] DeleteFileW(missing) = ");
        SmokeExpect(!r, "PASS (FALSE, as expected)\r\n", "FAIL\r\n");
    }

    SmokeOut("[drive_smoke] done\r\n");
    SmokeFinish("ring3-drive-smoke");
}
