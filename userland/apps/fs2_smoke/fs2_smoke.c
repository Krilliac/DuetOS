/*
 * fs2_smoke — extended file APIs beyond fs_smoke.
 *
 *   GetFileTime
 *   SetFileTime (skipped on RO)
 *   GetFileType
 *   GetFileSize / GetFileSizeEx
 *   FlushFileBuffers
 *   LockFile / UnlockFile (skipped)
 *   GetFileInformationByHandle
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[fs2_smoke] starting\r\n");

    HANDLE f = CreateFileW(L"\\\\?\\GLOBALROOT\\etc\\version", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    SmokeOut("[fs2_smoke] CreateFileW         = ");
    if (f == INVALID_HANDLE_VALUE)
    {
        SmokeFail("FAIL\r\n");
        SmokeOut("[fs2_smoke] done\r\n");
        SmokeAbort("ring3-fs2-smoke", "open");
    }
    SmokeOut("PASS\r\n");

    /* GetFileType. */
    DWORD type = GetFileType(f);
    SmokeOut("[fs2_smoke] GetFileType         = ");
    SmokeExpect(type != FILE_TYPE_UNKNOWN, "PASS\r\n", "FAIL\r\n");

    /* GetFileSize. */
    DWORD hi = 0;
    DWORD lo = GetFileSize(f, &hi);
    SmokeOut("[fs2_smoke] GetFileSize         = ");
    SmokeExpect(lo != INVALID_FILE_SIZE, "PASS\r\n", "FAIL\r\n");

    /* GetFileTime. */
    {
        FILETIME c, a, w;
        BOOL ok = GetFileTime(f, &c, &a, &w);
        SmokeOut("[fs2_smoke] GetFileTime         = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetFileInformationByHandle. */
    {
        BY_HANDLE_FILE_INFORMATION info = {0};
        BOOL ok = GetFileInformationByHandle(f, &info);
        SmokeOut("[fs2_smoke] GetFileInformationByHandle = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* FlushFileBuffers. */
    {
        BOOL ok = FlushFileBuffers(f);
        SmokeOut("[fs2_smoke] FlushFileBuffers    = ");
        SmokeOut("returned\r\n");
        (void)ok;
    }

    CloseHandle(f);
    SmokeOut("[fs2_smoke] done\r\n");
    SmokeFinish("ring3-fs2-smoke");
}
