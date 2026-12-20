/*
 * winerr_smoke — exercise error / last-error APIs.
 *
 *   GetLastError / SetLastError round-trip (already in module_smoke;
 *     re-verified here to catch regressions)
 *   FormatMessageA / FormatMessageW
 *   GetSystemErrorCode (skipped)
 *   SetErrorMode / GetErrorMode
 *   Per-thread LastError isolation across CreateThread
 *   RtlSetLastWin32Error (ntdll route to GetLastError)
 */
#include "smoke_common.h"

static volatile DWORD g_worker_last_error_ok = 0;

void* memset(void* dst, int value, unsigned long long size)
{
    unsigned char* p = (unsigned char*)dst;
    for (unsigned long long i = 0; i < size; ++i)
        p[i] = (unsigned char)value;
    return dst;
}

static DWORD __stdcall LastErrorWorker(LPVOID param)
{
    (void)param;
    SetLastError(0xBEEF);
    g_worker_last_error_ok = (GetLastError() == 0xBEEF) ? 1 : 0;
    return 0;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[winerr_smoke] starting\r\n");

    SetLastError(ERROR_PATH_NOT_FOUND);
    DWORD got = GetLastError();
    SmokeOut("[winerr_smoke] SetLastError + Get  = ");
    SmokeExpect(got == ERROR_PATH_NOT_FOUND, "PASS\r\n", "FAIL\r\n");

    /* LastError is thread-local: a worker write must not clobber main. */
    {
        g_worker_last_error_ok = 0;
        SetLastError(0x1234);
        HANDLE t = CreateThread(NULL, 0, LastErrorWorker, NULL, 0, NULL);
        DWORD wait_rc = (t != NULL) ? WaitForSingleObject(t, 5000) : WAIT_FAILED;
        DWORD main_error = GetLastError();
        if (t != NULL)
            CloseHandle(t);
        BOOL ok = (t != NULL && wait_rc == WAIT_OBJECT_0 && g_worker_last_error_ok && main_error == 0x1234);
        SmokeOut("[winerr_smoke] LastError per-thread= ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* FormatMessageA on ERROR_SUCCESS. */
    {
        char buf[256] = {0};
        DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, ERROR_SUCCESS, 0,
                                 buf, sizeof(buf), NULL);
        SmokeOut("[winerr_smoke] FormatMessageA      = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* FormatMessageW on ERROR_SUCCESS. */
    {
        WCHAR buf[256] = {0};
        DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, ERROR_SUCCESS, 0,
                                 buf, 256, NULL);
        SmokeOut("[winerr_smoke] FormatMessageW      = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* SetErrorMode + GetErrorMode round-trip. */
    {
        UINT prev = SetErrorMode(SEM_FAILCRITICALERRORS);
        UINT now = GetErrorMode();
        SmokeOut("[winerr_smoke] SetErrorMode + Get  = ");
        SmokeExpect(now == SEM_FAILCRITICALERRORS, "PASS\r\n", "FAIL\r\n");
        SetErrorMode(prev);
    }

    SmokeOut("[winerr_smoke] done\r\n");
    SmokeFinish("ring3-winerr-smoke");
}
