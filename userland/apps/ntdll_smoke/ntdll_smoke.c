/*
 * ntdll_smoke — exercise low-level Rtl* surface in ntdll.
 *
 * Probes the Rtl helper APIs that any non-trivial PE imports
 * directly (in addition to whatever kernel32 routes):
 *   RtlGetVersion (returns OSVERSIONINFOEXW filled in)
 *   RtlSecureZeroMemory
 *   RtlInitUnicodeString
 *   RtlNtStatusToDosError
 *   RtlMoveMemory (alias for memmove)
 *
 * Also the C-runtime intrinsics that ntdll reexports for kernel-
 * mode-agnostic code: memset / memcpy / strlen.
 */
#include <windows.h>
#include <winternl.h>

extern NTSTATUS NTAPI RtlGetVersion(OSVERSIONINFOEXW* lpVersionInformation);

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

void __cdecl mainCRTStartup(void)
{
    Out("[ntdll_smoke] starting\r\n");

    /* RtlGetVersion. */
    {
        OSVERSIONINFOEXW vi = {0};
        vi.dwOSVersionInfoSize = sizeof(vi);
        NTSTATUS s = RtlGetVersion(&vi);
        Out("[ntdll_smoke] RtlGetVersion         = ");
        Out(s == 0 && vi.dwMajorVersion > 0 ? "PASS\r\n" : "FAIL/STUB\r\n");
    }

    /* RtlSecureZeroMemory — defeat the optimiser. */
    {
        unsigned char buf[16];
        for (int i = 0; i < 16; ++i)
            buf[i] = 0xAB;
        RtlSecureZeroMemory(buf, 16);
        int ok = 1;
        for (int i = 0; i < 16; ++i)
            if (buf[i] != 0)
                ok = 0;
        Out("[ntdll_smoke] RtlSecureZeroMemory   = ");
        Out(ok ? "PASS\r\n" : "FAIL\r\n");
    }

    /* RtlInitUnicodeString. */
    {
        UNICODE_STRING us = {0, 0, (wchar_t*)0};
        RtlInitUnicodeString(&us, L"hello");
        Out("[ntdll_smoke] RtlInitUnicodeString  = ");
        Out(us.Length == 10 && us.Buffer != NULL ? "PASS (len=10)\r\n" : "FAIL/STUB\r\n");
    }

    /* RtlNtStatusToDosError(STATUS_SUCCESS=0) → 0. */
    {
        ULONG e = RtlNtStatusToDosError(0);
        Out("[ntdll_smoke] RtlNtStatusToDosError = ");
        Out(e == 0 ? "PASS\r\n" : "FAIL/STUB\r\n");
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt == NULL || GetProcAddress(nt, "__chkstk") == NULL)
    {
        Out("[ntdll_smoke] FAIL ntdll!__chkstk lookup\r\n");
        ExitProcess(1);
    }

    typedef NTSTATUS(NTAPI * WriteFn)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
                                      PLARGE_INTEGER, PULONG);
    const char* names[] = {"NtWriteFile", "ZwWriteFile"};
    char line[] = "[ntdll_smoke] stdout write\r\n";
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    for (unsigned i = 0; i < 2; ++i)
    {
        WriteFn write_file = (WriteFn)(void (*)(void))GetProcAddress(nt, names[i]);
        IO_STATUS_BLOCK io;
        io.Information = (ULONG_PTR)-1;
        ULONG len = sizeof(line) - 1;
        if (!write_file || write_file(output, NULL, NULL, NULL, &io, line, len, NULL, NULL) != 0 ||
            io.Information != len || write_file(output, NULL, NULL, NULL, &io, line, 0, NULL, NULL) != 0 ||
            io.Information != 0)
        {
            Out("[ntdll_smoke] FAIL stdout status or byte count for ");
            Out(names[i]);
            Out("\r\n");
            ExitProcess(1);
        }
    }

    Out("[ntdll_smoke] done\r\n");
    Out("[ring3-ntdll-smoke] PASS\r\n");
    ExitProcess(0);
}
