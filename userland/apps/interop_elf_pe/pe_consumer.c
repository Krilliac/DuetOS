/*
 * userland/apps/interop_elf_pe/pe_consumer.c
 *
 * Freestanding Windows PE64 consumer for DuetOS's PE <-> ELF kernel-pipe
 * interop proof (Direction 1: Linux ELF stdout -> KPipe -> Windows PE stdin).
 *
 * Imports strictly kernel32.dll (GetStdHandle, ReadFile, GetLastError,
 * WriteFile, CloseHandle, ExitProcess) — zero Linux or kernel coupling. Reads
 * STD_INPUT_HANDLE to its end, verifies exact header + 5120-byte binary
 * payload + FNV-1a checksum + byte count, emits
 * `[pe-elf-interop] linux-to-win32: PASS` on stdout, and exits 0.
 */
#include "interop_protocol.h"

typedef void* HANDLE;
typedef unsigned int DWORD;
typedef int BOOL;
typedef unsigned long long ULONG_PTR;

#define STD_INPUT_HANDLE ((DWORD)0xFFFFFFF6u)
#define STD_OUTPUT_HANDLE ((DWORD)0xFFFFFFF5u)
#define INVALID_HANDLE_VAL ((HANDLE)(ULONG_PTR)0xFFFFFFFFFFFFFFFFULL)
#define ERROR_BROKEN_PIPE ((DWORD)109u)

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE hFile, void* lpBuffer, DWORD nNumberOfBytesToRead,
                                              DWORD* lpNumberOfBytesRead, void* lpOverlapped);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE hFile, const void* lpBuffer, DWORD nNumberOfBytesToWrite,
                                               DWORD* lpNumberOfBytesWritten, void* lpOverlapped);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE hObject);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int uExitCode);

static void write_str(HANDLE hOut, const char* s)
{
    DWORD len = 0u;
    while (s[len] != '\0')
    {
        ++len;
    }
    DWORD written = 0u;
    (void)WriteFile(hOut, s, len, &written, (void*)0);
}

void _start(void)
{
    const HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    const HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    /* Ensure STD_INPUT_HANDLE is a real inherited kernel handle, not the
     * un-redirected pseudo-handle (0xFFFFFFF6), NULL, or INVALID_HANDLE_VALUE. */
    const ULONG_PTR raw_in = (ULONG_PTR)hIn;
    if (hIn == (HANDLE)0 || hIn == INVALID_HANDLE_VAL || raw_in == (ULONG_PTR)STD_INPUT_HANDLE)
    {
        write_str(hOut, "[pe-elf-interop] linux-to-win32: FAIL (no inherited stdin pipe)\n");
        ExitProcess(10u);
    }

    DuetosInteropVerifier verifier;
    duetos_interop_verifier_init(&verifier, DUETOS_INTEROP_DIR_L2W);

    unsigned char buf[256];
    for (;;)
    {
        DWORD got = 0u;
        const BOOL ok = ReadFile(hIn, buf, (DWORD)sizeof(buf), &got, (void*)0);
        if (!ok)
        {
            /* The end of a pipe is a failed read: the Linux ELF writer has
             * closed fd 1 and everything it wrote has been read. */
            if (GetLastError() == ERROR_BROKEN_PIPE)
            {
                break;
            }
            (void)CloseHandle(hIn);
            write_str(hOut, "[pe-elf-interop] linux-to-win32: FAIL (ReadFile error)\n");
            ExitProcess(11u);
        }
        if (got == 0u)
        {
            break; /* The end of a file, when stdin is not a pipe. */
        }
        duetos_interop_verifier_feed(&verifier, buf, (unsigned int)got);
    }

    (void)CloseHandle(hIn);

    if (!duetos_interop_verifier_finish(&verifier))
    {
        write_str(hOut, "[pe-elf-interop] linux-to-win32: FAIL (payload/checksum mismatch)\n");
        ExitProcess(12u);
    }

    write_str(hOut, "[pe-elf-interop] linux-to-win32: PASS\n");
    ExitProcess(0u);
}
