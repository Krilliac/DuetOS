/*
 * userland/apps/interop_elf_pe/pe_producer.c
 *
 * Freestanding Windows PE64 producer for DuetOS's PE <-> ELF kernel-pipe
 * interop proof (Direction 2: Windows PE stdout -> KPipe -> Linux ELF stdin).
 *
 * Imports strictly kernel32.dll (GetStdHandle, WriteFile, CloseHandle,
 * ExitProcess) — zero Linux or kernel coupling. Writes the framed multi-chunk
 * W2L payload to STD_OUTPUT_HANDLE via WriteFile, explicitly closes the pipe
 * handle to deliver EOF, and exits 0.
 */
#include "interop_protocol.h"

typedef void* HANDLE;
typedef unsigned int DWORD;
typedef int BOOL;
typedef unsigned long long ULONG_PTR;

#define STD_OUTPUT_HANDLE ((DWORD)0xFFFFFFF5u)
#define STD_ERROR_HANDLE ((DWORD)0xFFFFFFF4u)
#define INVALID_HANDLE_VAL ((HANDLE)(ULONG_PTR)0xFFFFFFFFFFFFFFFFULL)

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE hFile, const void* lpBuffer, DWORD nNumberOfBytesToWrite,
                                               DWORD* lpNumberOfBytesWritten, void* lpOverlapped);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE hObject);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int uExitCode);

static void write_err(HANDLE hErr, const char* s)
{
    DWORD len = 0u;
    while (s[len] != '\0')
    {
        ++len;
    }
    DWORD written = 0u;
    (void)WriteFile(hErr, s, len, &written, (void*)0);
}

static int write_all_pe(HANDLE hOut, const unsigned char* buf, unsigned int len)
{
    unsigned int done = 0u;
    while (done < len)
    {
        DWORD wrote = 0u;
        const BOOL ok = WriteFile(hOut, buf + done, (DWORD)(len - done), &wrote, (void*)0);
        if (!ok || wrote == 0u)
        {
            return 0;
        }
        done += (unsigned int)wrote;
    }
    return 1;
}

void _start(void)
{
    static const unsigned int kChunkSchedule[4] = {211u, 256u, 149u, 232u};
    const HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);

    /* Ensure STD_OUTPUT_HANDLE is a real inherited kernel handle, not the
     * un-redirected pseudo-handle (0xFFFFFFF5), NULL, or INVALID_HANDLE_VALUE. */
    const ULONG_PTR raw_out = (ULONG_PTR)hOut;
    if (hOut == (HANDLE)0 || hOut == INVALID_HANDLE_VAL || raw_out == (ULONG_PTR)STD_OUTPUT_HANDLE)
    {
        write_err(hErr, "[pe-elf-interop] win32-to-linux: FAIL (no inherited stdout pipe)\n");
        ExitProcess(20u);
    }

    const unsigned long long body_hash = duetos_interop_compute_body_hash(DUETOS_INTEROP_DIR_W2L);
    const unsigned int total = duetos_interop_total_len(DUETOS_INTEROP_DIR_W2L);

    unsigned char chunk[256];
    unsigned int offset = 0u;

    /* Emit structured header line first. */
    const unsigned int hdr_n =
        duetos_interop_fill_chunk(DUETOS_INTEROP_DIR_W2L, body_hash, 0u, chunk, DUETOS_INTEROP_W2L_HEADER_LEN);
    if (hdr_n != DUETOS_INTEROP_W2L_HEADER_LEN || !write_all_pe(hOut, chunk, hdr_n))
    {
        (void)CloseHandle(hOut);
        write_err(hErr, "[pe-elf-interop] win32-to-linux: FAIL (header WriteFile error)\n");
        ExitProcess(21u);
    }
    offset += hdr_n;

    /* Stream remaining multi-chunk payload + 12-byte trailer. */
    unsigned int step = 0u;
    while (offset < total)
    {
        const unsigned int want = kChunkSchedule[step & 3u];
        const unsigned int n = duetos_interop_fill_chunk(DUETOS_INTEROP_DIR_W2L, body_hash, offset, chunk, want);
        if (n == 0u || !write_all_pe(hOut, chunk, n))
        {
            (void)CloseHandle(hOut);
            write_err(hErr, "[pe-elf-interop] win32-to-linux: FAIL (payload WriteFile error)\n");
            ExitProcess(22u);
        }
        offset += n;
        ++step;
    }

    if (!CloseHandle(hOut))
    {
        write_err(hErr, "[pe-elf-interop] win32-to-linux: FAIL (CloseHandle error)\n");
        ExitProcess(23u);
    }

    ExitProcess(0u);
}
