/* The PE end of the "Linux ELF | Windows PE" pipe proof
 * (userland/apps/interop_elf_pe/pe_consumer.c), run against a mock kernel32.
 *
 * ReadFile reports the end of a pipe as Windows does: FALSE with
 * ERROR_BROKEN_PIPE, once the last writer has gone and the pipe is empty.
 * The consumer must take that as the end of the stream, still check what it
 * received, and still call every other failure an error. */
#include "w2a_c_check.h"

#include <setjmp.h>

#define __declspec(x)
#define __stdcall
#define _start pe_consumer_start
/* The program ends in ExitProcess, which the mock turns into a longjmp. */
#include "../../userland/apps/interop_elf_pe/pe_consumer.c"
#undef _start

#define MOCK_STDIN ((HANDLE)(ULONG_PTR)0x1100u)
#define MOCK_STDOUT ((HANDLE)(ULONG_PTR)0x1101u)

static jmp_buf g_exit;
static unsigned int g_exit_code;
static unsigned char g_wire[8192];
static unsigned int g_wire_len;
static unsigned int g_wire_pos;
static unsigned int g_max_read;  /* most bytes one read returns */
static unsigned int g_end_error; /* 0: TRUE with 0 bytes, as at the end of a file */
static unsigned int g_reads_after_end;
static unsigned int g_stdin_closes;
static char g_out[256];
static unsigned int g_out_len;

HANDLE GetStdHandle(DWORD nStdHandle)
{
    return nStdHandle == STD_INPUT_HANDLE ? MOCK_STDIN : MOCK_STDOUT;
}

DWORD GetLastError(void)
{
    return g_w2a_last_error;
}

BOOL ReadFile(HANDLE hFile, void* lpBuffer, DWORD nNumberOfBytesToRead, DWORD* lpNumberOfBytesRead, void* lpOverlapped)
{
    (void)lpOverlapped;
    W2A_EXPECT(hFile == MOCK_STDIN);
    unsigned int n = g_wire_len - g_wire_pos;
    if (n == 0u)
    {
        W2A_EXPECT(g_reads_after_end++ == 0u);
        *lpNumberOfBytesRead = 0u;
        if (g_end_error == 0u)
        {
            return 1;
        }
        g_w2a_last_error = g_end_error;
        return 0;
    }
    n = n < g_max_read ? n : g_max_read;
    n = n < nNumberOfBytesToRead ? n : nNumberOfBytesToRead;
    memcpy(lpBuffer, g_wire + g_wire_pos, n);
    g_wire_pos += n;
    *lpNumberOfBytesRead = n;
    return 1;
}

BOOL WriteFile(HANDLE hFile, const void* lpBuffer, DWORD nNumberOfBytesToWrite, DWORD* lpNumberOfBytesWritten,
               void* lpOverlapped)
{
    (void)lpOverlapped;
    W2A_EXPECT(hFile == MOCK_STDOUT);
    W2A_EXPECT(g_out_len + nNumberOfBytesToWrite < sizeof(g_out));
    if (g_out_len + nNumberOfBytesToWrite < sizeof(g_out))
    {
        memcpy(g_out + g_out_len, lpBuffer, nNumberOfBytesToWrite);
        g_out_len += nNumberOfBytesToWrite;
        g_out[g_out_len] = '\0';
    }
    *lpNumberOfBytesWritten = nNumberOfBytesToWrite;
    return 1;
}

BOOL CloseHandle(HANDLE hObject)
{
    W2A_EXPECT(hObject == MOCK_STDIN);
    ++g_stdin_closes;
    g_w2a_last_error = 0u; /* a later call may replace the last error */
    return 1;
}

void ExitProcess(unsigned int uExitCode)
{
    g_exit_code = uExitCode;
    longjmp(g_exit, 1);
}

/* Runs the program on the first `len` bytes of the stream and returns its
 * exit code. */
static unsigned int run(unsigned int len, unsigned int max_read, unsigned int end_error)
{
    const unsigned long long hash = duetos_interop_compute_body_hash(DUETOS_INTEROP_DIR_L2W);
    const unsigned int total = duetos_interop_total_len(DUETOS_INTEROP_DIR_L2W);
    W2A_EXPECT(total < sizeof(g_wire));
    for (unsigned int i = 0u; i < sizeof(g_wire); ++i)
    {
        g_wire[i] = i < total ? duetos_interop_wire_byte(DUETOS_INTEROP_DIR_L2W, hash, i) : 0u;
    }
    g_wire_len = len;
    g_wire_pos = 0u;
    g_max_read = max_read;
    g_end_error = end_error;
    g_reads_after_end = 0u;
    g_stdin_closes = 0u;
    g_out_len = 0u;
    g_out[0] = '\0';
    g_exit_code = 0xFFFFFFFFu;
    if (setjmp(g_exit) == 0)
    {
        pe_consumer_start();
    }
    W2A_EXPECT(g_stdin_closes == 1u);
    return g_exit_code;
}

int main(void)
{
    const unsigned int total = duetos_interop_total_len(DUETOS_INTEROP_DIR_L2W);
    static const unsigned int kMaxRead[] = {1u, 211u, 256u, 0xFFFFFFFFu};

    /* The writer has gone after the whole stream. */
    for (unsigned int i = 0u; i < sizeof(kMaxRead) / sizeof(kMaxRead[0]); ++i)
    {
        W2A_EXPECT(run(total, kMaxRead[i], 109u /* ERROR_BROKEN_PIPE */) == 0u);
        W2A_EXPECT(strcmp(g_out, "[pe-elf-interop] linux-to-win32: PASS\n") == 0);
    }

    /* Standard input can also be a file: TRUE with 0 bytes ends it. */
    W2A_EXPECT(run(total, 256u, 0u) == 0u);

    /* The end of the pipe does not excuse a missing or an extra byte. */
    W2A_EXPECT(run(0u, 256u, 109u) == 12u);
    W2A_EXPECT(run(total - 1u, 256u, 109u) == 12u);
    W2A_EXPECT(run(total + 1u, 256u, 109u) == 12u);
    W2A_EXPECT(strstr(g_out, "PASS") == NULL);

    /* Any other failure is an error, even after the whole stream. */
    W2A_EXPECT(run(total, 256u, 5u /* ERROR_ACCESS_DENIED */) == 11u);
    W2A_EXPECT(run(total, 256u, 6u /* ERROR_INVALID_HANDLE */) == 11u);
    W2A_EXPECT(run(0u, 256u, 5u) == 11u);
    W2A_EXPECT(strstr(g_out, "PASS") == NULL);

    return w2a_finish("interop_pe_consumer");
}
