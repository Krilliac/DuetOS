/*
 * pe32_smoke — minimal PE32 (i386) test image.
 *
 * Built with the i686 mingw cross compiler so the resulting PE has
 * Machine=IMAGE_FILE_MACHINE_I386 (0x014C) and OptHdrMagic=PE32 (0x10B).
 *
 * Exercises end-to-end compat-mode execution through EnterUserMode32:
 *   1. Layer-4 import chain (GetStdHandle, WriteConsoleA, GetCurrentProcessId)
 *   2. Real 32-bit CreateThread with a custom dwStackSize (256 KiB > 64 KiB
 *      default), verifying distinct per-thread TEB32 (`fs:[0x18]`), shared
 *      PEB32 (`fs:[0x30]`), ClientId (`fs:[0x20]` / `fs:[0x24]`), demand
 *      stack growth past the 64 KiB default reserve (`fs:[0x08]`),
 *      __stdcall return through the 1-page RX 32-bit exit stub,
 *      WaitForSingleObject, GetExitCodeThread, and CloseHandle.
 */

typedef void* HANDLE;
typedef unsigned long DWORD;
typedef int BOOL;
typedef DWORD(__stdcall* LPTHREAD_START_ROUTINE)(void*);

#define STD_OUTPUT_HANDLE ((DWORD) - 11)
#define INFINITE 0xFFFFFFFFu
#define WAIT_OBJECT_0 0u
#define PE32_THREAD_PARAM_SENTINEL 0x12345678u
#define PE32_THREAD_EXIT_CODE 0x5A32u
#define PE32_CUSTOM_STACK_BYTES (256u * 1024u)

__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) BOOL __stdcall WriteConsoleA(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
__declspec(dllimport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllimport) HANDLE __stdcall CreateThread(void*, unsigned, LPTHREAD_START_ROUTINE, void*, DWORD, DWORD*);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE, DWORD);
__declspec(dllimport) BOOL __stdcall GetExitCodeThread(HANDLE, DWORD*);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);

static void say(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, (void*)0);
}

static DWORD read_fs_u32(unsigned off)
{
    DWORD val = 0;
    __asm__ volatile("movl %%fs:(%1), %0" : "=r"(val) : "r"(off));
    return val;
}

static volatile DWORD g_worker_param = 0;
static volatile DWORD g_worker_teb = 0;
static volatile DWORD g_worker_peb = 0;
static volatile DWORD g_worker_exc = 0;
static volatile DWORD g_worker_pid = 0;
static volatile DWORD g_worker_tid = 0;
static volatile DWORD g_worker_api_tid = 0;
static volatile DWORD g_worker_stack_base = 0;
static volatile DWORD g_worker_limit_before = 0;
static volatile DWORD g_worker_limit_after = 0;
static volatile DWORD g_worker_stack_sum = 0;

/* Step down the worker's stack in 1.5 KiB (< 4 KiB) frames so every growth
 * page fault is strictly adjacent to commit_lo without needing ___chkstk_ms.
 * 56 frames ~= 84 KiB, strictly exceeding the 64 KiB default reserve and
 * proving that dwStackSize = 256 KiB reached DoThreadCreate via rdx. */
__attribute__((noinline)) static DWORD probe_stack_depth(DWORD depth, DWORD acc)
{
    volatile unsigned char buf[1536];
    buf[sizeof(buf) - 1u] = (unsigned char)(depth & 0xFFu);
    buf[0] = (unsigned char)((depth ^ 0x5Au) & 0xFFu);
    acc += (DWORD)buf[0] + (DWORD)buf[sizeof(buf) - 1u];
    if (depth == 0u)
        return acc;
    return probe_stack_depth(depth - 1u, acc);
}

static DWORD __stdcall pe32_worker(void* param)
{
    g_worker_param = (DWORD)(unsigned long)param;
    g_worker_exc = read_fs_u32(0x00u);
    g_worker_stack_base = read_fs_u32(0x04u);
    g_worker_limit_before = read_fs_u32(0x08u);
    g_worker_teb = read_fs_u32(0x18u);
    g_worker_pid = read_fs_u32(0x20u);
    g_worker_tid = read_fs_u32(0x24u);
    g_worker_peb = read_fs_u32(0x30u);
    g_worker_api_tid = GetCurrentThreadId();
    g_worker_stack_sum = probe_stack_depth(56u, 0u);
    g_worker_limit_after = read_fs_u32(0x08u);
    return PE32_THREAD_EXIT_CODE;
}

static void fail_and_exit(const char* msg)
{
    say(msg);
    ExitProcess(1u);
}

void __cdecl mainCRTStartup(void)
{
    say("[pe32] hello from compat mode\r\n");

    const DWORD main_pid = GetCurrentProcessId();
    const DWORD main_tid = GetCurrentThreadId();
    const DWORD main_teb = read_fs_u32(0x18u);
    const DWORD main_peb = read_fs_u32(0x30u);

    DWORD created_tid = 0;
    HANDLE h = CreateThread((void*)0, PE32_CUSTOM_STACK_BYTES, pe32_worker,
                            (void*)(unsigned long)PE32_THREAD_PARAM_SENTINEL, 0u, &created_tid);
    if (h == (HANDLE)0 || created_tid == 0u)
        fail_and_exit("[pe32] CreateThread FAIL create\r\n");

    const DWORD wr = WaitForSingleObject(h, INFINITE);
    if (wr != WAIT_OBJECT_0)
        fail_and_exit("[pe32] CreateThread FAIL wait\r\n");

    DWORD exit_code = 0;
    if (!GetExitCodeThread(h, &exit_code) || exit_code != PE32_THREAD_EXIT_CODE)
        fail_and_exit("[pe32] CreateThread FAIL exitcode\r\n");

    if (!CloseHandle(h))
        fail_and_exit("[pe32] CreateThread FAIL close\r\n");

    if (g_worker_param != PE32_THREAD_PARAM_SENTINEL)
        fail_and_exit("[pe32] CreateThread FAIL param\r\n");

    if (g_worker_exc != 0xFFFFFFFFu || g_worker_teb == 0u || g_worker_teb == main_teb)
        fail_and_exit("[pe32] CreateThread FAIL teb\r\n");

    if (g_worker_peb == 0u || g_worker_peb != main_peb)
        fail_and_exit("[pe32] CreateThread FAIL peb\r\n");

    if (g_worker_pid != main_pid || g_worker_tid == 0u || g_worker_tid != g_worker_api_tid || g_worker_tid == main_tid)
        fail_and_exit("[pe32] CreateThread FAIL clientid\r\n");

    if (g_worker_stack_base <= g_worker_limit_before || g_worker_limit_after >= g_worker_limit_before ||
        (g_worker_stack_base - g_worker_limit_after) < 80u * 1024u || g_worker_stack_sum == 0u)
    {
        fail_and_exit("[pe32] CreateThread FAIL stack\r\n");
    }

    say("[pe32] CreateThread PASS\r\n");
    ExitProcess(main_pid);

    __asm__ volatile("movl $0, %%eax\n\t"    /* SYS_EXIT */
                     "movl $0x32, %%ebx\n\t" /* rc = 0x32 */
                     "int $0x80\n\t"
                     :
                     :
                     : "eax", "ebx", "memory");
}
