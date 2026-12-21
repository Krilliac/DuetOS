/* Deep Pass FIX-dp-win32-libs (gm:s60:04, gm:s60:07):
 *  - gm:s60:07: VirtualAllocEx, VirtualFreeEx, VirtualProtectEx,
 *    SetPriorityClass, GetPriorityClass must reject foreign/NULL hProcess
 *    handles with 0 syscalls instead of mutating the caller's own process.
 *  - gm:s60:04: SetThreadpoolTimer must handle INT64_MIN relative due times
 *    without signed-negation UB, roll back g_tp_thread_started if CreateThread
 *    fails, close the service thread handle on spawn, and serialize timer table
 *    mutations safely with CloseThreadpoolTimer. */
#define _GNU_SOURCE 1
#include "dp_win32_int80_trap.h"
#include "w2a_c_check.h"

#include <limits.h>

#define DUETOS_K32_CORE_HOST_TEST 1

static int g_prio_calls = 0;
static int g_valloc_calls = 0;
static int g_vfree_calls = 0;
static int g_vprot_calls = 0;
static int g_create_thread_calls = 0;
static int g_fail_create_thread = 0;
static int g_close_handle_calls = 0;

static long long k32_sys_priority_class(long long op, long long val)
{
    (void)op;
    (void)val;
    ++g_prio_calls;
    return 0x20LL; /* NORMAL_PRIORITY_CLASS */
}

static long long k32_sys_virtual_alloc(unsigned long long sz, unsigned int at, unsigned int prot, void* addr)
{
    (void)sz;
    (void)at;
    (void)prot;
    (void)addr;
    ++g_valloc_calls;
    return 0x40000000LL;
}

static long long k32_sys_virtual_free(void* addr, unsigned long long sz, unsigned int ft)
{
    (void)addr;
    (void)sz;
    (void)ft;
    ++g_vfree_calls;
    return 1LL;
}

static long long k32_sys_virtual_protect(void* addr, unsigned long long sz, unsigned int np, unsigned int* op)
{
    (void)addr;
    (void)sz;
    (void)np;
    ++g_vprot_calls;
    if (op)
        *op = 0x04u;
    return 1LL;
}

/* ExitProcess must take the whole-process exit path; the hook longjmps back. */
#include <setjmp.h>
static jmp_buf g_exit_jmp;
static int g_exit_calls = 0;
static unsigned int g_exit_code = 0;
__attribute__((unused, noreturn)) static void k32_sys_process_exit(unsigned int code)
{
    ++g_exit_calls;
    g_exit_code = code;
    longjmp(g_exit_jmp, 1);
}

#define __declspec(x)
#include "../../userland/libs/kernel32/kernel32.c"
#include "../../userland/libs/kernel32/kernel32_strmem.c"
#undef __declspec

DWORD GetLastError(void)
{
    return g_w2a_last_error;
}
void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
void Sleep(DWORD ms)
{
    (void)ms;
}
BOOL SwitchToThread(void)
{
    return 1;
}
DWORD GetTickCount(void)
{
    return 1000u;
}
ULONGLONG GetTickCount64(void)
{
    return 1000ULL;
}
long long syscall_get_tid(void)
{
    return 1LL;
}
void syscall_yield(void) {}
DWORD kernel32_wait_multiple_objects_ex(DWORD n, const HANDLE* h, BOOL a, DWORD ms, BOOL al)
{
    (void)n;
    (void)h;
    (void)a;
    (void)ms;
    (void)al;
    return 0u;
}
HANDLE CreateThread(void* sa, SIZE_T stk, ThreadStartFn fn, void* param, DWORD flags, DWORD* tid)
{
    (void)sa;
    (void)stk;
    (void)fn;
    (void)param;
    (void)flags;
    if (tid)
        *tid = 42u;
    ++g_create_thread_calls;
    if (g_fail_create_thread)
        return (HANDLE)0;
    return (HANDLE)0x401ULL;
}
BOOL CloseHandle(HANDLE h)
{
    (void)h;
    ++g_close_handle_calls;
    return 1;
}

static void dummy_tp_cb(void* inst, void* ctx, void* timer)
{
    (void)inst;
    (void)ctx;
    (void)timer;
}

static void test_foreign_process_handle_fail_closed(void)
{
    g_prio_calls = 0;
    g_valloc_calls = 0;
    g_vfree_calls = 0;
    g_vprot_calls = 0;

    HANDLE foreign = (HANDLE)0x1234ULL;
    DWORD old_prot = 0u;

    W2A_EXPECT(VirtualAllocEx(foreign, (void*)0, 4096u, 0x3000u, 0x04u) == (void*)0);
    W2A_EXPECT(VirtualFreeEx(foreign, (void*)0x40000000ULL, 0u, 0x8000u) == 0);
    W2A_EXPECT(VirtualProtectEx(foreign, (void*)0x40000000ULL, 4096u, 0x02u, &old_prot) == 0);
    W2A_EXPECT(SetPriorityClass(foreign, 0x80u) == 0);
    W2A_EXPECT(GetPriorityClass(foreign) == 0u);
    W2A_EXPECT(g_prio_calls == 0 && g_valloc_calls == 0 && g_vfree_calls == 0 && g_vprot_calls == 0);

    W2A_EXPECT(VirtualAllocEx((HANDLE)0, (void*)0, 4096u, 0x3000u, 0x04u) == (void*)0);
    W2A_EXPECT(SetPriorityClass((HANDLE)0, 0x80u) == 0);
    W2A_EXPECT(GetPriorityClass((HANDLE)0) == 0u);
    W2A_EXPECT(g_prio_calls == 0 && g_valloc_calls == 0);

    /* Self pseudo-handle GetCurrentProcess() succeeds normally. */
    HANDLE self = GetCurrentProcess();
    W2A_EXPECT(VirtualAllocEx(self, (void*)0, 4096u, 0x3000u, 0x04u) != (void*)0);
    W2A_EXPECT(VirtualFreeEx(self, (void*)0x40000000ULL, 0u, 0x8000u) == 1);
    W2A_EXPECT(VirtualProtectEx(self, (void*)0x40000000ULL, 4096u, 0x02u, &old_prot) == 1);
    W2A_EXPECT(SetPriorityClass(self, 0x20u) == 1);
    W2A_EXPECT(GetPriorityClass(self) == 0x20u);
    W2A_EXPECT(g_prio_calls == 2 && g_valloc_calls == 1 && g_vfree_calls == 1 && g_vprot_calls == 1);
}

static void test_threadpool_timer_hardening(void)
{
    g_create_thread_calls = 0;
    g_close_handle_calls = 0;
    g_fail_create_thread = 1;
    g_tp_thread_started = 0;

    void* t = CreateThreadpoolTimer(dummy_tp_cb, (void*)0x1234ULL, (void*)0);
    W2A_EXPECT(t != (void*)0);

    /* 1. INT64_MIN relative due time must NOT trigger signed negation UB. */
    long long min_due = LLONG_MIN;
    SetThreadpoolTimer(t, &min_due, 0u, 0u);
    W2A_EXPECT(g_create_thread_calls == 1);

    /* 2. Because CreateThread failed, g_tp_thread_started MUST have rolled back
     *    so a retry after clearing the failure spawns the service thread! */
    g_fail_create_thread = 0;
    long long rel_due = -100000LL; /* 10ms */
    SetThreadpoolTimer(t, &rel_due, 0u, 0u);
    W2A_EXPECT(g_create_thread_calls == 2);
    W2A_EXPECT(g_close_handle_calls == 1); /* service thread handle closed, not leaked */

    CloseThreadpoolTimer(t);
}

/* SYS_EXIT ends only the calling thread: a process with a worker thread would
 * never exit, and its exit code would be whatever the last thread passed. */
static void test_exit_process_ends_the_process(void)
{
    setvbuf(stdout, (char*)0, _IONBF, 0);
    if (setjmp(g_exit_jmp) == 0)
        ExitProcess(7u);
    W2A_EXPECT(g_exit_calls == 1);
    W2A_EXPECT(g_exit_code == 7u);
}

/* SYS_WAIT_MULTI fails the whole wait for a closed or stale process handle;
 * WaitForMultipleObjects must say why, like WaitForSingleObject does. Runs
 * last: the int 0x80 trap stays installed. */
static void test_wait_multiple_failure_sets_last_error(void)
{
    const HANDLE handles[2] = {(HANDLE)0x1700ULL, (HANDLE)0x1701ULL};
    W2A_EXPECT(dp_int80_trap_install() == 0);

    g_int80_reply = 0xFFFFFFFFLL;
    g_w2a_last_error = 0u;
    W2A_EXPECT(WaitForMultipleObjects(2u, handles, 0, 0u) == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 6u /* ERROR_INVALID_HANDLE */);

    g_w2a_last_error = 0u;
    W2A_EXPECT(WaitForMultipleObjects(65u, handles, 0, 0u) == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 87u /* ERROR_INVALID_PARAMETER */);

    /* A satisfied or timed-out wait leaves the last error alone. */
    g_int80_reply = 0x102LL;
    g_w2a_last_error = 0u;
    W2A_EXPECT(WaitForMultipleObjects(2u, handles, 0, 0u) == 0x102u);
    W2A_EXPECT(g_w2a_last_error == 0u);
}

int main(void)
{
    test_foreign_process_handle_fail_closed();
    test_threadpool_timer_hardening();
    test_exit_process_ends_the_process();
    test_wait_multiple_failure_sets_last_error();
    return w2a_finish("dp_win32_kernel32_core");
}
