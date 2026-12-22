/* Deep Pass FIX-dp-win32-libs (gm:s60:00, gm:s60:08, gm:s60:09):
 *  - gm:s60:00: Create{Mutex,Event,Semaphore}{A,W} with a name MUST fail closed
 *    when the kernel denies SYS_NAMED_KOBJ_OPEN_OR_CREATE (never fall back to
 *    creating an unnamed sync object!), and unnamed create returning -1 must
 *    yield NULL, not (HANDLE)-1.
 *  - gm:s60:09: no unlocked process-local g_named_handles cache; every named
 *    Create* call goes to SYS_NAMED_KOBJ_OPEN_OR_CREATE and gets a fresh kernel
 *    handle.
 *  - gm:s60:08: wide sync names with code units > 0xFF or over-long names fail
 *    closed instead of masking with `& 0xFF` or truncating. */
#include "w2a_c_check.h"

#define DUETOS_K32_SYNC_HOST_TEST 1

static int g_named_calls = 0;
static int g_unnamed_mutex_calls = 0;
static int g_unnamed_event_calls = 0;
static int g_unnamed_sem_calls = 0;
static int g_deny_named = 0;
static int g_fail_unnamed = 0;
static long long g_next_named_h = 0x1201LL;
static int g_named_exists = 0;

static long long win32_named_kobj_call(unsigned int type, const char* name, unsigned long long init, int open_only)
{
    (void)name;
    (void)init;
    (void)open_only;
    ++g_named_calls;
    if (g_deny_named)
        return -1;
    /* Type flag 0x100 asks the kernel to mark a handle to an object that was
     * already there with bit 31. */
    const long long existing = ((type & 0x100u) != 0u && g_named_exists) ? 0x80000000LL : 0LL;
    return g_next_named_h++ | existing;
}

static long long k32_sync_sys_mutex_create(int bInitialOwner)
{
    (void)bInitialOwner;
    ++g_unnamed_mutex_calls;
    return g_fail_unnamed ? -1LL : 0x2201LL;
}

static long long k32_sync_sys_event_create(int bManualReset, int bInitialState)
{
    (void)bManualReset;
    (void)bInitialState;
    ++g_unnamed_event_calls;
    return g_fail_unnamed ? -1LL : 0x2301LL;
}

static long long k32_sync_sys_sem_create(long initial, long maximum)
{
    (void)initial;
    (void)maximum;
    ++g_unnamed_sem_calls;
    return g_fail_unnamed ? -1LL : 0x2501LL;
}

static int g_wait_multi_calls = 0;
static unsigned long long g_wait_multi_handle = 0;
static unsigned long g_wait_multi_timeout = 0;
static long long g_wait_multi_result = 0;
static int g_resume_calls = 0;
static unsigned long long g_resume_handle = 0;
static long long g_resume_result = 0;

__attribute__((unused)) static unsigned int k32_sys_wait_multi(unsigned int count, void* const* handles, unsigned mode,
                                                               unsigned int timeout_ms)
{
    ++g_wait_multi_calls;
    g_wait_multi_handle = (count == 1 && mode == 0) ? (unsigned long long)handles[0] : 0;
    g_wait_multi_timeout = timeout_ms;
    return (unsigned int)g_wait_multi_result;
}

__attribute__((unused)) static long long k32_sync_sys_thread_resume(unsigned long long handle)
{
    ++g_resume_calls;
    g_resume_handle = handle;
    return g_resume_result;
}

#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_sync.c"
#undef asm
#undef __stdcall
#undef __declspec

/* Cross-TU stubs required to link kernel32_sync.c standalone. */
void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
void Sleep(DWORD ms)
{
    (void)ms;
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
NTSTATUS NtQueryInformationProcess(HANDLE p, ULONG cls, void* info, ULONG len, ULONG* ret)
{
    (void)p;
    (void)cls;
    (void)info;
    (void)len;
    (void)ret;
    return 0;
}
ULONG RtlNtStatusToDosError(NTSTATUS s)
{
    return (ULONG)s;
}
DWORD WaitForMultipleObjects(DWORD n, const HANDLE* hs, BOOL all, DWORD ms)
{
    (void)n;
    (void)hs;
    (void)all;
    (void)ms;
    return 0u;
}
void kernel32_notify_dll_thread_event(DWORD r)
{
    (void)r;
}
void kernel32_fls_drain_current_thread(void) {}
BOOL FileTimeToSystemTime(const void* ft, void* st)
{
    (void)ft;
    (void)st;
    return 1;
}
unsigned long long duet_compat_query(void)
{
    return 0ULL;
}
BOOL FreeLibrary(void* h)
{
    (void)h;
    return 1;
}
long long kernel32_dll_lifecycle(unsigned long long op, unsigned long long a1, unsigned long long a2,
                                 unsigned long long a3)
{
    (void)op;
    (void)a1;
    (void)a2;
    (void)a3;
    return 0LL;
}
HANDLE GetCurrentProcess(void)
{
    return (HANDLE)(long long)-1;
}

static void reset_sync_mock(void)
{
    g_named_calls = 0;
    g_unnamed_mutex_calls = 0;
    g_unnamed_event_calls = 0;
    g_unnamed_sem_calls = 0;
    g_deny_named = 0;
    g_fail_unnamed = 0;
    g_next_named_h = 0x1201LL;
    g_named_exists = 0;
    g_w2a_last_error = 0u;
}

static void test_named_denied_never_falls_back_to_unnamed(void)
{
    static const WCHAR_t kWName[] = {'M', 'y', 'S', 'y', 'n', 'c', 0};

    reset_sync_mock();
    g_deny_named = 1;
    W2A_EXPECT(CreateMutexA((void*)0, 0, "MySync") == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 5u /* ERROR_ACCESS_DENIED */);
    W2A_EXPECT(g_unnamed_mutex_calls == 0);

    W2A_EXPECT(CreateMutexW((void*)0, 0, kWName) == (HANDLE)0);
    W2A_EXPECT(g_unnamed_mutex_calls == 0);

    W2A_EXPECT(CreateEventA((void*)0, 0, 0, "MyEv") == (HANDLE)0);
    W2A_EXPECT(g_unnamed_event_calls == 0);
    W2A_EXPECT(CreateEventW((void*)0, 0, 0, kWName) == (HANDLE)0);
    W2A_EXPECT(g_unnamed_event_calls == 0);

    W2A_EXPECT(CreateSemaphoreA((void*)0, 0, 1, "MySem") == (HANDLE)0);
    W2A_EXPECT(g_unnamed_sem_calls == 0);
    W2A_EXPECT(CreateSemaphoreW((void*)0, 0, 1, kWName) == (HANDLE)0);
    W2A_EXPECT(g_unnamed_sem_calls == 0);

    /* Unnamed create failure returning -1 must become NULL, never (HANDLE)-1. */
    reset_sync_mock();
    g_fail_unnamed = 1;
    W2A_EXPECT(CreateMutexA((void*)0, 0, (const char*)0) == (HANDLE)0);
    W2A_EXPECT(CreateEventA((void*)0, 0, 0, (const char*)0) == (HANDLE)0);
    W2A_EXPECT(CreateSemaphoreA((void*)0, 0, 1, (const char*)0) == (HANDLE)0);
}

static void test_no_local_named_cache_and_strict_wide_names(void)
{
    /* Every named CreateMutexA must hit the kernel (fresh handle, no stale local cache). */
    reset_sync_mock();
    HANDLE h1 = CreateMutexA((void*)0, 0, "Global\\One");
    HANDLE h2 = CreateMutexA((void*)0, 0, "Global\\One");
    W2A_EXPECT(h1 != (HANDLE)0 && h2 != (HANDLE)0 && h1 != h2);
    W2A_EXPECT(g_named_calls == 2);

    /* Wide names with U+0141 or U+0100 must fail closed without reaching the kernel. */
    static const WCHAR_t kBadW[] = {'M', 'u', 't', 0x0141u, 0};
    reset_sync_mock();
    W2A_EXPECT(CreateMutexW((void*)0, 0, kBadW) == (HANDLE)0);
    W2A_EXPECT(CreateEventW((void*)0, 0, 0, kBadW) == (HANDLE)0);
    W2A_EXPECT(CreateSemaphoreW((void*)0, 0, 1, kBadW) == (HANDLE)0);
    W2A_EXPECT(g_named_calls == 0 && g_unnamed_mutex_calls == 0 && g_unnamed_event_calls == 0 &&
               g_unnamed_sem_calls == 0);
}

/* The usual "am I the first instance" check: 183 for a name that was there, 0
 * for a new object, whatever the last error was before. */
static void test_create_reports_existing_object(void)
{
    static const WCHAR_t kWName[] = {'O', 'n', 'e', 0};
    for (int exists = 0; exists <= 1; ++exists)
    {
        const DWORD want = exists ? 183u /* ERROR_ALREADY_EXISTS */ : 0u;
        for (int which = 0; which < 6; ++which)
        {
            reset_sync_mock();
            g_named_exists = exists;
            g_w2a_last_error = exists ? 0u : 183u;
            HANDLE h = (HANDLE)0;
            if (which == 0)
                h = CreateMutexA((void*)0, 0, "One");
            else if (which == 1)
                h = CreateMutexW((void*)0, 0, kWName);
            else if (which == 2)
                h = CreateEventA((void*)0, 0, 0, "One");
            else if (which == 3)
                h = CreateEventW((void*)0, 0, 0, kWName);
            else if (which == 4)
                h = CreateSemaphoreA((void*)0, 0, 1, "One");
            else
                h = CreateSemaphoreW((void*)0, 0, 1, kWName);
            W2A_EXPECT(h == (HANDLE)0x1201 && g_w2a_last_error == want);
        }
    }

    /* An unnamed create clears it as well. */
    reset_sync_mock();
    g_w2a_last_error = 183u;
    W2A_EXPECT(CreateMutexA((void*)0, 0, (const char*)0) != (HANDLE)0 && g_w2a_last_error == 0u);
    g_w2a_last_error = 183u;
    W2A_EXPECT(CreateEventW((void*)0, 0, 0, (const WCHAR_t*)0) != (HANDLE)0 && g_w2a_last_error == 0u);
    g_w2a_last_error = 183u;
    W2A_EXPECT(CreateSemaphoreA((void*)0, 0, 1, (const char*)0) != (HANDLE)0 && g_w2a_last_error == 0u);
}

/* A process handle is (generation << 12) | (0x700 + slot). Waiting on one must
 * reach the kernel; NULL is not a handle. Both used to report WAIT_OBJECT_0. */
static void test_wait_on_process_handle(void)
{
    g_wait_multi_calls = 0;
    g_wait_multi_result = 0x102; /* child still running */
    W2A_EXPECT(WaitForSingleObject((HANDLE)0x1700ULL, 50u) == 0x102u);
    W2A_EXPECT(g_wait_multi_calls == 1);
    W2A_EXPECT(g_wait_multi_handle == 0x1700ULL);
    W2A_EXPECT(g_wait_multi_timeout == 50u);

    g_wait_multi_result = 0; /* child exited */
    W2A_EXPECT(WaitForSingleObject((HANDLE)0x271FULL, 0xFFFFFFFFu) == 0u);
    W2A_EXPECT(g_wait_multi_calls == 2);

    /* The last row of the foreign-thread band waits too. */
    W2A_EXPECT(WaitForSingleObject((HANDLE)0x81FULL, 0xFFFFFFFFu) == 0u);
    W2A_EXPECT(g_wait_multi_calls == 3);
    W2A_EXPECT(g_wait_multi_handle == 0x81FULL);

    g_wait_multi_result = -1; /* closed handle */
    g_w2a_last_error = 0u;
    W2A_EXPECT(WaitForSingleObject((HANDLE)0x1700ULL, 0u) == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 6u /* ERROR_INVALID_HANDLE */);

    g_w2a_last_error = 0u;
    W2A_EXPECT(WaitForSingleObject((HANDLE)0, 0u) == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 6u);
}

/* SYS_WAIT_MULTI fails the whole wait for a closed or stale process handle;
 * WaitForMultipleObjects must say why, like WaitForSingleObject does. */
static void test_wait_multiple_failure_sets_last_error(void)
{
    HANDLE handles[65];
    for (int i = 0; i < 65; ++i)
        handles[i] = (HANDLE)(0x1700ULL + (unsigned long long)i);

    g_wait_multi_result = -1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(kernel32_wait_multiple_objects_ex(2u, handles, 0, 0u, 0) == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 6u /* ERROR_INVALID_HANDLE */);

    g_w2a_last_error = 0u;
    W2A_EXPECT(kernel32_wait_multiple_objects_ex(65u, handles, 0, 0u, 0) == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 87u /* ERROR_INVALID_PARAMETER */);

    /* A satisfied or timed-out wait leaves the last error alone. */
    g_wait_multi_result = 0x102;
    g_w2a_last_error = 0u;
    W2A_EXPECT(kernel32_wait_multiple_objects_ex(2u, handles, 0, 0u, 0) == 0x102u);
    W2A_EXPECT(g_w2a_last_error == 0u);
}

/* CreateProcess(CREATE_SUSPENDED) + ResumeThread: the primary-thread handle
 * (foreign band 0x800) must actually be resumed, or the child never runs and a
 * wait on its process handle never returns. */
static void test_resume_spawned_thread(void)
{
    g_resume_calls = 0;
    g_resume_result = 1;
    W2A_EXPECT(ResumeThread((HANDLE)0x801ULL) == 1u);
    W2A_EXPECT(g_resume_calls == 1);
    W2A_EXPECT(g_resume_handle == 0x801ULL);

    g_resume_result = -1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(ResumeThread((HANDLE)0x801ULL) == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 5u /* ERROR_ACCESS_DENIED */);
}

int main(void)
{
    setvbuf(stdout, (char*)0, _IONBF, 0);
    test_wait_on_process_handle();
    test_wait_multiple_failure_sets_last_error();
    test_resume_spawned_thread();
    test_named_denied_never_falls_back_to_unnamed();
    test_no_local_named_cache_and_strict_wide_names();
    test_create_reports_existing_object();
    return w2a_finish("dp_win32_kernel32_sync");
}
