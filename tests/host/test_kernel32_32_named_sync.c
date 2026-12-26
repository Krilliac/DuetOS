/* PE32 named mutexes, events and semaphores (kernel32_32_sync.c).
 *
 * The kernel owns the names. When it refuses one, the call must fail: an
 * unnamed object in its place is a private lock that two programs both
 * believe they share. Every Open and every Create gets its own handle, so
 * closing one does not close the other. */
#include "w2a_c_check.h"

/* The TU's own header brings in i386 trampolines; supply the pieces. */
#define DUETOS_KERNEL32_32_INTERNAL_H 1
#define DUETOS_K32_32_HOST_TEST 1
#define WIN32_NORETURN __attribute__((noreturn))

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

static int g_deny_named = 0;
static int g_named_exists = 0;
static int g_named_calls = 0;
static int g_unnamed_calls = 0;
static int g_wait_multi_calls = 0;
static unsigned g_next_handle = 0x1201u;
static unsigned long long g_thread_stack_arg = 0;
static unsigned long long g_thread_id_handle = 0;
static int g_thread_create_result = 0x403;
static int g_thread_id_result = 77;
static int g_resume_result = 1;

static void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}

static int fake_syscall(unsigned nr)
{
    if (nr == 185u /* SYS_NAMED_KOBJ_OPEN_OR_CREATE */)
    {
        ++g_named_calls;
        return g_deny_named ? -1 : (int)(g_next_handle += 0x1000u);
    }
    if (nr == 25u /* SYS_MUTEX_CREATE */ || nr == 30u /* SYS_EVENT_CREATE */ || nr == 51u /* SYS_SEM_CREATE */)
    {
        ++g_unnamed_calls;
        return (int)(g_next_handle += 0x1000u);
    }
    return 0;
}

/* Type flag 0x100 asks the kernel to mark a handle to an object that was
 * already there with bit 31. */
static int fake_named(unsigned nr, unsigned long long type)
{
    const int rv = fake_syscall(nr);
    return nr == 185u && rv > 0 && g_named_exists && (type & 0x100u) != 0u ? (int)((unsigned)rv | 0x80000000u) : rv;
}

static int duet_syscall0(unsigned nr)
{
    return fake_syscall(nr);
}
static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    (void)a1;
    if (nr == 136u /* SYS_THREAD_RESUME */)
        return g_resume_result;
    return fake_syscall(nr);
}
static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    if (nr == 240u /* SYS_WIN32_EXT_OP */ && a1 == 22u /* kWin32ExtThreadIdOfHandle */)
    {
        g_thread_id_handle = a2;
        return g_thread_id_result;
    }
    return fake_syscall(nr);
}
static __attribute__((unused)) int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2,
                                                 unsigned long long a3)
{
    (void)a1;
    (void)a2;
    if (nr == 45u /* SYS_THREAD_CREATE */)
    {
        g_thread_stack_arg = a3;
        return g_thread_create_result;
    }
    return fake_syscall(nr);
}
static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    (void)a1;
    (void)a2;
    (void)a3;
    (void)a4;
    g_wait_multi_calls += nr == 48u; /* SYS_WAIT_MULTI */
    return fake_syscall(nr);
}
static int duet_syscall5(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;
    return fake_named(nr, a1);
}
static int duet_syscall6(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5, unsigned long long a6)
{
    (void)a2;
    (void)a3;
    (void)a4;
    (void)a5;
    (void)a6;
    return fake_named(nr, a1);
}

DWORD GetTickCount(void)
{
    return 1u;
}

/* kernel32_32_startup.c: ExitThread runs the thread's FLS callbacks first. */
void k32_32_fls_thread_exit(void) {}

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/kernel32_32/kernel32_32_sync.c"
#undef __stdcall
#undef __declspec

static const wchar_t16 kName[] = {'A', 'p', 'p', 0};

static void test_refused_name_is_no_private_object(void)
{
    g_deny_named = 1;
    g_unnamed_calls = 0;
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateMutexA((void*)0, 1, "App") == (HANDLE)0 && g_w2a_last_error == 5u);
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateEventA((void*)0, 1, 0, "App") == (HANDLE)0 && g_w2a_last_error == 5u);
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateSemaphoreA((void*)0, 1, 2, "App") == (HANDLE)0 && g_w2a_last_error == 5u);
    W2A_EXPECT(g_unnamed_calls == 0);
    g_w2a_last_error = 0u;
    W2A_EXPECT(OpenMutexW(0u, 0, kName) == (HANDLE)0 && g_w2a_last_error == 2u);
    g_deny_named = 0;

    /* Without a name nothing changes. */
    W2A_EXPECT(CreateMutexA((void*)0, 0, (const char*)0) != (HANDLE)0);
    W2A_EXPECT(CreateEventA((void*)0, 0, 0, "") != (HANDLE)0);
    W2A_EXPECT(g_unnamed_calls == 2);
}

static void test_every_open_asks_the_kernel(void)
{
    g_named_calls = 0;
    HANDLE created = CreateMutexA((void*)0, 0, "Shared");
    static const wchar_t16 shared[] = {'S', 'h', 'a', 'r', 'e', 'd', 0};
    HANDLE opened = OpenMutexW(0u, 0, shared);
    W2A_EXPECT(created != (HANDLE)0 && opened != (HANDLE)0);
    W2A_EXPECT(created != opened);
    W2A_EXPECT(g_named_calls == 2);

    HANDLE sem = CreateSemaphoreA((void*)0, 0, 1, "SharedSem");
    static const wchar_t16 shared_sem[] = {'S', 'h', 'a', 'r', 'e', 'd', 'S', 'e', 'm', 0};
    W2A_EXPECT(OpenSemaphoreW(0u, 0, shared_sem) != sem);
}

/* A name the kernel cannot hold is refused, not cut: two long names with the
 * same start would otherwise be one object. */
static void test_wide_names_are_not_cut_or_masked(void)
{
    wchar_t16 name[80];
    for (int i = 0; i < 79; ++i)
        name[i] = 'n';
    name[79] = 0;
    g_named_calls = 0;
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateMutexW((void*)0, 0, name) == (HANDLE)0 && g_w2a_last_error == 206u);
    name[0] = 0x0141; /* masks to 'A' */
    name[1] = 0;
    W2A_EXPECT(CreateEventW((void*)0, 0, 0, name) == (HANDLE)0 && g_w2a_last_error == 123u);
    W2A_EXPECT(g_named_calls == 0);
}

/* "Am I the first instance": 183 for a name that was there, else 0. */
static void test_create_reports_existing_object(void)
{
    for (int exists = 0; exists <= 1; ++exists)
    {
        const unsigned want = exists ? 183u /* ERROR_ALREADY_EXISTS */ : 0u;
        g_named_exists = exists;
        g_w2a_last_error = 77u;
        HANDLE h = CreateMutexW((void*)0, 0, kName);
        W2A_EXPECT(h == (HANDLE)(unsigned long)g_next_handle && g_w2a_last_error == want);
        g_w2a_last_error = 77u;
        h = CreateEventA((void*)0, 0, 0, "App");
        W2A_EXPECT(h == (HANDLE)(unsigned long)g_next_handle && g_w2a_last_error == want);
        g_w2a_last_error = 77u;
        h = CreateSemaphoreA((void*)0, 0, 1, "App");
        W2A_EXPECT(h == (HANDLE)(unsigned long)g_next_handle && g_w2a_last_error == want);
    }
    g_named_exists = 0;
    g_w2a_last_error = 183u;
    W2A_EXPECT(CreateMutexA((void*)0, 0, (const char*)0) != (HANDLE)0 && g_w2a_last_error == 0u);
}

/* Every row of the process and foreign-thread tables waits in the kernel; the
 * value after each band does not. */
static void test_wait_covers_whole_handle_bands(void)
{
    static const unsigned waited[] = {0x1700u, 0x1708u, 0x171Fu, 0x800u, 0x808u, 0x81Fu};
    static const unsigned other[] = {0x700u, 0x1720u, 0x820u};
    for (unsigned i = 0; i < sizeof(waited) / sizeof(waited[0]); ++i)
    {
        g_wait_multi_calls = 0;
        W2A_EXPECT(WaitForSingleObject((HANDLE)(unsigned long)waited[i], 0u) == 0u);
        W2A_EXPECT(g_wait_multi_calls == 1);
    }
    g_wait_multi_calls = 0;
    for (unsigned i = 0; i < sizeof(other) / sizeof(other[0]); ++i)
        (void)WaitForSingleObject((HANDLE)(unsigned long)other[i], 0u);
    W2A_EXPECT(g_wait_multi_calls == 0);
}

static DWORD thread_body(void* arg)
{
    (void)arg;
    return 0u;
}

/* lpThreadId is the identifier that the thread itself sees, not the handle, and
 * CREATE_SUSPENDED reaches the kernel as bit 31 of the stack size. */
static void test_create_thread_id_and_suspended(void)
{
    DWORD tid = 1u;
    W2A_EXPECT(CreateThread((void*)0, 0u, thread_body, (void*)0, 0u, &tid) == (HANDLE)0x403);
    W2A_EXPECT(tid == 77u && g_thread_id_handle == 0x403u && g_thread_stack_arg == 0u);

    W2A_EXPECT(CreateThread((void*)0, 0x20000u, thread_body, (void*)0, 4u /* CREATE_SUSPENDED */, &tid) != (HANDLE)0);
    W2A_EXPECT(g_thread_stack_arg == 0x80020000u);

    /* A huge stack size is only a size. */
    W2A_EXPECT(CreateThread((void*)0, 0xFFFFFFFFu, thread_body, (void*)0, 0u, (DWORD*)0) != (HANDLE)0);
    W2A_EXPECT(g_thread_stack_arg == 0x400000u);

    g_thread_create_result = -1;
    W2A_EXPECT(CreateThread((void*)0, 0u, thread_body, (void*)0, 0u, &tid) == (HANDLE)0 && tid == 0u);
    g_thread_create_result = 0x403;

    W2A_EXPECT(ResumeThread((HANDLE)0x403) == 1u);
    g_resume_result = -1;
    W2A_EXPECT(ResumeThread((HANDLE)0x403) == 0u); /* has ended */
    W2A_EXPECT(ResumeThread((HANDLE)0x801) == 0xFFFFFFFFu && g_w2a_last_error == 5u /* ERROR_ACCESS_DENIED */);
    g_thread_id_result = 0;
    W2A_EXPECT(ResumeThread((HANDLE)0x55) == 0xFFFFFFFFu && g_w2a_last_error == 6u /* ERROR_INVALID_HANDLE */);
    g_thread_id_result = 77;
    g_resume_result = 1;
}

int main(void)
{
    test_create_thread_id_and_suspended();
    test_refused_name_is_no_private_object();
    test_every_open_asks_the_kernel();
    test_wide_names_are_not_cut_or_masked();
    test_create_reports_existing_object();
    test_wait_covers_whole_handle_bands();
    return w2a_finish("kernel32_32_named_sync");
}
