/*
 * sync_smoke — exercises the Win32 synchronization primitives V8 /
 * Chrome thread pools depend on, end-to-end across real threads:
 *
 *   A. CRITICAL_SECTION + CONDITION_VARIABLE producer/consumer
 *      (SleepConditionVariableCS / WakeConditionVariable).
 *   B. WaitOnAddress / WakeByAddressSingle handshake — the kernel
 *      SYS_WAIT_ON_ADDRESS / SYS_WAKE_BY_ADDRESS futex.
 *   C. InitOnceBeginInitialize / InitOnceComplete two-call form.
 *   D. SRWLOCK concurrent shared readers + TryAcquireSRWLock*.
 *   E. SRWLOCK exclusive mutual exclusion across contending writers.
 *   F. SleepConditionVariableSRW with CONDITION_VARIABLE_LOCKMODE_SHARED.
 *   G. A named event ends with its last handle; the name then makes a new one.
 *
 * All built on the kernel address-keyed wait. Exit 0 = full PASS.
 */
#define _WIN32_WINNT 0x0A00 /* Win10: WaitOnAddress + condition vars */
#include "smoke_common.h"

/* ---- A. CONDITION_VARIABLE + CRITICAL_SECTION ---- */
static CRITICAL_SECTION g_cs;
static CONDITION_VARIABLE g_cv;
static volatile int g_ready;
static volatile int g_consumed;

static DWORD WINAPI consumer(LPVOID arg)
{
    (void)arg;
    EnterCriticalSection(&g_cs);
    while (!g_ready)
        SleepConditionVariableCS(&g_cv, &g_cs, INFINITE);
    g_consumed = 1;
    LeaveCriticalSection(&g_cs);
    return 0;
}

static int test_condvar(void)
{
    InitializeCriticalSection(&g_cs);
    InitializeConditionVariable(&g_cv);
    g_ready = 0;
    g_consumed = 0;
    HANDLE t = CreateThread(0, 0, consumer, 0, 0, 0);
    if (t == 0)
    {
        SmokeFail("[sync_smoke] condvar: FAIL (CreateThread)\r\n");
        return 1;
    }
    Sleep(50); /* let the consumer reach the wait */
    EnterCriticalSection(&g_cs);
    g_ready = 1;
    LeaveCriticalSection(&g_cs);
    WakeConditionVariable(&g_cv);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    if (g_consumed == 1)
    {
        SmokeOut("[sync_smoke] condvar: PASS\r\n");
        return 0;
    }
    SmokeFail("[sync_smoke] condvar: FAIL (not consumed)\r\n");
    return 1;
}

/* ---- B. WaitOnAddress / WakeByAddressSingle ---- */
static volatile LONG g_word;
static volatile int g_waiter_done;

static DWORD WINAPI waiter(LPVOID arg)
{
    (void)arg;
    LONG zero = 0;
    while (g_word == 0)
        WaitOnAddress((volatile void*)&g_word, &zero, sizeof(LONG), INFINITE);
    g_waiter_done = 1;
    return 0;
}

static int test_waitonaddr(void)
{
    g_word = 0;
    g_waiter_done = 0;
    HANDLE t = CreateThread(0, 0, waiter, 0, 0, 0);
    if (t == 0)
    {
        SmokeFail("[sync_smoke] waitonaddr: FAIL (CreateThread)\r\n");
        return 1;
    }
    Sleep(50);
    InterlockedExchange(&g_word, 1);
    WakeByAddressSingle((PVOID)&g_word);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    if (g_waiter_done == 1 && g_word == 1)
    {
        SmokeOut("[sync_smoke] waitonaddr: PASS\r\n");
        return 0;
    }
    SmokeFail("[sync_smoke] waitonaddr: FAIL\r\n");
    return 1;
}

/* ---- C. InitOnceBeginInitialize / InitOnceComplete ---- */
static int test_initonce(void)
{
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    BOOL pending = FALSE;
    void* ctx = (void*)0;
    if (!InitOnceBeginInitialize(&once, 0, &pending, &ctx) || !pending)
    {
        SmokeFail("[sync_smoke] initonce: FAIL (first begin)\r\n");
        return 1;
    }
    if (!InitOnceComplete(&once, 0, (void*)0))
    {
        SmokeFail("[sync_smoke] initonce: FAIL (complete)\r\n");
        return 1;
    }
    pending = TRUE;
    if (!InitOnceBeginInitialize(&once, 0, &pending, &ctx) || pending)
    {
        SmokeFail("[sync_smoke] initonce: FAIL (second begin should not be pending)\r\n");
        return 1;
    }
    SmokeOut("[sync_smoke] initonce: PASS\r\n");
    return 0;
}

/* ---- D. SRWLOCK concurrent shared readers ---- */
static SRWLOCK g_srw_shared;
static volatile LONG g_srw_readers_entered;
static volatile LONG g_srw_readers_verified;
static volatile LONG g_srw_shared_fail;

static int wait_for_long_ge(volatile LONG* var, LONG target, ULONGLONG timeout_ms)
{
    ULONGLONG start = GetTickCount64();
    while (InterlockedCompareExchange(var, 0, 0) < target)
    {
        if (GetTickCount64() - start >= timeout_ms)
            return 0;
        Sleep(1);
    }
    return 1;
}

static DWORD WINAPI srw_shared_reader(LPVOID arg)
{
    (void)arg;
    AcquireSRWLockShared(&g_srw_shared);
    InterlockedIncrement(&g_srw_readers_entered);

    /* Both readers must be inside the shared lock simultaneously. */
    if (!wait_for_long_ge(&g_srw_readers_entered, 2, 5000))
        InterlockedExchange(&g_srw_shared_fail, 1);

    /* Exclusive try-acquire must fail while readers hold the lock;
     * a concurrent shared try-acquire must succeed. */
    if (TryAcquireSRWLockExclusive(&g_srw_shared))
    {
        ReleaseSRWLockExclusive(&g_srw_shared);
        InterlockedExchange(&g_srw_shared_fail, 1);
    }
    if (TryAcquireSRWLockShared(&g_srw_shared))
        ReleaseSRWLockShared(&g_srw_shared);
    else
        InterlockedExchange(&g_srw_shared_fail, 1);

    InterlockedIncrement(&g_srw_readers_verified);
    if (!wait_for_long_ge(&g_srw_readers_verified, 2, 5000))
        InterlockedExchange(&g_srw_shared_fail, 1);

    ReleaseSRWLockShared(&g_srw_shared);
    return 0;
}

static int test_srw_shared(void)
{
    InitializeSRWLock(&g_srw_shared);
    g_srw_readers_entered = 0;
    g_srw_readers_verified = 0;
    g_srw_shared_fail = 0;

    HANDLE t1 = CreateThread(0, 0, srw_shared_reader, 0, 0, 0);
    HANDLE t2 = CreateThread(0, 0, srw_shared_reader, 0, 0, 0);
    if (t1 == 0 || t2 == 0)
    {
        if (t1)
        {
            WaitForSingleObject(t1, INFINITE);
            CloseHandle(t1);
        }
        if (t2)
        {
            WaitForSingleObject(t2, INFINITE);
            CloseHandle(t2);
        }
        SmokeFail("[sync_smoke] srw_shared: FAIL (CreateThread)\r\n");
        return 1;
    }

    WaitForSingleObject(t1, INFINITE);
    WaitForSingleObject(t2, INFINITE);
    CloseHandle(t1);
    CloseHandle(t2);

    /* After both readers release, exclusive acquire must succeed cleanly. */
    if (!TryAcquireSRWLockExclusive(&g_srw_shared))
    {
        SmokeFail("[sync_smoke] srw_shared: FAIL (lock still held after release)\r\n");
        return 1;
    }
    ReleaseSRWLockExclusive(&g_srw_shared);

    if (g_srw_shared_fail == 0 && g_srw_readers_verified == 2)
    {
        SmokeOut("[sync_smoke] srw_shared: PASS\r\n");
        return 0;
    }
    SmokeFail("[sync_smoke] srw_shared: FAIL (readers did not overlap)\r\n");
    return 1;
}

/* ---- E. SRWLOCK exclusive mutual exclusion ---- */
static SRWLOCK g_srw_excl;
static volatile LONG g_srw_writers_active;
static volatile LONG g_srw_excl_violation;
static int g_srw_excl_counter;

static DWORD WINAPI srw_excl_writer(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 64; ++i)
    {
        AcquireSRWLockExclusive(&g_srw_excl);
        if (InterlockedIncrement(&g_srw_writers_active) != 1)
            InterlockedExchange(&g_srw_excl_violation, 1);
        int v = g_srw_excl_counter;
        if ((i & 7) == 0)
            SwitchToThread();
        g_srw_excl_counter = v + 1;
        InterlockedDecrement(&g_srw_writers_active);
        ReleaseSRWLockExclusive(&g_srw_excl);
    }
    return 0;
}

static int test_srw_exclusive(void)
{
    InitializeSRWLock(&g_srw_excl);
    g_srw_writers_active = 0;
    g_srw_excl_violation = 0;
    g_srw_excl_counter = 0;

    if (!TryAcquireSRWLockExclusive(&g_srw_excl))
    {
        SmokeFail("[sync_smoke] srw_exclusive: FAIL (initial try)\r\n");
        return 1;
    }
    if (TryAcquireSRWLockExclusive(&g_srw_excl) || TryAcquireSRWLockShared(&g_srw_excl))
    {
        ReleaseSRWLockExclusive(&g_srw_excl);
        SmokeFail("[sync_smoke] srw_exclusive: FAIL (contended try succeeded)\r\n");
        return 1;
    }
    ReleaseSRWLockExclusive(&g_srw_excl);

    HANDLE t1 = CreateThread(0, 0, srw_excl_writer, 0, 0, 0);
    HANDLE t2 = CreateThread(0, 0, srw_excl_writer, 0, 0, 0);
    if (t1 == 0 || t2 == 0)
    {
        if (t1)
        {
            WaitForSingleObject(t1, INFINITE);
            CloseHandle(t1);
        }
        if (t2)
        {
            WaitForSingleObject(t2, INFINITE);
            CloseHandle(t2);
        }
        SmokeFail("[sync_smoke] srw_exclusive: FAIL (CreateThread)\r\n");
        return 1;
    }

    WaitForSingleObject(t1, INFINITE);
    WaitForSingleObject(t2, INFINITE);
    CloseHandle(t1);
    CloseHandle(t2);

    if (g_srw_excl_violation == 0 && g_srw_excl_counter == 128)
    {
        SmokeOut("[sync_smoke] srw_exclusive: PASS\r\n");
        return 0;
    }
    SmokeFail("[sync_smoke] srw_exclusive: FAIL (exclusion violated)\r\n");
    return 1;
}

/* ---- F. SleepConditionVariableSRW in shared mode ---- */
static SRWLOCK g_srw_cv_lock;
static CONDITION_VARIABLE g_srw_cv;
static volatile int g_srw_cv_go;
static volatile LONG g_srw_cv_waiters;
static volatile LONG g_srw_cv_woken;
static volatile LONG g_srw_cv_verified;
static volatile LONG g_srw_cv_fail;

static DWORD WINAPI srw_cv_shared_waiter(LPVOID arg)
{
    (void)arg;
    AcquireSRWLockShared(&g_srw_cv_lock);
    InterlockedIncrement(&g_srw_cv_waiters);
    while (!g_srw_cv_go)
    {
        if (!SleepConditionVariableSRW(&g_srw_cv, &g_srw_cv_lock, INFINITE, CONDITION_VARIABLE_LOCKMODE_SHARED))
        {
            InterlockedExchange(&g_srw_cv_fail, 1);
            break;
        }
    }

    /* After waking in shared mode, both readers must overlap under the lock. */
    InterlockedIncrement(&g_srw_cv_woken);
    if (!wait_for_long_ge(&g_srw_cv_woken, 2, 5000))
        InterlockedExchange(&g_srw_cv_fail, 1);

    if (TryAcquireSRWLockExclusive(&g_srw_cv_lock))
    {
        ReleaseSRWLockExclusive(&g_srw_cv_lock);
        InterlockedExchange(&g_srw_cv_fail, 1);
    }

    InterlockedIncrement(&g_srw_cv_verified);
    if (!wait_for_long_ge(&g_srw_cv_verified, 2, 5000))
        InterlockedExchange(&g_srw_cv_fail, 1);

    ReleaseSRWLockShared(&g_srw_cv_lock);
    return 0;
}

static int test_srw_condvar_shared(void)
{
    InitializeSRWLock(&g_srw_cv_lock);
    InitializeConditionVariable(&g_srw_cv);
    g_srw_cv_go = 0;
    g_srw_cv_waiters = 0;
    g_srw_cv_woken = 0;
    g_srw_cv_verified = 0;
    g_srw_cv_fail = 0;

    HANDLE t1 = CreateThread(0, 0, srw_cv_shared_waiter, 0, 0, 0);
    HANDLE t2 = CreateThread(0, 0, srw_cv_shared_waiter, 0, 0, 0);
    if (t1 == 0 || t2 == 0)
    {
        if (t1)
        {
            WaitForSingleObject(t1, INFINITE);
            CloseHandle(t1);
        }
        if (t2)
        {
            WaitForSingleObject(t2, INFINITE);
            CloseHandle(t2);
        }
        SmokeFail("[sync_smoke] srw_condvar_shared: FAIL (CreateThread)\r\n");
        return 1;
    }

    /* Wait until both readers hold the shared lock; AcquireSRWLockExclusive
     * then naturally blocks until both have released inside SleepConditionVariableSRW. */
    if (!wait_for_long_ge(&g_srw_cv_waiters, 2, 5000))
        InterlockedExchange(&g_srw_cv_fail, 1);

    AcquireSRWLockExclusive(&g_srw_cv_lock);
    g_srw_cv_go = 1;
    ReleaseSRWLockExclusive(&g_srw_cv_lock);
    WakeAllConditionVariable(&g_srw_cv);

    WaitForSingleObject(t1, INFINITE);
    WaitForSingleObject(t2, INFINITE);
    CloseHandle(t1);
    CloseHandle(t2);

    if (g_srw_cv_fail == 0 && g_srw_cv_verified == 2)
    {
        SmokeOut("[sync_smoke] srw_condvar_shared: PASS\r\n");
        return 0;
    }
    SmokeFail("[sync_smoke] srw_condvar_shared: FAIL\r\n");
    return 1;
}

/* ---- G. Named object lifetime ---- */
static int test_named_lifetime(void)
{
    static const WCHAR name[] = L"sync_smoke_ready";
    HANDLE first = CreateEventW(NULL, TRUE, TRUE, name);
    HANDLE second = OpenEventW(SYNCHRONIZE, FALSE, name);
    int ok = first != NULL && second != NULL;
    if (first)
        CloseHandle(first);
    /* One handle is left: still the same, signaled event. */
    ok = ok && WaitForSingleObject(second, 0) == WAIT_OBJECT_0;
    if (second)
        CloseHandle(second);
    ok = ok && OpenEventW(SYNCHRONIZE, FALSE, name) == NULL;
    HANDLE fresh = CreateEventW(NULL, TRUE, FALSE, name);
    ok = ok && fresh != NULL && WaitForSingleObject(fresh, 0) == WAIT_TIMEOUT;
    if (fresh)
        CloseHandle(fresh);
    return SmokeExpect(ok, "[sync_smoke] named_lifetime: PASS\r\n", "[sync_smoke] named_lifetime: FAIL\r\n") ? 0 : 1;
}

/* ---- H. A create reports an object that was already there ---- */
typedef struct
{
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} SmokeUnicodeString;
typedef struct
{
    ULONG Length;
    HANDLE RootDirectory;
    SmokeUnicodeString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} SmokeObjectAttributes;
typedef LONG(NTAPI* NtCreateMutantFn)(HANDLE*, ULONG, SmokeObjectAttributes*, BOOLEAN);

static int test_first_instance(void)
{
    static WCHAR name[] = L"sync_smoke_first";
    static WCHAR path[] = L"\\Sessions\\1\\BaseNamedObjects\\sync_smoke_first";
    SetLastError(ERROR_ALREADY_EXISTS);
    HANDLE first = CreateMutexW(NULL, FALSE, name);
    int ok = first != NULL && GetLastError() == 0;
    HANDLE second = CreateMutexW(NULL, FALSE, name);
    ok = ok && second != NULL && GetLastError() == ERROR_ALREADY_EXISTS;

    /* ntdll creates in the same table. */
    SmokeUnicodeString text = {sizeof(name) - sizeof(WCHAR), sizeof(name), name};
    SmokeObjectAttributes attributes = {sizeof(attributes), NULL, &text, 0x80 /* OBJ_OPENIF */, NULL, NULL};
    HANDLE third = NULL;
    const NtCreateMutantFn create =
        (NtCreateMutantFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreateMutant");
    ok = ok && create != NULL && create(&third, 0x1F0001, &attributes, FALSE) == 0x40000000 && third != NULL;
    /* So does the absolute path that native programs pass. */
    SmokeUnicodeString path_text = {sizeof(path) - sizeof(WCHAR), sizeof(path), path};
    HANDLE fourth = NULL;
    attributes.ObjectName = &path_text;
    ok = ok && create(&fourth, 0x1F0001, &attributes, FALSE) == 0x40000000 && fourth != NULL && CloseHandle(fourth);
    attributes.Attributes = 0;
    ok = ok && (ULONG)create(&third, 0x1F0001, &attributes, FALSE) == 0xC0000035u;

    /* All three are one lock: owned through the first, not free for another
     * thread. The same thread may enter it again through the second. */
    ok = ok && WaitForSingleObject(first, 0) == WAIT_OBJECT_0 && WaitForSingleObject(second, 0) == WAIT_OBJECT_0;
    ok = ok && ReleaseMutex(second) && ReleaseMutex(first) && !ReleaseMutex(third);
    if (first)
        CloseHandle(first);
    if (second)
        CloseHandle(second);
    if (third)
        CloseHandle(third);
    return SmokeExpect(ok, "[sync_smoke] first_instance: PASS\r\n", "[sync_smoke] first_instance: FAIL\r\n") ? 0 : 1;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[sync_smoke] starting\r\n");
    int fail = 0;
    fail |= test_condvar();
    fail |= test_waitonaddr();
    fail |= test_initonce();
    fail |= test_srw_shared();
    fail |= test_srw_exclusive();
    fail |= test_srw_condvar_shared();
    fail |= test_named_lifetime();
    fail |= test_first_instance();
    SmokeExpect(!(fail), "[sync_smoke] RESULT PASS\r\n", "[sync_smoke] RESULT FAIL\r\n");
    SmokeOut("[sync_smoke] done\r\n");
    SmokeExit();
}
