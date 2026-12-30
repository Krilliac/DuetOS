/*
 * wait_tests.h - WaitForMultipleObjects contract, end to end.
 *
 * Shared by wait_smoke.c (x86_64) and ../pe32_wait/pe32_wait.c (i386),
 * because both kernel32 DLLs route the call to the same SYS_WAIT_MULTI.
 * The including file defines WAIT_TAG, the prefix of its result lines.
 * Waits are bounded wherever a broken kernel could otherwise hang the
 * boot, so a defect prints a FAIL line.
 *
 * Covers: wait-any index, CPU used while parked, one auto-reset signal
 * waking one waiter, semaphore / mutex consumption, abandoned mutexes,
 * wait-all as one transaction, duplicate and bad handles, thread and
 * process handles, a handle closed during the wait, and APC delivery.
 */
#ifndef DUETOS_WAIT_TESTS_H
#define DUETOS_WAIT_TESTS_H

#include "smoke_common.h"

#define CHECK(cond, name) SmokeExpect(cond, WAIT_TAG name " = PASS\r\n", WAIT_TAG name " = FAIL\r\n")
#define WAIT_FAIL 0xFFFFFFFFu

static HANDLE NewEvent(BOOL manual)
{
    return CreateEventW(0, manual, FALSE, 0);
}

typedef struct DelayedSet
{
    DWORD delay_ms;
    HANDLE event;
} DelayedSet;

static DWORD WINAPI SetAfterDelay(LPVOID arg)
{
    DelayedSet* d = (DelayedSet*)arg;
    Sleep(d->delay_ms);
    SetEvent(d->event);
    return 0;
}

static void Join(HANDLE t)
{
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}

static void TestAnyIndex(void)
{
    HANDLE h[2];
    DelayedSet d;
    h[0] = NewEvent(FALSE);
    h[1] = NewEvent(FALSE);
    d.delay_ms = 100;
    d.event = h[1];
    HANDLE t = CreateThread(0, 0, SetAfterDelay, &d, 0, 0);
    const DWORD rc = WaitForMultipleObjects(2, h, FALSE, 4000);
    Join(t);
    CHECK(rc == WAIT_OBJECT_0 + 1, "any-second-handle");
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}

#ifdef _WIN64
__declspec(dllimport) LONG WINAPI NtQueryInformationProcess(HANDLE, int, PVOID, ULONG, PULONG);

/* CPU time of this process in ms (ProcessTimes: create, exit, kernel, user). */
static ULONGLONG ProcessCpuMs(void)
{
    LONGLONG times[4];
    ULONG got = 0;
    times[2] = 0;
    times[3] = 0;
    if (NtQueryInformationProcess(GetCurrentProcess(), 4, times, sizeof(times), &got) != 0)
        return ~0ULL;
    return (ULONGLONG)(times[2] + times[3]) / 10000ULL;
}

/* "name=<ms>" for a failed CPU check: a busy wait uses all the time that
 * passes, a slow machine only a small part of it. */
static void PrintMs(const char* name, ULONGLONG ms)
{
    char line[80];
    char digits[21];
    int i = 20;
    DWORD len = SmokeAppend(line, 0, sizeof(line), WAIT_TAG);
    len = SmokeAppend(line, len, sizeof(line), name);
    digits[20] = '\0';
    do
        digits[--i] = (char)('0' + (int)(ms % 10));
    while ((ms /= 10) != 0);
    len = SmokeAppend(line, len, sizeof(line), digits + i);
    SmokeAppend(line, len, sizeof(line), "\r\n");
    SmokeOut(line);
}

static void TestInfiniteCpu(void)
{
    HANDLE h[2];
    DelayedSet d;
    h[0] = NewEvent(FALSE);
    h[1] = NewEvent(FALSE);
    d.delay_ms = 2000;
    d.event = h[1];
    HANDLE t = CreateThread(0, 0, SetAfterDelay, &d, 0, 0);
    const ULONGLONG started = GetTickCount64();
    const ULONGLONG before = ProcessCpuMs();
    const DWORD rc = WaitForMultipleObjects(2, h, FALSE, INFINITE);
    const ULONGLONG used = ProcessCpuMs() - before;
    const ULONGLONG passed = GetTickCount64() - started;
    Join(t);
    if (used > 200)
    {
        PrintMs("infinite-wait cpu_ms=", used);
        PrintMs("infinite-wait wall_ms=", passed);
    }
    CHECK(before != ~0ULL && rc == WAIT_OBJECT_0 + 1 && used <= 200, "infinite-wait-uses-no-cpu");
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}

static void TestProcessHandle(void)
{
    HANDLE h[2];
    h[0] = NewEvent(FALSE);
    h[1] = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
    CHECK(h[1] != 0, "open-own-process");
    CHECK(WaitForSingleObject(h[1], 50) == WAIT_TIMEOUT, "live-process-not-signaled");
    CHECK(WaitForMultipleObjects(2, h, FALSE, 50) == WAIT_TIMEOUT, "live-process-in-set");
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}

/* The boot spawns pe32_wait right after this program, so it owns the next
 * process id. It runs for several seconds and then exits by itself. */
static void TestOtherProcessExit(void)
{
    HANDLE h[2];
    h[0] = NewEvent(FALSE);
    h[1] = 0;
    for (int i = 0; i < 1000 && h[1] == 0; ++i)
    {
        h[1] = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId() + 1);
        if (h[1] == 0)
            Sleep(10);
    }
    const DWORD early = WaitForMultipleObjects(2, h, FALSE, 0);
    const DWORD rc = WaitForMultipleObjects(2, h, FALSE, 60000);
    CHECK(h[1] != 0 && early == WAIT_TIMEOUT && rc == WAIT_OBJECT_0 + 1, "process-exit-signals");
    CHECK(WaitForSingleObject(h[1], INFINITE) == WAIT_OBJECT_0, "exited-process-stays-signaled");
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}
#endif

/* ---- one auto-reset signal wakes one waiter ---- */
#define ONE_WAKE_ROUNDS 200
static HANDLE g_one[2]; /* [0] auto-reset token, [1] manual-reset stop */
static volatile LONG g_one_hits;

static DWORD WINAPI OneWakeWorker(LPVOID arg)
{
    (void)arg;
    while (WaitForMultipleObjects(2, g_one, FALSE, 5000) == WAIT_OBJECT_0)
        InterlockedIncrement(&g_one_hits);
    return 0;
}

static void TestAutoResetWakesOne(void)
{
    HANDLE t[3];
    int lost = 0;
    g_one[0] = NewEvent(FALSE);
    g_one[1] = NewEvent(TRUE);
    g_one_hits = 0;
    for (int i = 0; i < 3; ++i)
        t[i] = CreateThread(0, 0, OneWakeWorker, 0, 0, 0);
    for (LONG round = 1; round <= ONE_WAKE_ROUNDS && !lost; ++round)
    {
        SetEvent(g_one[0]);
        const DWORD start = GetTickCount();
        while (g_one_hits < round && !lost)
        {
            Sleep(0);
            lost = GetTickCount() - start > 3000;
        }
    }
    Sleep(100);
    CHECK(!lost && g_one_hits == ONE_WAKE_ROUNDS, "auto-reset-wakes-exactly-one");
    SetEvent(g_one[1]);
    for (int i = 0; i < 3; ++i)
        Join(t[i]);
    CloseHandle(g_one[0]);
    CloseHandle(g_one[1]);
}

static void TestSemaphoreConsumed(void)
{
    HANDLE h[2];
    LONG previous = -1;
    h[0] = NewEvent(FALSE);
    h[1] = CreateSemaphoreW(0, 2, 10, 0);
    const DWORD a = WaitForMultipleObjects(2, h, FALSE, 0);
    const DWORD b = WaitForMultipleObjects(2, h, FALSE, 0);
    const DWORD c = WaitForMultipleObjects(2, h, FALSE, 0);
    ReleaseSemaphore(h[1], 1, &previous);
    CHECK(a == WAIT_OBJECT_0 + 1 && b == WAIT_OBJECT_0 + 1 && c == WAIT_TIMEOUT && previous == 0,
          "semaphore-count-drops");
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}

/* ---- mutexes ---- */
static DWORD WINAPI ProbeMutex(LPVOID arg)
{
    const DWORD rc = WaitForSingleObject((HANDLE)arg, 0);
    if (rc == WAIT_OBJECT_0)
        ReleaseMutex((HANDLE)arg);
    return rc;
}

static DWORD WINAPI AbandonMutex(LPVOID arg)
{
    return WaitForSingleObject((HANDLE)arg, 0);
}

static DWORD RunThread(LPTHREAD_START_ROUTINE fn, HANDLE arg)
{
    DWORD code = 0;
    HANDLE t = CreateThread(0, 0, fn, arg, 0, 0);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return code;
}

static void TestMutex(void)
{
    HANDLE h[2];
    h[0] = NewEvent(FALSE);
    h[1] = CreateMutexW(0, FALSE, 0);
    const DWORD first = WaitForMultipleObjects(2, h, FALSE, 1000);
    const DWORD again = WaitForMultipleObjects(2, h, FALSE, 0); /* recursive */
    const DWORD other = RunThread(ProbeMutex, h[1]);
    const BOOL r1 = ReleaseMutex(h[1]);
    const BOOL r2 = ReleaseMutex(h[1]);
    const BOOL r3 = ReleaseMutex(h[1]);
    CHECK(first == WAIT_OBJECT_0 + 1 && again == WAIT_OBJECT_0 + 1 && other == WAIT_TIMEOUT && r1 && r2 && !r3,
          "mutex-acquired-and-owned");

    const DWORD owned = RunThread(AbandonMutex, h[1]);
    const DWORD ab = WaitForMultipleObjects(2, h, FALSE, 3000);
    ReleaseMutex(h[1]);
    CHECK(owned == WAIT_OBJECT_0 && ab == WAIT_ABANDONED_0 + 1, "mutex-abandoned");
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}

static void TestWaitAll(void)
{
    HANDLE h[3];
    DelayedSet d;
    h[0] = NewEvent(FALSE);
    h[1] = NewEvent(FALSE);
    h[2] = CreateSemaphoreW(0, 1, 1, 0);
    SetEvent(h[0]);
    const DWORD partial = WaitForMultipleObjects(3, h, TRUE, 50);
    const BOOL untouched =
        WaitForSingleObject(h[0], 0) == WAIT_OBJECT_0 && WaitForSingleObject(h[2], 0) == WAIT_OBJECT_0;
    CHECK(partial == WAIT_TIMEOUT && untouched, "all-partial-consumes-nothing");

    SetEvent(h[0]);
    ReleaseSemaphore(h[2], 1, 0);
    d.delay_ms = 100;
    d.event = h[1];
    HANDLE t = CreateThread(0, 0, SetAfterDelay, &d, 0, 0);
    const DWORD full = WaitForMultipleObjects(3, h, TRUE, 4000);
    Join(t);
    const BOOL consumed = WaitForSingleObject(h[0], 0) == WAIT_TIMEOUT &&
                          WaitForSingleObject(h[1], 0) == WAIT_TIMEOUT && WaitForSingleObject(h[2], 0) == WAIT_TIMEOUT;
    CHECK(full == WAIT_OBJECT_0 && consumed, "all-consumes-everything");

    HANDLE dup[2] = {h[0], h[0]};
    SetLastError(0);
    const DWORD rc = WaitForMultipleObjects(2, dup, TRUE, 0);
    CHECK(rc == WAIT_FAIL && GetLastError() == ERROR_INVALID_PARAMETER, "all-duplicate-rejected");
    for (int i = 0; i < 3; ++i)
        CloseHandle(h[i]);
    SetLastError(0);
    const DWORD bad = WaitForMultipleObjects(2, h, FALSE, 0);
    CHECK(bad == WAIT_FAIL && GetLastError() == ERROR_INVALID_HANDLE, "closed-handle-rejected");
}

static void TestThreadHandles(void)
{
    HANDLE h[3];
    DelayedSet d[2];
    HANDLE sink = NewEvent(TRUE);
    h[0] = NewEvent(FALSE);
    for (int i = 0; i < 2; ++i)
    {
        d[i].delay_ms = 50 + 100 * (DWORD)i;
        d[i].event = sink;
        h[i + 1] = CreateThread(0, 0, SetAfterDelay, &d[i], 0, 0);
    }
    const DWORD any = WaitForMultipleObjects(3, h, FALSE, 4000);
    const DWORD all = WaitForMultipleObjects(2, h + 1, TRUE, 4000);
    CHECK((any == WAIT_OBJECT_0 + 1 || any == WAIT_OBJECT_0 + 2) && all == WAIT_OBJECT_0, "thread-exit-signals");
    for (int i = 0; i < 3; ++i)
        CloseHandle(h[i]);
    CloseHandle(sink);
}

/* ---- a handle closed while another thread waits on it ---- */
static HANDLE g_close[2];
static volatile LONG g_close_parked;

static DWORD WINAPI CloseWaiter(LPVOID arg)
{
    (void)arg;
    InterlockedIncrement(&g_close_parked);
    return WaitForMultipleObjects(2, g_close, FALSE, 4000);
}

static void TestCloseDuringWait(void)
{
    DWORD code = 0;
    g_close[0] = NewEvent(FALSE);
    g_close[1] = NewEvent(FALSE);
    g_close_parked = 0;
    HANDLE t = CreateThread(0, 0, CloseWaiter, 0, 0, 0);
    while (g_close_parked == 0)
        Sleep(1);
    Sleep(100);
    CloseHandle(g_close[0]);
    Sleep(50);
    SetEvent(g_close[1]);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    CHECK(code == WAIT_OBJECT_0 + 1, "close-during-wait");
    CloseHandle(t);
    CloseHandle(g_close[1]);
}

/* ---- APC delivery to an alertable wait ---- */
typedef DWORD(WINAPI* WaitMultipleExFn)(DWORD, const HANDLE*, BOOL, DWORD, BOOL);
static HANDLE g_apc_never[2];
static volatile LONG g_apc_parked;
static volatile LONG g_apc_runs;
static WaitMultipleExFn g_wait_ex;

static void WINAPI CountApc(ULONG_PTR arg)
{
    InterlockedExchangeAdd(&g_apc_runs, (LONG)arg);
}

static DWORD WINAPI ApcWaiter(LPVOID arg)
{
    (void)arg;
    InterlockedIncrement(&g_apc_parked);
    return g_wait_ex(2, g_apc_never, FALSE, 4000, TRUE);
}

static void TestApc(void)
{
    DWORD code = 0;
    /* By name at run time, so a DLL without the export fails this step
     * and not the whole image. */
    g_wait_ex = (WaitMultipleExFn)(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WaitForMultipleObjectsEx");
    CHECK(g_wait_ex != 0, "wait-ex-exported");
    if (g_wait_ex == 0)
        return;
    g_apc_never[0] = NewEvent(FALSE);
    g_apc_never[1] = NewEvent(FALSE);
    g_apc_parked = 0;
    g_apc_runs = 0;
    HANDLE t = CreateThread(0, 0, ApcWaiter, 0, 0, 0);
    while (g_apc_parked == 0)
        Sleep(1);
    Sleep(100);
    const DWORD queued = QueueUserAPC(CountApc, t, 7);
    WaitForSingleObject(t, INFINITE);
    GetExitCodeThread(t, &code);
    CHECK(queued != 0 && code == WAIT_IO_COMPLETION && g_apc_runs == 7, "apc-ends-alertable-wait");
    CloseHandle(t);
    CloseHandle(g_apc_never[0]);
    CloseHandle(g_apc_never[1]);
}

static void TestTimeout(void)
{
    HANDLE h[2];
    h[0] = NewEvent(FALSE);
    h[1] = NewEvent(FALSE);
    const DWORD start = GetTickCount();
    const DWORD rc = WaitForMultipleObjects(2, h, FALSE, 200);
    const DWORD took = GetTickCount() - start;
    CHECK(rc == WAIT_TIMEOUT && took >= 190 && took < 1500, "timeout");
    CloseHandle(h[0]);
    CloseHandle(h[1]);
}

static void RunWaitTests(void)
{
    SmokeOut(WAIT_TAG "starting\r\n");
#ifdef _WIN64
    TestOtherProcessExit();
#endif
    TestAnyIndex();
    TestTimeout();
    TestSemaphoreConsumed();
    TestMutex();
    TestWaitAll();
    TestThreadHandles();
    TestCloseDuringWait();
    TestApc();
#ifdef _WIN64
    TestProcessHandle();
    TestInfiniteCpu();
#endif
    TestAutoResetWakesOne();
}

#endif /* DUETOS_WAIT_TESTS_H */
