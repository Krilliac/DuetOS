#pragma once
/*
 * CreateThread's identifier and CREATE_SUSPENDED, shared by thread3_smoke
 * (x86_64) and pe32_wait (i386). THREAD_TAG is the "[program] " prefix.
 */

static volatile DWORD g_create_seen_tid;
static volatile DWORD g_create_ran;

static DWORD WINAPI CreateTestWorker(LPVOID unused)
{
    (void)unused;
    g_create_seen_tid = GetCurrentThreadId();
    g_create_ran = 1;
    return 0x51;
}

static void RunThreadCreateTests(void)
{
    DWORD tid = 0;
    HANDLE t = CreateThread(NULL, 0, CreateTestWorker, NULL, 0, &tid);
    int ok = t != NULL && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0;
    ok = ok && tid != 0 && tid == g_create_seen_tid;
    /* The identifier stays readable after the thread has ended. */
    ok = ok && GetThreadId(t) == tid;
    SmokeCheck(THREAD_TAG "thread id is the thread's own = ", ok, "PASS\r\n", "FAIL\r\n");
    if (t != NULL)
        CloseHandle(t);
    SmokeCheck(THREAD_TAG "GetThreadId(current thread) = ", GetThreadId(GetCurrentThread()) == GetCurrentThreadId(),
               "PASS\r\n", "FAIL\r\n");

    g_create_ran = 0;
    t = CreateThread(NULL, 0, CreateTestWorker, NULL, CREATE_SUSPENDED, &tid);
    Sleep(100);
    ok = t != NULL && g_create_ran == 0 && WaitForSingleObject(t, 0) == WAIT_TIMEOUT;
    SmokeCheck(THREAD_TAG "suspended thread does not run = ", ok, "PASS\r\n", "FAIL\r\n");
    ok = t != NULL && ResumeThread(t) == 1 && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0;
    ok = ok && g_create_ran == 1 && g_create_seen_tid == tid;
    SmokeCheck(THREAD_TAG "ResumeThread starts it = ", ok, "PASS\r\n", "FAIL\r\n");
    if (t != NULL)
        CloseHandle(t);

    /* A thread that is never resumed must not keep this process from ending:
     * ExitProcess at the end of the program takes it down. */
    t = CreateThread(NULL, 0, CreateTestWorker, NULL, CREATE_SUSPENDED, NULL);
    SmokeCheck(THREAD_TAG "left suspended at exit = ", t != NULL, "PASS\r\n", "FAIL\r\n");
    if (t != NULL)
        CloseHandle(t);
}
