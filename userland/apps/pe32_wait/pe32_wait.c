/*
 * pe32_wait - WaitForMultipleObjects from a 32-bit PE. The checks live
 * in ../wait_smoke/wait_tests.h and are shared with the x86_64 build.
 */
#include "../smoke_common.h"

#define WAIT_TAG "[pe32_wait] "
#include "../wait_smoke/wait_tests.h"
#define THREAD_TAG WAIT_TAG
#include "../thread3_smoke/thread_create_tests.h"

/* The calls a Visual C++ runtime makes before main. A kernel32 export missing
 * from the PE32 DLL ends this process with 0xDEAD0042 at the first call. */
static void RunStartupExportTests(void)
{
    static SLIST_HEADER head __attribute__((aligned(8)));
    static SLIST_ENTRY first __attribute__((aligned(8)));
    static SLIST_ENTRY second __attribute__((aligned(8)));
    InitializeSListHead(&head);
    InterlockedPushEntrySList(&head, &first);
    InterlockedPushEntrySList(&head, &second);
    int ok = QueryDepthSList(&head) == 2;
    ok = ok && InterlockedPopEntrySList(&head) == &second;
    ok = ok && InterlockedPopEntrySList(&head) == &first;
    ok = ok && InterlockedPopEntrySList(&head) == 0;
    ok = ok && DecodePointer(EncodePointer(&head)) == &head;
    const DWORD slot = FlsAlloc(0);
    ok = ok && slot != FLS_OUT_OF_INDEXES && FlsSetValue(slot, &first) && FlsGetValue(slot) == &first;
    ok = ok && FlsFree(slot);
    ok = ok && GetTickCount64() != 0 && lstrlenA("abc") == 3;
    CHECK(ok, "startup-exports");
}

static HANDLE g_pipe_rd;
static volatile DWORD g_pipe_got;

static DWORD WINAPI PipeReader(LPVOID unused)
{
    char buf[64];
    DWORD got = 0;
    (void)unused;
    if (ReadFile(g_pipe_rd, buf, sizeof(buf), &got, 0))
        g_pipe_got = got;
    return 0;
}

/* A read larger than what was written returns what is there while the writer
 * stays open. A reader that asks again blocks, so it runs on its own thread
 * and the handles stay open for it. */
static void RunPipeReadTest(void)
{
    HANDLE wr = 0;
    DWORD wrote = 0;
    int ok = CreatePipe(&g_pipe_rd, &wr, 0, 0) && GetFileType(g_pipe_rd) == FILE_TYPE_PIPE;
    ok = ok && WriteFile(wr, "abc", 3, &wrote, 0) && wrote == 3;
    HANDLE reader = ok ? CreateThread(0, 0, PipeReader, 0, 0, 0) : 0;
    ok = reader != 0 && WaitForSingleObject(reader, 1000) == WAIT_OBJECT_0 && g_pipe_got == 3;
    CHECK(ok, "pipe-short-read");
    if (ok)
    {
        CloseHandle(reader);
        CloseHandle(g_pipe_rd);
        CloseHandle(wr);
    }
}

void __cdecl mainCRTStartup(void)
{
    RunStartupExportTests();
    RunPipeReadTest();
    RunWaitTests();
    RunThreadCreateTests();
    SmokeFinish("ring3-pe32-wait");
}
