/*
 * proc3_smoke — process-creation / image-info APIs.
 *
 *   CreateProcessA of /bin/thread_stress.exe: the handle must be waitable,
 *   carry the exit code and terminate the child, without SeDebugPrivilege
 *   CreateProcessA of /bin/pe32_exit.exe: a 32-bit child that calls ExitProcess
 *   with a waveOut stream open must end, all threads included
 *   OpenProcess (on self PID)
 *   TerminateProcess (skipped)
 *   GetCommandLineW (already in process_smoke; cross-check)
 *   GetStartupInfoW
 *   IsImmersiveProcess (Win10+; usually FALSE)
 */
#include "smoke_common.h"

/* A result line goes out in one write: written in pieces, another task's line can land inside it. */
#define CHECK(cond, name) SmokeExpect(cond, "[proc3_smoke] " name " = PASS\r\n", "[proc3_smoke] " name " = FAIL\r\n")

/* Give up kCapDebug for good, so the child-handle checks below can only pass
 * on the rights CreateProcess itself grants. */
static int DropDebugPrivilege(void)
{
    HANDLE token = NULL;
    TOKEN_PRIVILEGES tp;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token))
        return 0;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid.LowPart = 20; /* SeDebugPrivilege */
    tp.Privileges[0].Luid.HighPart = 0;
    tp.Privileges[0].Attributes = 0x00000004; /* SE_PRIVILEGE_REMOVED */
    const BOOL ok = AdjustTokenPrivileges(token, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(token);
    return ok != 0;
}

static int StartSuspendedChild(PROCESS_INFORMATION* pi)
{
    STARTUPINFOA si = {0};
    si.cb = sizeof(si);
    return CreateProcessA("\\\\?\\GLOBALROOT\\bin\\thread_stress.exe", NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL,
                          NULL, &si, pi) != 0;
}

/* "<label> 0x........" so a failed check shows what was actually returned. */
static void PrintHex(const char* label, DWORD value)
{
    char text[11] = "0x00000000";
    for (int i = 0; i < 8; ++i)
        text[9 - i] = "0123456789abcdef"[(value >> (i * 4)) & 0xF];
    SmokeOut(label);
    SmokeOut(text);
    SmokeOut("\r\n");
}

static void CheckChildProcessHandle(void)
{
    PROCESS_INFORMATION pi = {0};
    DWORD code = 0;

    CHECK(DropDebugPrivilege(), "drop SeDebugPrivilege");

    const int started = StartSuspendedChild(&pi);
    CHECK(started && pi.hProcess != NULL && pi.hThread != NULL, "CreateProcessA(child) ");
    if (!started)
        return;

    CHECK(OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pi.dwProcessId) == NULL, "OpenProcess(child) refused");

    /* The child has not run, so the wait must take the whole timeout. */
    const DWORD before = GetTickCount();
    const DWORD waited = WaitForSingleObject(pi.hProcess, 200);
    CHECK(waited == WAIT_TIMEOUT && GetTickCount() - before >= 150, "wait on running child ");

    CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == STILL_ACTIVE, "exit code while alive ");

    CHECK(GetProcessId(pi.hProcess) == pi.dwProcessId, "GetProcessId(child)   ");

    CHECK(ResumeThread(pi.hThread) != (DWORD)-1, "ResumeThread(child)   ");

    const DWORD exited = WaitForMultipleObjects(1, &pi.hProcess, FALSE, 10000);
    code = 0;
    const BOOL queried = GetExitCodeProcess(pi.hProcess, &code);
    PrintHex("[proc3_smoke] child wait result      = ", exited);
    PrintHex("[proc3_smoke] child exit code        = ", code);
    CHECK(exited == WAIT_OBJECT_0 && queried && code == 0xABCDE, "wait for child exit   ");

    CHECK(CloseHandle(pi.hThread) && CloseHandle(pi.hProcess) && WaitForSingleObject(pi.hProcess, 0) == WAIT_FAILED,
          "wait on closed handle ");

    PROCESS_INFORMATION doomed = {0};
    CHECK(StartSuspendedChild(&doomed) && TerminateProcess(doomed.hProcess, 42) &&
              WaitForSingleObject(doomed.hProcess, 10000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(doomed.hProcess, &code) && code == 42,
          "TerminateProcess(child)");
    CloseHandle(doomed.hThread);
    CloseHandle(doomed.hProcess);
}

/* waveOutOpen gave the child a second thread that nothing but its exit ends. */
static void CheckPe32ExitWithSoundOpen(void)
{
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    DWORD code = 0;
    si.cb = sizeof(si);
    const BOOL started =
        CreateProcessA("\\\\?\\GLOBALROOT\\bin\\pe32_exit.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    const DWORD waited = started ? WaitForSingleObject(pi.hProcess, 10000) : WAIT_FAILED;
    if (started)
        GetExitCodeProcess(pi.hProcess, &code);
    PrintHex("[proc3_smoke] 32-bit child wait      = ", waited);
    PrintHex("[proc3_smoke] 32-bit child exit code = ", code);
    if (waited == WAIT_OBJECT_0 && code == 0x33)
        SmokeOut("[proc3_smoke] 32-bit exit, no sound device: a thread of its own ended = PASS\r\n");
    else
        SmokeExpect(waited == WAIT_OBJECT_0 && code == 0x32, "[proc3_smoke] 32-bit exit with sound open = PASS\r\n",
                    "[proc3_smoke] 32-bit exit with sound open = FAIL\r\n");
    if (!started)
        return;
    if (waited != WAIT_OBJECT_0)
        TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[proc3_smoke] starting\r\n");

    /* OpenProcess on self. */
    DWORD pid = GetCurrentProcessId();
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    CHECK(h != NULL, "OpenProcess(self)   ");
    if (h != NULL)
        CloseHandle(h);

    /* GetStartupInfoW. */
    {
        STARTUPINFOW si = {0};
        si.cb = sizeof(si);
        GetStartupInfoW(&si);
        CHECK(si.cb >= sizeof(si), "GetStartupInfoW     ");
    }

    /* GetCommandLineA — should be non-NULL. */
    {
        LPSTR cl = GetCommandLineA();
        CHECK(cl != NULL && cl[0] != '\0', "GetCommandLineA     ");
    }

    CheckChildProcessHandle();
    CheckPe32ExitWithSoundOpen();

    SmokeOut("[proc3_smoke] done\r\n");
    SmokeFinish("ring3-proc3-smoke");
}
