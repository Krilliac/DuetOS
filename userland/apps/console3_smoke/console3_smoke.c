/*
 * console3_smoke — third-tier console APIs beyond console / console2.
 *
 *   ReadConsoleInputW (skipped — would block)
 *   WriteConsoleOutputW (skipped — needs CHAR_INFO array)
 *   FlushConsoleInputBuffer
 *   GenerateConsoleCtrlEvent (skipped — heavy)
 *   GetConsoleWindow (returns HWND or NULL)
 *   GetConsoleProcessList
 *   AttachConsole / DetachConsole (skipped)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[console3_smoke] starting\r\n");

    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);

    BOOL fl = FlushConsoleInputBuffer(in);
    SmokeOut("[console3_smoke] FlushConsoleInputBuffer = ");
    SmokeOut("returned\r\n");
    (void)fl;

    /* GetConsoleWindow — could return NULL on emulator. */
    HWND hw = GetConsoleWindow();
    SmokeOut("[console3_smoke] GetConsoleWindow      = ");
    SmokeOut("returned\r\n");
    (void)hw;

    /* GetConsoleProcessList. */
    {
        DWORD pids[8];
        DWORD c = GetConsoleProcessList(pids, 8);
        SmokeOut("[console3_smoke] GetConsoleProcessList = ");
        SmokeExpect(c >= 1, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[console3_smoke] done\r\n");
    SmokeFinish("ring3-console3-smoke");
}
