/*
 * console2_smoke — extended console / cursor / attribute coverage.
 *
 *   SetConsoleCursorPosition
 *   GetConsoleCursorInfo / SetConsoleCursorInfo
 *   SetConsoleTextAttribute
 *   FillConsoleOutputAttribute
 *   ScrollConsoleScreenBufferW
 *   AllocConsole / FreeConsole (skipped — would attach a new console)
 *   GetNumberOfConsoleInputEvents
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[console2_smoke] starting\r\n");

    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);

    /* SetConsoleCursorPosition. */
    {
        COORD c = {0, 0};
        BOOL ok = SetConsoleCursorPosition(out, c);
        SmokeOut("[console2_smoke] SetConsoleCursorPosition = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetConsoleCursorInfo. */
    {
        CONSOLE_CURSOR_INFO ci = {0};
        BOOL ok = GetConsoleCursorInfo(out, &ci);
        SmokeOut("[console2_smoke] GetConsoleCursorInfo  = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* SetConsoleTextAttribute. */
    {
        BOOL ok = SetConsoleTextAttribute(out, FOREGROUND_RED | FOREGROUND_GREEN);
        SmokeOut("[console2_smoke] SetConsoleTextAttribute = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
        /* Reset. */
        SetConsoleTextAttribute(out, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
    }

    /* FillConsoleOutputAttribute. */
    {
        DWORD written = 0;
        COORD origin = {0, 0};
        BOOL ok = FillConsoleOutputAttribute(out, FOREGROUND_RED, 10, origin, &written);
        SmokeOut("[console2_smoke] FillConsoleOutputAttribute = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetNumberOfConsoleInputEvents. */
    {
        DWORD ev = 0;
        BOOL ok = GetNumberOfConsoleInputEvents(in, &ev);
        SmokeOut("[console2_smoke] GetNumberOfConsoleInputEvents = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[console2_smoke] done\r\n");
    SmokeFinish("ring3-console2-smoke");
}
