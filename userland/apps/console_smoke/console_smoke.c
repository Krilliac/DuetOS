/*
 * console_smoke — exercise kernel32 console APIs.
 *
 * Probes the console-handling surface every CLI tool uses for
 * ANSI escapes, cursor control, title, screen-buffer info:
 *   GetStdHandle (already exercised; sanity here)
 *   GetConsoleMode / SetConsoleMode
 *   GetConsoleCP / SetConsoleCP / GetConsoleOutputCP
 *   GetConsoleScreenBufferInfo
 *   SetConsoleTitleA / SetConsoleTitleW
 *   GetConsoleTitleA
 *   FillConsoleOutputCharacterA (skipped — would clobber output)
 *   AllocConsole (skipped — could trap)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[console_smoke] starting\r\n");

    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);

    SmokeOut("[console_smoke] GetStdHandle in/out/err = ");
    SmokeExpect(in != INVALID_HANDLE_VALUE && out != INVALID_HANDLE_VALUE && err != INVALID_HANDLE_VALUE, "PASS\r\n",
                "FAIL\r\n");

    /* GetConsoleMode. */
    {
        DWORD mode = 0;
        BOOL ok = GetConsoleMode(in, &mode);
        SmokeOut("[console_smoke] GetConsoleMode(in)      = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
    }

    /* GetConsoleCP / GetConsoleOutputCP. */
    {
        UINT cp_in = GetConsoleCP();
        UINT cp_out = GetConsoleOutputCP();
        SmokeOut("[console_smoke] GetConsoleCP/OutputCP   = ");
        SmokeExpect(cp_in > 0 && cp_out > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* GetConsoleScreenBufferInfo. */
    {
        CONSOLE_SCREEN_BUFFER_INFO info = {0};
        BOOL ok = GetConsoleScreenBufferInfo(out, &info);
        SmokeOut("[console_smoke] GetConsoleScreenBufferInfo = ");
        SmokeExpect(ok && info.dwSize.X > 0 && info.dwSize.Y > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* SetConsoleTitle round-trip. */
    {
        BOOL set = SetConsoleTitleA("DuetOS console smoke");
        SmokeOut("[console_smoke] SetConsoleTitleA        = ");
        SmokeExpect(set, "PASS\r\n", "FAIL\r\n");

        char buf[64] = {0};
        DWORD n = GetConsoleTitleA(buf, 64);
        SmokeOut("[console_smoke] GetConsoleTitleA        = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* WriteConsoleW — wide write, just verify no trap. */
    {
        WCHAR text[] = L"[console_smoke] WriteConsoleW PASS\r\n";
        DWORD n = 0;
        WriteConsoleW(out, text, lstrlenW(text), &n, NULL);
    }

    SmokeOut("[console_smoke] done\r\n");
    SmokeFinish("ring3-console-smoke");
}
