/*
 * conio_smoke — exercise msvcrt console-I/O conio.h APIs.
 *
 *   _getch (skipped — would block)
 *   _kbhit
 *   _putch / _putwch
 *   _cputs (legacy)
 */
#include "smoke_common.h"
#include <conio.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[conio_smoke] starting\r\n");

    /* _kbhit — should return 0 (no key pending). */
    int kh = _kbhit();
    SmokeOut("[conio_smoke] _kbhit              = ");
    SmokeExpect(kh == 0, "PASS (0, no key)\r\n", "FAIL\r\n");

    /* _putch — write a single character. */
    int rc = _putch('X');
    SmokeOut("[conio_smoke] _putch              = ");
    SmokeExpect(rc == 'X', "PASS\r\n", "FAIL\r\n");
    _putch('\n');

    /* _cputs (legacy const-char* version). */
    rc = _cputs("[conio_smoke] _cputs hello\n");
    SmokeOut("[conio_smoke] _cputs              = ");
    SmokeExpect(rc == 0, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[conio_smoke] done\r\n");
    SmokeFinish("ring3-conio-smoke");
}
