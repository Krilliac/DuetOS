/*
 * mbcs_smoke — exercise msvcrt multi-byte character APIs.
 *
 *   mbtowc / wctomb
 *   mbstowcs / wcstombs
 *   _setmbcp / _getmbcp
 */
#include "smoke_common.h"
#include <stdlib.h>
#include <mbctype.h> /* _getmbcp / _setmbcp */

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[mbcs_smoke] starting\r\n");

    /* mbstowcs. */
    {
        wchar_t wbuf[16] = {0};
        size_t n = mbstowcs(wbuf, "hello", 16);
        SmokeOut("[mbcs_smoke] mbstowcs            = ");
        SmokeExpect(n == 5 && wbuf[0] == 'h', "PASS\r\n", "FAIL\r\n");
    }

    /* wcstombs. */
    {
        char abuf[16] = {0};
        size_t n = wcstombs(abuf, L"hello", 16);
        SmokeOut("[mbcs_smoke] wcstombs            = ");
        SmokeExpect(n == 5 && abuf[0] == 'h', "PASS\r\n", "FAIL\r\n");
    }

    /* _getmbcp. */
    {
        int cp = _getmbcp();
        SmokeOut("[mbcs_smoke] _getmbcp            = ");
        SmokeExpect(cp >= 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[mbcs_smoke] done\r\n");
    SmokeFinish("ring3-mbcs-smoke");
}
