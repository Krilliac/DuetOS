/*
 * fpcontrol_smoke — FPU status APIs.
 *
 *   _clearfp  reports the sticky status it clears (1/3 raises INEXACT)
 *   _statusfp reports a clean status afterwards
 *   (_controlfp_s is in answers_smoke; _fpieee_flt is not exercised.)
 */
#include "smoke_common.h"
#include <float.h>

/* mingw-w64 headers before v13 (Ubuntu noble ships 11.0.1) lack the _SW_* status
   bits; these are the MSVC / mingw-w64 v13 values. */
#ifndef _SW_INEXACT
#define _SW_INEXACT 0x00000001
#endif
#ifndef _SW_UNDERFLOW
#define _SW_UNDERFLOW 0x00000002
#endif
#ifndef _SW_OVERFLOW
#define _SW_OVERFLOW 0x00000004
#endif
#ifndef _SW_ZERODIVIDE
#define _SW_ZERODIVIDE 0x00000008
#endif
#ifndef _SW_INVALID
#define _SW_INVALID 0x00000010
#endif

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[fpcontrol_smoke] starting\r\n");

    /* 1/3 raises the sticky INEXACT flag, which _clearfp reports and clears. */
    {
        volatile double one = 1.0;
        volatile double three = 3.0;
        volatile double q = one / three;
        (void)q;
        unsigned int prev = _clearfp();
        SmokeOut("[fpcontrol_smoke] _clearfp          = ");
        SmokeExpect((prev & _SW_INEXACT) != 0, "PASS\r\n", "FAIL\r\n");
    }

    /* _statusfp now shows no sticky exception bits. */
    {
        unsigned int s = _statusfp();
        SmokeOut("[fpcontrol_smoke] _statusfp         = ");
        SmokeExpect((s & (_SW_INVALID | _SW_ZERODIVIDE | _SW_OVERFLOW | _SW_UNDERFLOW | _SW_INEXACT)) == 0,
                    "PASS (cleared)\r\n", "FAIL\r\n");
    }

    SmokeOut("[fpcontrol_smoke] done\r\n");
    SmokeFinish("ring3-fpcontrol-smoke");
}
