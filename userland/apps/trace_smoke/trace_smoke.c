/*
 * trace_smoke — exercise ETW / debug-trace APIs.
 *
 *   EventRegister / EventUnregister
 *   EventWrite
 *   ReportEventA   (legacy; already in eventlog_smoke)
 *
 * v0: ETW is not implemented; expect STUB.
 */
#include "smoke_common.h"
#include <evntprov.h>

static const GUID kProvider = {0x12345678, 0x1234, 0x1234, {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}};

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[trace_smoke] starting\r\n");

    REGHANDLE reg = 0;
    ULONG s = EventRegister(&kProvider, NULL, NULL, &reg);
    SmokeOut("[trace_smoke] EventRegister        = ");
    SmokeExpect(s == 0, "PASS\r\n", "FAIL\r\n");

    if (s == 0)
    {
        EVENT_DESCRIPTOR ed = {0};
        ed.Id = 1;
        ed.Level = 4; /* INFO */
        ULONG w = EventWrite(reg, &ed, 0, NULL);
        SmokeOut("[trace_smoke] EventWrite           = ");
        SmokeExpect(w == 0, "PASS\r\n", "FAIL\r\n");

        ULONG u = EventUnregister(reg);
        SmokeOut("[trace_smoke] EventUnregister      = ");
        SmokeExpect(u == 0, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[trace_smoke] done\r\n");
    SmokeFinish("ring3-trace-smoke");
}
