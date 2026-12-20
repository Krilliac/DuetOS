/*
 * debug2_smoke — debug-helper APIs beyond debug_smoke.
 *
 *   AddVectoredExceptionHandler / RemoveVectoredExceptionHandler
 *   SetUnhandledExceptionFilter
 *   GetCurrentProcessorNumber
 *   GetCurrentProcessorNumberEx (Win10+)
 */
#include "smoke_common.h"

static LONG WINAPI veh(PEXCEPTION_POINTERS p)
{
    (void)p;
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI top_filter(PEXCEPTION_POINTERS p)
{
    (void)p;
    return EXCEPTION_EXECUTE_HANDLER;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[debug2_smoke] starting\r\n");

    PVOID h = AddVectoredExceptionHandler(1, veh);
    SmokeOut("[debug2_smoke] AddVectoredExceptionHandler = ");
    SmokeExpect(h != NULL, "PASS\r\n", "FAIL\r\n");

    if (h != NULL)
    {
        ULONG r = RemoveVectoredExceptionHandler(h);
        SmokeOut("[debug2_smoke] RemoveVectoredExceptionHandler = ");
        SmokeExpect(r != 0, "PASS\r\n", "FAIL\r\n");
    }

    /* SetUnhandledExceptionFilter — install + restore. */
    {
        LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(top_filter);
        SetUnhandledExceptionFilter(prev);
        SmokeOut("[debug2_smoke] SetUnhandledExceptionFilter = returned\r\n");
    }

    /* GetCurrentProcessorNumber. */
    {
        DWORD c = GetCurrentProcessorNumber();
        SmokeOut("[debug2_smoke] GetCurrentProcessorNumber = ");
        SmokeOut("returned\r\n");
        (void)c;
    }

    SmokeOut("[debug2_smoke] done\r\n");
    SmokeFinish("ring3-debug2-smoke");
}
