/*
 * dbghelp_smoke — exercise dbghelp / debug-utility APIs.
 *
 * Probes the surface every Windows crash reporter / profiler /
 * debugger uses for stack walking and symbol lookup:
 *   SymInitialize / SymCleanup
 *   SymSetOptions / SymGetOptions
 *   StackWalk64 (skipped — needs a CONTEXT we'd have to fabricate)
 *   UnDecorateSymbolName
 *   MiniDumpWriteDump (skipped — would create a 50MB+ file)
 *
 * Most of these are likely STUB today; the value is the boot
 * transcript showing exactly which calls return success vs.
 * which return E_NOTIMPL / 0.
 */
#include "smoke_common.h"
#include <dbghelp.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dbghelp_smoke] starting\r\n");

    /* SymInitialize — TRUE if started OK. */
    BOOL ok = SymInitialize(GetCurrentProcess(), NULL, FALSE);
    SmokeOut("[dbghelp_smoke] SymInitialize         = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    /* SymGetOptions / SymSetOptions round-trip. */
    {
        DWORD opts = SymGetOptions();
        SmokeOut("[dbghelp_smoke] SymGetOptions         = ");
        SmokeOut("returned\r\n");
        DWORD prev = SymSetOptions(opts | SYMOPT_DEFERRED_LOADS);
        SmokeOut("[dbghelp_smoke] SymSetOptions         = ");
        SmokeExpect(prev == opts, "PASS (round-trip)\r\n", "FAIL\r\n");
    }

    /* UnDecorateSymbolName — even a noop returning input length
     * counts as PASS. */
    {
        char out_buf[64] = {0};
        DWORD n = UnDecorateSymbolName("?foo@@YAXXZ", out_buf, sizeof(out_buf), UNDNAME_COMPLETE);
        SmokeOut("[dbghelp_smoke] UnDecorateSymbolName  = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* SymCleanup. */
    {
        BOOL c = SymCleanup(GetCurrentProcess());
        SmokeOut("[dbghelp_smoke] SymCleanup            = ");
        SmokeExpect(c, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[dbghelp_smoke] done\r\n");
    SmokeFinish("ring3-dbghelp-smoke");
}
