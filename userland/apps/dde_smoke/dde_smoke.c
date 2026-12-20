/*
 * dde_smoke — exercise legacy DDEML APIs.
 *
 *   DdeInitializeA
 *   DdeCreateStringHandleA
 *   DdeFreeStringHandle
 *   DdeUninitialize
 *
 * Skipped: the real conversation flow (DdeConnect, DdePost) needs
 * a server. This just exercises the init / string-handle plumbing.
 */
#include "smoke_common.h"
#include <ddeml.h>

static HDDEDATA CALLBACK dde_cb(UINT type, UINT fmt, HCONV conv, HSZ s1, HSZ s2, HDDEDATA data, ULONG_PTR data1,
                                ULONG_PTR data2)
{
    (void)type;
    (void)fmt;
    (void)conv;
    (void)s1;
    (void)s2;
    (void)data;
    (void)data1;
    (void)data2;
    return NULL;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[dde_smoke] starting\r\n");

    DWORD inst = 0;
    UINT r = DdeInitializeA(&inst, dde_cb, APPCMD_CLIENTONLY, 0);
    SmokeOut("[dde_smoke] DdeInitializeA       = ");
    SmokeExpect(r == DMLERR_NO_ERROR, "PASS\r\n", "FAIL\r\n");

    if (r == DMLERR_NO_ERROR)
    {
        HSZ name = DdeCreateStringHandleA(inst, "DuetOSDdeTest", CP_WINANSI);
        SmokeOut("[dde_smoke] DdeCreateStringHandleA = ");
        SmokeExpect(name != NULL, "PASS\r\n", "FAIL\r\n");

        if (name != NULL)
        {
            BOOL f = DdeFreeStringHandle(inst, name);
            SmokeOut("[dde_smoke] DdeFreeStringHandle  = ");
            SmokeExpect(f, "PASS\r\n", "FAIL\r\n");
        }

        BOOL u = DdeUninitialize(inst);
        SmokeOut("[dde_smoke] DdeUninitialize      = ");
        SmokeExpect(u, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[dde_smoke] done\r\n");
    SmokeFinish("ring3-dde-smoke");
}
