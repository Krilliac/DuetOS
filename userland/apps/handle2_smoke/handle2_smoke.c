/*
 * handle2_smoke — handle-management APIs beyond handle_smoke.
 *
 *   DuplicateHandle (on a CreateEvent handle)
 *   GetHandleInformation / SetHandleInformation
 *   SetHandleCount (legacy)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[handle2_smoke] starting\r\n");

    HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL);
    SmokeOut("[handle2_smoke] CreateEventW         = ");
    SmokeExpect(e != NULL, "PASS\r\n", "FAIL\r\n");

    if (e != NULL)
    {
        HANDLE dup = NULL;
        BOOL ok = DuplicateHandle(GetCurrentProcess(), e, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        SmokeOut("[handle2_smoke] DuplicateHandle      = ");
        SmokeExpect(ok && dup != NULL, "PASS\r\n", "FAIL\r\n");
        if (dup != NULL)
            CloseHandle(dup);

        DWORD flags = 0;
        BOOL gh = GetHandleInformation(e, &flags);
        SmokeOut("[handle2_smoke] GetHandleInformation = ");
        SmokeExpect(gh, "PASS\r\n", "FAIL\r\n");

        BOOL sh = SetHandleInformation(e, HANDLE_FLAG_INHERIT, 0);
        SmokeOut("[handle2_smoke] SetHandleInformation = ");
        SmokeExpect(sh, "PASS\r\n", "FAIL\r\n");

        CloseHandle(e);
    }

    SmokeOut("[handle2_smoke] done\r\n");
    SmokeFinish("ring3-handle2-smoke");
}
