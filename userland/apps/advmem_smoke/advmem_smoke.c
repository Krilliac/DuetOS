/*
 * advmem_smoke — advanced memory APIs not yet covered.
 *
 *   GlobalLock / GlobalUnlock
 *   GlobalSize / GlobalFlags
 *   LocalSize
 *   IsBadReadPtr / IsBadWritePtr (deprecated but still legal)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[advmem_smoke] starting\r\n");

    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 256);
    SmokeOut("[advmem_smoke] GlobalAlloc(MOVEABLE)= ");
    SmokeExpect(g != NULL, "PASS\r\n", "FAIL\r\n");

    if (g != NULL)
    {
        void* p = GlobalLock(g);
        SmokeOut("[advmem_smoke] GlobalLock          = ");
        SmokeExpect(p != NULL, "PASS\r\n", "FAIL\r\n");

        SIZE_T sz = GlobalSize(g);
        SmokeOut("[advmem_smoke] GlobalSize          = ");
        SmokeExpect(sz >= 256, "PASS\r\n", "FAIL\r\n");

        /* Dropping the last lock: Win32 returns FALSE and sets NO_ERROR. */
        SetLastError(ERROR_INVALID_PARAMETER);
        BOOL still_locked = GlobalUnlock(g);
        SmokeOut("[advmem_smoke] GlobalUnlock        = ");
        SmokeExpect(!still_locked && GetLastError() == NO_ERROR, "PASS (unlocked)\r\n", "FAIL\r\n");

        SmokeOut("[advmem_smoke] GlobalFree          = ");
        SmokeExpect(GlobalFree(g) == NULL, "PASS\r\n", "FAIL\r\n");
    }

    /* LocalAlloc + LocalSize. */
    {
        HLOCAL l = LocalAlloc(LMEM_FIXED, 64);
        SmokeOut("[advmem_smoke] LocalAlloc          = ");
        SmokeExpect(l != NULL, "PASS\r\n", "FAIL\r\n");
        if (l != NULL)
        {
            SIZE_T sz = LocalSize(l);
            SmokeOut("[advmem_smoke] LocalSize           = ");
            SmokeExpect(sz >= 64, "PASS\r\n", "FAIL\r\n");
            LocalFree(l);
        }
    }

    /* IsBadWritePtr on a stack variable — should be FALSE. */
    {
        int x = 0;
        BOOL bad = IsBadWritePtr(&x, sizeof(x));
        SmokeOut("[advmem_smoke] IsBadWritePtr(stack)= ");
        SmokeExpect(!bad, "PASS (writable)\r\n", "FAIL\r\n");
    }

    SmokeOut("[advmem_smoke] done\r\n");
    SmokeFinish("ring3-advmem-smoke");
}
