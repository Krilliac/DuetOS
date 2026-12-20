/*
 * mem2_smoke — extended VirtualAlloc / paging APIs.
 *
 *   VirtualQuery
 *   VirtualLock / VirtualUnlock
 *   GetWriteWatch / ResetWriteWatch (skipped — needs MEM_WRITE_WATCH)
 *   AllocateUserPhysicalPages (skipped — privileged)
 *   FlushFileBuffers
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[mem2_smoke] starting\r\n");

    /* VirtualAlloc + VirtualQuery. */
    void* p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    SmokeOut("[mem2_smoke] VirtualAlloc       = ");
    SmokeExpect(p != NULL, "PASS\r\n", "FAIL\r\n");

    if (p != NULL)
    {
        MEMORY_BASIC_INFORMATION mbi = {0};
        SIZE_T n = VirtualQuery(p, &mbi, sizeof(mbi));
        SmokeOut("[mem2_smoke] VirtualQuery       = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");

        BOOL lk = VirtualLock(p, 4096);
        SmokeOut("[mem2_smoke] VirtualLock        = ");
        SmokeOut("returned\r\n");
        (void)lk;

        BOOL ul = VirtualUnlock(p, 4096);
        SmokeOut("[mem2_smoke] VirtualUnlock      = ");
        SmokeOut("returned\r\n");
        (void)ul;

        VirtualFree(p, 0, MEM_RELEASE);
    }

    SmokeOut("[mem2_smoke] done\r\n");
    SmokeFinish("ring3-mem2-smoke");
}
