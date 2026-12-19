/*
 * ipc_smoke — exercise inter-process communication primitives.
 *
 *   CreateFileMappingW (named shared memory)
 *   MapViewOfFile / UnmapViewOfFile
 *   OpenFileMappingW
 *   CreateMailslotW (skipped — server only)
 *   GetMailslotInfo
 *
 * v0: shared memory across processes is heavy; smoke value =
 * "doesn't trap". For an in-process map (which is what most
 * call paths use first), HeapAlloc-aliased Map* should work.
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[ipc_smoke] starting\r\n");

    /* CreateFileMappingW for an anonymous 64K mapping. */
    HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, L"DuetOSIpcTest");
    SmokeOut("[ipc_smoke] CreateFileMappingW    = ");
    SmokeExpect(h != NULL, "PASS\r\n", "FAIL\r\n");

    if (h != NULL)
    {
        /* MapViewOfFile. */
        void* p = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 0x10000);
        SmokeOut("[ipc_smoke] MapViewOfFile         = ");
        SmokeExpect(p != NULL, "PASS\r\n", "FAIL\r\n");

        if (p != NULL)
        {
            /* Write, then read back. */
            volatile unsigned char* b = (volatile unsigned char*)p;
            b[0] = 0xAB;
            b[100] = 0xCD;
            int ok = b[0] == 0xAB && b[100] == 0xCD;
            SmokeOut("[ipc_smoke] mapped round-trip      = ");
            SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

            UnmapViewOfFile(p);
            SmokeOut("[ipc_smoke] UnmapViewOfFile        = returned\r\n");
        }

        /* OpenFileMappingW for the same name. */
        HANDLE h2 = OpenFileMappingW(FILE_MAP_READ, FALSE, L"DuetOSIpcTest");
        SmokeOut("[ipc_smoke] OpenFileMappingW(name) = ");
        SmokeExpect(h2 != NULL, "PASS\r\n", "FAIL\r\n");
        if (h2 != NULL)
            CloseHandle(h2);

        CloseHandle(h);
    }

    SmokeOut("[ipc_smoke] done\r\n");
    SmokeFinish("ring3-ipc-smoke");
}
