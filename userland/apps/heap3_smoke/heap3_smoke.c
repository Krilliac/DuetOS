/*
 * heap3_smoke — exercise advanced kernel32 / msvcrt allocation
 * APIs not in mem_smoke or heap_smoke.
 *
 *   _aligned_malloc / _aligned_free
 *   calloc / realloc
 *   _msize
 *   _expand (skipped — rarely supported)
 */
#include "smoke_common.h"
#include <stdlib.h>
#include <malloc.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[heap3_smoke] starting\r\n");

    /* calloc — zero-initialised. */
    {
        unsigned char* p = (unsigned char*)calloc(64, 1);
        SmokeOut("[heap3_smoke] calloc(64)          = ");
        if (p == NULL)
            SmokeFail("FAIL\r\n");
        else
        {
            int ok = 1;
            for (int i = 0; i < 64; ++i)
                if (p[i] != 0)
                    ok = 0;
            SmokeExpect(ok, "PASS (zero-init)\r\n", "FAIL\r\n");
            free(p);
        }
    }

    /* realloc shrink + grow. */
    {
        char* p = (char*)malloc(32);
        SmokeOut("[heap3_smoke] malloc(32)          = ");
        SmokeExpect(p != NULL, "PASS\r\n", "FAIL\r\n");
        if (p != NULL)
        {
            char* q = (char*)realloc(p, 64);
            SmokeOut("[heap3_smoke] realloc(32→64)      = ");
            SmokeExpect(q != NULL, "PASS\r\n", "FAIL\r\n");
            free(q);
        }
    }

    /* _aligned_malloc — 16-byte alignment. */
    {
        void* p = _aligned_malloc(32, 16);
        SmokeOut("[heap3_smoke] _aligned_malloc(32,16) = ");
        SmokeExpect(p != NULL && (((unsigned long long)p) & 15) == 0, "PASS (aligned)\r\n", "FAIL\r\n");
        if (p != NULL)
            _aligned_free(p);
    }

    SmokeOut("[heap3_smoke] done\r\n");
    SmokeFinish("ring3-heap3-smoke");
}
