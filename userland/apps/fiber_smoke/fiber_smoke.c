/*
 * fiber_smoke -- exercise real Win32 Fiber + FLS APIs.
 *
 * Test plan:
 *   0. IsThreadAFiber       -> FALSE on a plain thread.
 *   1. ConvertThreadToFiber -> creates fiber A (slot 0); IsThreadAFiber TRUE.
 *   2. CreateFiber          -> creates fiber B with its own stack.
 *   3. FlsAlloc             -> allocate one FLS slot.
 *   4. FlsSetValue in A     -> store 0xAAAA in A's FLS.
 *   5. SwitchToFiber(B)     -> B runs, sets FLS to 0xBBBB, switches back.
 *   6. FlsGetValue in A     -> must still be 0xAAAA (per-fiber isolation).
 *   7. DeleteFiber(B)       -> free B's resources.
 *   8. FlsFree              -> release the FLS slot.
 *   9. ConvertFiberToThread -> TRUE; IsThreadAFiber FALSE afterwards.
 *  10. ConvertFiberToThread -> FALSE + ERROR_ALREADY_THREAD on a plain thread.
 *  11. ConvertThreadToFiber -> converts again (IsThreadAFiber TRUE) and
 *                              ConvertFiberToThread reverts it cleanly.
 *
 * Expected serial output:
 *   [fiber_smoke] starting
 *   [fiber_smoke] IsThreadAFiber(pre)  = PASS (FALSE)
 *   [fiber_smoke] ConvertThreadToFiber = PASS
 *   [fiber_smoke] IsThreadAFiber(post) = PASS (TRUE)
 *   [fiber_smoke] CreateFiber          = PASS
 *   [fiber_smoke] FlsAlloc             = PASS
 *   [fiber_smoke] FlsSetValue(A)       = PASS
 *   [fiber_smoke] fiberB: running
 *   [fiber_smoke] fiberB: FlsGet       = PASS (isolated)
 *   [fiber_smoke] fiberB: FlsSet(B)    = PASS
 *   [fiber_smoke] back in A
 *   [fiber_smoke] FlsGetValue(A)       = PASS (0xAAAA preserved)
 *   [fiber_smoke] DeleteFiber(B)       = returned
 *   [fiber_smoke] FlsFree              = PASS
 *   [fiber_smoke] ConvertFiberToThread = PASS
 *   [fiber_smoke] IsThreadAFiber(rev)  = PASS (FALSE)
 *   [fiber_smoke] ConvertFiberToThread(again) = PASS (ERROR_ALREADY_THREAD)
 *   [fiber_smoke] ConvertThreadToFiber(re) = PASS
 *   [fiber_smoke] ConvertFiberToThread(re) = PASS
 *   [fiber_smoke] done
 *   [ring3-fiber-smoke] PASS
 */
#include "smoke_common.h"

/* mingw's winbase.h does not declare IsThreadAFiber (it lives in the
 * Vista+ fibersapi surface); a compatible redeclaration is harmless. */
WINBASEAPI BOOL WINAPI IsThreadAFiber(void);

#define FIBER_SMOKE_ERROR_ALREADY_THREAD 1281u

/* Shared state: fiber A's address so B can switch back. */
static void* g_fiberA;
static DWORD g_flsSlot;
static int g_fiberB_ran;

static void __stdcall FiberBProc(void* param)
{
    (void)param;
    SmokeOut("[fiber_smoke] fiberB: running\r\n");

    /* FLS slot should be 0 in B (B hasn't set it yet). */
    void* bval = FlsGetValue(g_flsSlot);
    SmokeOut("[fiber_smoke] fiberB: FlsGet       = ");
    SmokeExpect(bval == (void*)0, "PASS (isolated)\r\n", "FAIL\r\n");

    /* Set B's own FLS value. */
    BOOL ok = FlsSetValue(g_flsSlot, (void*)0xBBBB);
    SmokeOut("[fiber_smoke] fiberB: FlsSet(B)    = ");
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");

    g_fiberB_ran = 1;

    /* Switch back to fiber A. */
    SwitchToFiber(g_fiberA);

    /* If B is ever resumed again, just loop back. */
    for (;;)
        SwitchToFiber(g_fiberA);
}

void __cdecl mainCRTStartup(void)
{
    int all_pass = 1;
    SmokeOut("[fiber_smoke] starting\r\n");

    /* 0. A plain thread is not a fiber yet. */
    SmokeOut("[fiber_smoke] IsThreadAFiber(pre)  = ");
    if (!IsThreadAFiber())
    {
        SmokeOut("PASS (FALSE)\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
        all_pass = 0;
    }

    /* 1. Convert this thread into fiber A. */
    g_fiberA = ConvertThreadToFiber((void*)0xA0A0);
    SmokeOut("[fiber_smoke] ConvertThreadToFiber = ");
    if (g_fiberA != (void*)0)
    {
        SmokeOut("PASS\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
        all_pass = 0;
    }

    SmokeOut("[fiber_smoke] IsThreadAFiber(post) = ");
    if (IsThreadAFiber())
    {
        SmokeOut("PASS (TRUE)\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
        all_pass = 0;
    }

    /* 2. Create fiber B. */
    void* fiberB = CreateFiber(0, FiberBProc, (void*)0xB0B0);
    SmokeOut("[fiber_smoke] CreateFiber          = ");
    if (fiberB != (void*)0)
    {
        SmokeOut("PASS\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
        all_pass = 0;
    }

    /* 3. Allocate an FLS slot. */
    g_flsSlot = FlsAlloc(NULL);
    SmokeOut("[fiber_smoke] FlsAlloc             = ");
    if (g_flsSlot != FLS_OUT_OF_INDEXES)
    {
        SmokeOut("PASS\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
        all_pass = 0;
    }

    if (g_fiberA && fiberB && g_flsSlot != FLS_OUT_OF_INDEXES)
    {
        /* 4. Set FLS value in fiber A. */
        BOOL set_ok = FlsSetValue(g_flsSlot, (void*)0xAAAA);
        SmokeOut("[fiber_smoke] FlsSetValue(A)       = ");
        SmokeExpect(set_ok, "PASS\r\n", "FAIL\r\n");
        if (!set_ok)
            all_pass = 0;

        /* 5. Switch to fiber B. B will set its own FLS and switch back. */
        SwitchToFiber(fiberB);

        /* 6. Back in A -- verify our FLS is still 0xAAAA. */
        SmokeOut("[fiber_smoke] back in A\r\n");
        void* aval = FlsGetValue(g_flsSlot);
        SmokeOut("[fiber_smoke] FlsGetValue(A)       = ");
        if (aval == (void*)0xAAAA)
        {
            SmokeOut("PASS (0xAAAA preserved)\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
            all_pass = 0;
        }

        /* Verify B actually ran. */
        if (!g_fiberB_ran)
        {
            SmokeFail("[fiber_smoke] fiberB did not run   = FAIL\r\n");
            all_pass = 0;
        }

        /* 7. Delete fiber B. */
        DeleteFiber(fiberB);
        SmokeOut("[fiber_smoke] DeleteFiber(B)       = returned\r\n");

        /* 8. Free the FLS slot. */
        BOOL free_ok = FlsFree(g_flsSlot);
        SmokeOut("[fiber_smoke] FlsFree              = ");
        SmokeExpect(free_ok, "PASS\r\n", "FAIL\r\n");
        if (!free_ok)
            all_pass = 0;
    }

    if (g_fiberA)
    {
        /* 9. Revert fiber A to a plain thread (B is already deleted). */
        SmokeOut("[fiber_smoke] ConvertFiberToThread = ");
        if (ConvertFiberToThread())
        {
            SmokeOut("PASS\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
            all_pass = 0;
        }

        SmokeOut("[fiber_smoke] IsThreadAFiber(rev)  = ");
        if (!IsThreadAFiber())
        {
            SmokeOut("PASS (FALSE)\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
            all_pass = 0;
        }

        /* 10. Reverting a plain thread fails with ERROR_ALREADY_THREAD. */
        SetLastError(0);
        const BOOL again = ConvertFiberToThread();
        const DWORD again_err = GetLastError();
        SmokeOut("[fiber_smoke] ConvertFiberToThread(again) = ");
        if (!again && again_err == FIBER_SMOKE_ERROR_ALREADY_THREAD)
        {
            SmokeOut("PASS (ERROR_ALREADY_THREAD)\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
            all_pass = 0;
        }

        /* 11. The reverted thread converts cleanly again, and reverts again. */
        void* fiberA2 = ConvertThreadToFiber((void*)0xA2A2);
        SmokeOut("[fiber_smoke] ConvertThreadToFiber(re) = ");
        if (fiberA2 != (void*)0 && IsThreadAFiber())
        {
            SmokeOut("PASS\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
            all_pass = 0;
        }

        SmokeOut("[fiber_smoke] ConvertFiberToThread(re) = ");
        if (fiberA2 != (void*)0 && ConvertFiberToThread() && !IsThreadAFiber())
        {
            SmokeOut("PASS\r\n");
        }
        else
        {
            SmokeFail("FAIL\r\n");
            all_pass = 0;
        }
    }

    SmokeOut("[fiber_smoke] done\r\n");
    SmokeExpect(all_pass, "", "[pe-smoke-verdict] label=ring3-fiber-smoke condition-failed \r\n");
    SmokeFinish("ring3-fiber-smoke");
}
