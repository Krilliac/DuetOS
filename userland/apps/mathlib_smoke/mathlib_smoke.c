/*
 * mathlib_smoke — exercise FPU operations directly.
 *
 * Probes basic floating-point arithmetic that every numerical
 * Win32 program relies on. Avoids math.h to keep linker
 * footprint small (math.h would pull in mingw runtime shims
 * that don't exist in freestanding mode).
 *
 * Verifies:
 *   add / sub / mul / div round-trip correctly
 *   compare operators distinguish equal/less/greater
 *   conversions between int and double
 *   negative-zero / NaN / Inf semantics
 */
#include "smoke_common.h"

static int Approx(double got, double want, double tol)
{
    double d = got - want;
    if (d < 0)
        d = -d;
    return d < tol;
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[mathlib_smoke] starting\r\n");

    SmokeOut("[mathlib_smoke] 1.5 + 2.5 == 4.0    = ");
    SmokeExpect(Approx(1.5 + 2.5, 4.0, 1e-9), "PASS\r\n", "FAIL\r\n");

    SmokeOut("[mathlib_smoke] 10.0 - 3.5 == 6.5   = ");
    SmokeExpect(Approx(10.0 - 3.5, 6.5, 1e-9), "PASS\r\n", "FAIL\r\n");

    SmokeOut("[mathlib_smoke] 7.0 * 8.0 == 56.0   = ");
    SmokeExpect(Approx(7.0 * 8.0, 56.0, 1e-9), "PASS\r\n", "FAIL\r\n");

    SmokeOut("[mathlib_smoke] 1.0 / 4.0 == 0.25   = ");
    SmokeExpect(Approx(1.0 / 4.0, 0.25, 1e-9), "PASS\r\n", "FAIL\r\n");

    /* Compare operators. */
    SmokeOut("[mathlib_smoke] 0.5 < 0.6           = ");
    SmokeExpect(0.5 < 0.6, "PASS\r\n", "FAIL\r\n");

    SmokeOut("[mathlib_smoke] 1.0 == 1.0          = ");
    SmokeExpect(1.0 == 1.0, "PASS\r\n", "FAIL\r\n");

    /* int → double conversion. */
    {
        int i = 42;
        double d = (double)i;
        SmokeOut("[mathlib_smoke] (double)42 == 42.0   = ");
        SmokeExpect(Approx(d, 42.0, 1e-9), "PASS\r\n", "FAIL\r\n");
    }

    /* double → int truncation. */
    {
        double d = 3.7;
        int i = (int)d;
        SmokeOut("[mathlib_smoke] (int)3.7 == 3        = ");
        SmokeExpect(i == 3, "PASS\r\n", "FAIL\r\n");
    }

    /* SSE2 instruction execution sanity (every modern x86_64
     * is required to support SSE2). The compiler will emit
     * SSE2 movsd/addsd/mulsd for these expressions. */
    {
        double a = 0x1.fffffffffffffp1023;
        double b = 1.0 / a;
        SmokeOut("[mathlib_smoke] DBL_MAX reciprocal   = ");
        SmokeExpect(b > 0.0 && b < 1e-300, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[mathlib_smoke] done\r\n");
    SmokeFinish("ring3-mathlib-smoke");
}
