/*
 * accel_smoke — exercise user32 keyboard-accelerator APIs.
 *
 *   LoadAcceleratorsW (skipped — needs resource)
 *   CreateAcceleratorTableW
 *   CopyAcceleratorTableW
 *   DestroyAcceleratorTable
 *   TranslateAcceleratorW (skipped — needs window + msg; accel_test covers it)
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[accel_smoke] starting\r\n");

    ACCEL accels[2] = {
        {FCONTROL | FVIRTKEY, 'C', 1001},
        {FCONTROL | FVIRTKEY, 'V', 1002},
    };
    HACCEL h = CreateAcceleratorTableW(accels, 2);
    SmokeOut("[accel_smoke] CreateAcceleratorTableW = ");
    SmokeExpect(h != NULL, "PASS\r\n", "FAIL\r\n");

    if (h != NULL)
    {
        ACCEL out_buf[2] = {0};
        int n = CopyAcceleratorTableW(h, out_buf, 2);
        SmokeOut("[accel_smoke] CopyAcceleratorTableW = ");
        SmokeExpect(n == 2, "PASS\r\n", "FAIL\r\n");

        BOOL same = TRUE;
        for (int i = 0; i < 2; ++i)
            if (out_buf[i].fVirt != accels[i].fVirt || out_buf[i].key != accels[i].key ||
                out_buf[i].cmd != accels[i].cmd)
                same = FALSE;
        SmokeOut("[accel_smoke] entries round trip = ");
        SmokeExpect(same, "PASS\r\n", "FAIL\r\n");

        BOOL d = DestroyAcceleratorTable(h);
        SmokeOut("[accel_smoke] DestroyAcceleratorTable = ");
        SmokeExpect(d, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[accel_smoke] done\r\n");
    SmokeFinish("ring3-accel-smoke");
}
