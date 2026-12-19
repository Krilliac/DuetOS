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
        /* STUB (Win32-Surface-Status.md, user32 "Accelerator tables" row):
         * user32 CopyAcceleratorTableW reports the requested count
         * without copying entries (Create/Copy/DestroyAcceleratorTable are
         * sentinel-handle stubs, see user32.c). The count is asserted; the
         * content round-trip (out_buf == accels) flips this check when the
         * export is implemented and must then be added here. */
        SmokeExpect(n == 2, "PASS (count; stub-contract)\r\n", "FAIL\r\n");

        BOOL d = DestroyAcceleratorTable(h);
        SmokeOut("[accel_smoke] DestroyAcceleratorTable = ");
        SmokeExpect(d, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[accel_smoke] done\r\n");
    SmokeFinish("ring3-accel-smoke");
}
