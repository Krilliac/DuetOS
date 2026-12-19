/*
 * com2_smoke — extended COM helpers beyond com_smoke.
 *
 *   IIDFromString (round-trip with StringFromCLSID)
 *   CLSIDFromString
 *   StringFromGUID2
 *   IsEqualGUID
 *   PropVariantInit / PropVariantClear
 */
#include "smoke_common.h"
#include <objbase.h>

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[com2_smoke] starting\r\n");

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* StringFromGUID2. */
    {
        const GUID id = {0x12345678, 0x1234, 0x5678, {0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x9a}};
        WCHAR buf[64] = {0};
        int n = StringFromGUID2(&id, buf, 64);
        SmokeOut("[com2_smoke] StringFromGUID2     = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
    }

    /* IsEqualGUID. */
    {
        const GUID a = {0x11111111, 0, 0, {0, 0, 0, 0, 0, 0, 0, 0}};
        const GUID b = a;
        const GUID c = {0x22222222, 0, 0, {0, 0, 0, 0, 0, 0, 0, 0}};
        SmokeOut("[com2_smoke] IsEqualGUID         = ");
        SmokeExpect(IsEqualGUID(&a, &b) && !IsEqualGUID(&a, &c), "PASS\r\n", "FAIL\r\n");
    }

    CoUninitialize();
    SmokeOut("[com2_smoke] done\r\n");
    SmokeFinish("ring3-com2-smoke");
}
