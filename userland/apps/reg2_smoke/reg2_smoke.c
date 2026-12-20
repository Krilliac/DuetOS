/*
 * reg2_smoke — extended registry probe (HKCU + alternate hives).
 *
 *   RegOpenKeyExW(HKEY_CURRENT_USER)
 *   RegQueryInfoKey on root
 *   RegConnectRegistryW (skipped — local only)
 *   RegSaveKeyW (skipped)
 *   RegFlushKey
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[reg2_smoke] starting\r\n");

    /* HKEY_CURRENT_USER root. */
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, L"", 0, KEY_READ, &hk);
    SmokeOut("[reg2_smoke] RegOpenKeyExW(HKCU)   = ");
    SmokeExpect(rc == ERROR_SUCCESS, "PASS\r\n", "FAIL\r\n");
    if (hk != NULL)
    {
        BOOL f = (RegFlushKey(hk) == ERROR_SUCCESS);
        SmokeOut("[reg2_smoke] RegFlushKey           = ");
        SmokeExpect(f, "PASS\r\n", "FAIL\r\n");
        RegCloseKey(hk);
    }

    /* HKEY_USERS. */
    rc = RegOpenKeyExW(HKEY_USERS, L"", 0, KEY_READ, &hk);
    SmokeOut("[reg2_smoke] RegOpenKeyExW(HKU)    = ");
    SmokeExpect(rc == ERROR_SUCCESS, "PASS\r\n", "FAIL\r\n");
    if (hk != NULL)
        RegCloseKey(hk);

    /* HKEY_CLASSES_ROOT. */
    rc = RegOpenKeyExW(HKEY_CLASSES_ROOT, L"", 0, KEY_READ, &hk);
    SmokeOut("[reg2_smoke] RegOpenKeyExW(HKCR)   = ");
    SmokeExpect(rc == ERROR_SUCCESS, "PASS\r\n", "FAIL\r\n");
    if (hk != NULL)
        RegCloseKey(hk);

    SmokeOut("[reg2_smoke] done\r\n");
    SmokeFinish("ring3-reg2-smoke");
}
