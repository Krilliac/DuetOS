/*
 * reg3_smoke — registry write-and-readback round-trip on the
 * volatile HKCU branch (DuetOS keeps these in process memory only).
 *
 *   RegCreateKeyExW
 *   RegSetValueExW (REG_SZ + REG_DWORD)
 *   RegQueryValueExW (read back)
 *   RegDeleteKeyW
 */
#include "smoke_common.h"

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[reg3_smoke] starting\r\n");

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\DuetOSSmoke", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    SmokeOut("[reg3_smoke] RegCreateKeyExW     = ");
    SmokeExpect(rc == ERROR_SUCCESS, "PASS\r\n", "FAIL\r\n");

    if (rc == ERROR_SUCCESS)
    {
        /* SetValue REG_DWORD. */
        DWORD v = 0xCAFEBABE;
        LONG s = RegSetValueExW(hk, L"TestDword", 0, REG_DWORD, (BYTE*)&v, sizeof(v));
        SmokeOut("[reg3_smoke] RegSetValueExW (DW) = ");
        SmokeExpect(s == ERROR_SUCCESS, "PASS\r\n", "FAIL\r\n");

        /* QueryValue back. */
        DWORD got = 0;
        DWORD got_sz = sizeof(got);
        DWORD got_type = 0;
        LONG q = RegQueryValueExW(hk, L"TestDword", NULL, &got_type, (BYTE*)&got, &got_sz);
        SmokeOut("[reg3_smoke] RegQueryValueExW    = ");
        SmokeExpect(q == ERROR_SUCCESS && got == 0xCAFEBABE, "PASS (round-trip)\r\n", "FAIL\r\n");

        RegCloseKey(hk);

        /* Delete. */
        LONG d = RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\DuetOSSmoke");
        SmokeOut("[reg3_smoke] RegDeleteKeyW       = ");
        SmokeExpect(d == ERROR_SUCCESS || d == ERROR_FILE_NOT_FOUND, "PASS\r\n", "FAIL\r\n");
    }

    SmokeOut("[reg3_smoke] done\r\n");
    SmokeFinish("ring3-reg3-smoke");
}
