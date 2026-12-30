/*
 * registry_smoke — exercise advapi32 registry APIs.
 *
 * Probes the registry surface every Win32 app reads at startup:
 *   RegOpenKeyExW   (HKLM well-known subkeys)
 *   RegQueryValueExW (read REG_SZ + REG_DWORD)
 *   RegEnumKeyExW   (subkey enumeration)
 *   RegEnumValueW   (value enumeration)
 *   RegQueryInfoKeyW
 *   RegCloseKey
 *
 * DuetOS ships a static prefix-tree registry under HKLM with at
 * least HKLM\Software\Microsoft\Windows NT\CurrentVersion +
 * HKLM\Hardware\Description\System\CentralProcessor\0 — see
 * wiki/subsystems/Win32-DLLs.md for the registry surface.
 */
#include "smoke_common.h"

static void OutDec(unsigned long long v)
{
    char buf[32];
    int len = 0;
    if (v == 0)
        buf[len++] = '0';
    else
    {
        char rev[32];
        int r = 0;
        while (v != 0)
        {
            rev[r++] = (char)('0' + (v % 10));
            v /= 10;
        }
        for (int j = 0; j < r; ++j)
            buf[len++] = rev[r - 1 - j];
    }
    buf[len] = '\0';
    SmokeOut(buf);
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[registry_smoke] starting\r\n");

    /* RegOpenKeyExW on HKLM\\Software. */
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &hk);
    SmokeOut("[registry_smoke] RegOpenKeyExW(HKLM\\Software) = ");
    SmokeExpect(rc == ERROR_SUCCESS, "PASS\r\n", "FAIL\r\n");
    if (rc == ERROR_SUCCESS)
        RegCloseKey(hk);

    /* RegOpenKeyExW on a deeper path. */
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hk);
    SmokeOut("[registry_smoke] RegOpenKeyExW(...CurrentVersion) = ");
    SmokeExpect(rc == ERROR_SUCCESS, "PASS\r\n", "FAIL\r\n");

    if (rc == ERROR_SUCCESS)
    {
        /* RegQueryValueExW for ProductName. */
        WCHAR vbuf[128] = {0};
        DWORD vsz = sizeof(vbuf);
        DWORD vtype = 0;
        LONG q = RegQueryValueExW(hk, L"ProductName", NULL, &vtype, (BYTE*)vbuf, &vsz);
        SmokeOut("[registry_smoke] RegQueryValueExW(ProductName) = ");
        if (q == ERROR_SUCCESS && vsz > 0)
        {
            SmokeOut("PASS type=");
            OutDec((unsigned long long)vtype);
            SmokeOut(" sz=");
            OutDec((unsigned long long)vsz);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL rc=");
            OutDec((unsigned long long)q);
            SmokeOut("\r\n");
        }

        /* The built-in value is "DuetOS": UTF-16 for W, one byte a letter for A. */
        char abuf[32] = {0};
        DWORD asz = sizeof(abuf);
        const LONG qa = RegQueryValueExA(hk, "ProductName", NULL, NULL, (BYTE*)abuf, &asz);
        SmokeExpect(q == ERROR_SUCCESS && vsz == 14 && vbuf[0] == L'D' && vbuf[5] == L'S' && vbuf[6] == 0 &&
                        qa == ERROR_SUCCESS && asz == 7 && abuf[0] == 'D' && abuf[5] == 'S' && abuf[6] == 0,
                    "[registry_smoke] ProductName as UTF-16 and as bytes = PASS\r\n",
                    "[registry_smoke] ProductName as UTF-16 and as bytes = FAIL\r\n");

        /* RegQueryInfoKeyW. */
        DWORD num_subkeys = 0, max_subkey_len = 0, num_values = 0, max_value_name_len = 0;
        LONG i = RegQueryInfoKeyW(hk, NULL, NULL, NULL, &num_subkeys, &max_subkey_len, NULL, &num_values,
                                  &max_value_name_len, NULL, NULL, NULL);
        SmokeOut("[registry_smoke] RegQueryInfoKeyW            = ");
        if (i == ERROR_SUCCESS)
        {
            SmokeOut("PASS subkeys=");
            OutDec((unsigned long long)num_subkeys);
            SmokeOut(" values=");
            OutDec((unsigned long long)num_values);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL rc=");
            OutDec((unsigned long long)i);
            SmokeOut("\r\n");
        }

        /* RegEnumValueW — list value names. */
        DWORD enum_idx = 0;
        DWORD pass_count = 0;
        for (;;)
        {
            WCHAR name[64];
            DWORD name_sz = 64;
            LONG e = RegEnumValueW(hk, enum_idx, name, &name_sz, NULL, NULL, NULL, NULL);
            if (e != ERROR_SUCCESS)
                break;
            ++enum_idx;
            ++pass_count;
            if (enum_idx >= 16)
                break;
        }
        SmokeOut("[registry_smoke] RegEnumValueW iterated      = ");
        if (pass_count > 0)
        {
            SmokeOut("PASS count=");
            OutDec((unsigned long long)pass_count);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeFail("FAIL (no values)\r\n");
        }

        /* RegEnumKeyExW — list subkeys. */
        enum_idx = 0;
        pass_count = 0;
        for (;;)
        {
            WCHAR name[128];
            DWORD name_sz = 128;
            LONG e = RegEnumKeyExW(hk, enum_idx, name, &name_sz, NULL, NULL, NULL, NULL);
            if (e != ERROR_SUCCESS)
                break;
            ++enum_idx;
            ++pass_count;
            if (enum_idx >= 16)
                break;
        }
        SmokeOut("[registry_smoke] RegEnumKeyExW iterated      = ");
        if (pass_count > 0)
        {
            SmokeOut("PASS count=");
            OutDec((unsigned long long)pass_count);
            SmokeOut("\r\n");
        }
        else
        {
            SmokeOut("PASS (no subkeys, also OK)\r\n");
        }

        RegCloseKey(hk);
    }

    SmokeOut("[registry_smoke] done\r\n");
    SmokeFinish("ring3-registry-smoke");
}
