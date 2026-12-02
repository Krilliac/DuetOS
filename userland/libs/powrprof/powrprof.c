/*
 * userland/libs/powrprof/powrprof.c — DuetOS Power Profile DLL (powrprof.dll).
 *
 * Satisfies WinRAR.exe (SetSuspendState) and modern Win32 power-state queries.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10390000).
 */

typedef unsigned char BYTE;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef int BOOL;
typedef int NTSTATUS;
typedef void* HANDLE;

#ifndef NULL
#define NULL ((void*)0)
#endif

static void pwr_zero(void* dst, ULONG n)
{
    volatile BYTE* p = (volatile BYTE*)dst;
    for (ULONG i = 0; i < n; ++i)
        p[i] = 0;
}

__declspec(dllexport) BYTE SetSuspendState(BYTE hibernate, BYTE force_critical, BYTE disable_wake_event)
{
    (void)hibernate;
    (void)force_critical;
    (void)disable_wake_event;
    /* Refuse host suspend safely. */
    return 0;
}

__declspec(dllexport) NTSTATUS CallNtPowerInformation(int level, void* in_buf, ULONG in_len, void* out_buf,
                                                      ULONG out_len)
{
    (void)in_buf;
    (void)in_len;
    if (out_buf && out_len > 0)
    {
        pwr_zero(out_buf, out_len);
        if (level == 11 /* ProcessorInformation */ && out_len >= 24)
        {
            /* PROCESSOR_POWER_INFORMATION = 6 x ULONG (24 bytes) per CPU */
            ULONG count = out_len / 24u;
            ULONG* recs = (ULONG*)out_buf;
            for (ULONG i = 0; i < count; ++i)
            {
                recs[i * 6 + 0] = i;    /* Number */
                recs[i * 6 + 1] = 3600; /* MaxMhz */
                recs[i * 6 + 2] = 3600; /* CurrentMhz */
                recs[i * 6 + 3] = 3600; /* MhzLimit */
                recs[i * 6 + 4] = 1;    /* MaxIdleState */
                recs[i * 6 + 5] = 0;    /* CurrentIdleState */
            }
        }
    }
    return 0; /* STATUS_SUCCESS */
}

__declspec(dllexport) DWORD PowerRegisterSuspendResumeNotification(DWORD flags, HANDLE recipient, HANDLE* reg_handle)
{
    (void)flags;
    (void)recipient;
    if (reg_handle)
        *reg_handle = (HANDLE)0x50575201ULL;
    return 0; /* ERROR_SUCCESS */
}

__declspec(dllexport) DWORD PowerUnregisterSuspendResumeNotification(HANDLE reg_handle)
{
    (void)reg_handle;
    return 0; /* ERROR_SUCCESS */
}

__declspec(dllexport) DWORD PowerGetActiveScheme(HANDLE user_root, void** active_policy_guid)
{
    (void)user_root;
    if (active_policy_guid)
        *active_policy_guid = NULL;
    /* Return ERROR_CALL_NOT_IMPLEMENTED so callers never pass a static ptr to LocalFree. */
    return 120u;
}

__declspec(dllexport) DWORD PowerReadACValueIndex(HANDLE root_key, const void* scheme, const void* subgroup,
                                                  const void* setting, DWORD* out_val)
{
    (void)root_key;
    (void)scheme;
    (void)subgroup;
    (void)setting;
    if (out_val)
        *out_val = 0;
    return 0;
}

__declspec(dllexport) DWORD PowerReadDCValueIndex(HANDLE root_key, const void* scheme, const void* subgroup,
                                                  const void* setting, DWORD* out_val)
{
    (void)root_key;
    (void)scheme;
    (void)subgroup;
    (void)setting;
    if (out_val)
        *out_val = 0;
    return 0;
}

__declspec(dllexport) BYTE GetPwrCapabilities(void* spc)
{
    if (!spc)
        return 0;
    pwr_zero(spc, 76);
    BYTE* b = (BYTE*)spc;
    b[0] = 1; /* PowerButtonPresent */
    b[7] = 1; /* SystemS5 */
    return 1;
}

__declspec(dllexport) BYTE IsPwrSuspendAllowed(void)
{
    return 0;
}

__declspec(dllexport) BYTE IsPwrHibernateAllowed(void)
{
    return 0;
}

__declspec(dllexport) BYTE IsPwrShutdownAllowed(void)
{
    return 1;
}

__declspec(dllexport) DWORD PowerDeterminePlatformRole(void)
{
    return 1u; /* PlatformRoleDesktop */
}

__declspec(dllexport) DWORD PowerDeterminePlatformRoleEx(ULONG version)
{
    (void)version;
    return 1u; /* PlatformRoleDesktop */
}
