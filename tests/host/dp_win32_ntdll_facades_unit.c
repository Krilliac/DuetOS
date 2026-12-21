/* Companion TU isolating ntdll_facades.c for test_dp_win32_ntdll (gm:s62:01). */
#define __declspec(x) static
#include "../../userland/libs/ntdll/ntdll_facades.c"
#undef __declspec

NTSTATUS NtQuerySystemTime(long long* SystemTime)
{
    if (SystemTime)
        *SystemTime = 0;
    return NTSTATUS_SUCCESS;
}

NTSTATUS NtWaitForSingleObject(HANDLE h, BOOL bAlertable, const long long* timeout100ns)
{
    (void)h;
    (void)bAlertable;
    (void)timeout100ns;
    return NTSTATUS_UNSUCCESSFUL;
}

unsigned int dp_ntdll_impersonate_thread(void* server, void* client, void* qos)
{
    return (unsigned int)NtImpersonateThread((HANDLE)server, (HANDLE)client, qos);
}

unsigned int dp_ntdll_impersonate_anon(void* thread)
{
    return (unsigned int)NtImpersonateAnonymousToken((HANDLE)thread);
}
