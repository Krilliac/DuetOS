/* Companion TU isolating ntdll_info.c for test_dp_win32_ntdll (gm:s62:01). */
#define __declspec(x)
#include "../../userland/libs/ntdll/ntdll_info.c"
#undef __declspec

NTSTATUS NtQueryPerformanceCounter(long long* counter, long long* freq)
{
    if (counter)
        *counter = 0;
    if (freq)
        *freq = 1000000000LL;
    return NTSTATUS_SUCCESS;
}

NTSTATUS NtQuerySystemTime(long long* t)
{
    if (t)
        *t = 0;
    return NTSTATUS_SUCCESS;
}

NTSTATUS NtQueueApcThread(HANDLE h, void* fn, void* a1, void* a2, void* a3)
{
    (void)h;
    (void)fn;
    (void)a1;
    (void)a2;
    (void)a3;
    return NTSTATUS_SUCCESS;
}

unsigned int dp_ntdll_filter_token(void* existing, unsigned long flags, void* disable, void* privs, void* restricted,
                                   void** out_tok)
{
    return (unsigned int)NtFilterToken((HANDLE)existing, (ULONG)flags, disable, privs, restricted, (HANDLE*)out_tok);
}
