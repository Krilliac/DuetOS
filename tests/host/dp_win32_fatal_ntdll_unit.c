/* Companion TU isolating ntdll_dispatch.c and the NtContinue terminator of
 * ntdll.c for test_dp_win32_fatal_exit. The unwind helpers are never reached:
 * every context below has Rip == 0. */
#define __declspec(x)
#include "../../userland/libs/ntdll/ntdll_dispatch.c"
#include "../../userland/libs/ntdll/ntdll.c"
#undef __declspec

void* RtlLookupFunctionEntry(unsigned long long pc, unsigned long long* base, void* history)
{
    (void)pc;
    (void)base;
    (void)history;
    return 0;
}

void* RtlVirtualUnwind(unsigned long type, unsigned long long base, unsigned long long pc, void* fe, void* ctx,
                       void** hdata, unsigned long long* frame, void* pointers)
{
    (void)type;
    (void)base;
    (void)pc;
    (void)fe;
    (void)ctx;
    (void)hdata;
    (void)frame;
    (void)pointers;
    return 0;
}

unsigned char RtlpReadUnwindHandler(unsigned long long base, unsigned long long pc, void* fe, void* ctx, void** handler,
                                    void** hdata, unsigned long long* frame)
{
    (void)base;
    (void)pc;
    (void)fe;
    (void)ctx;
    (void)handler;
    (void)hdata;
    (void)frame;
    return 0;
}

void RtlRestoreContext(void* ctx, void* rec)
{
    (void)ctx;
    (void)rec;
    __builtin_trap();
}

unsigned int ntdll_run_user_apcs(void)
{
    return 0;
}

int dp_ntdll_wait(unsigned long long handle)
{
    const long long poll = 0;
    return NtWaitForSingleObject((HANDLE)handle, 0, &poll);
}

/* NtOpenEvent (is_event) or NtOpenMutant on `chars` units of `name`. */
unsigned int dp_ntdll_open_named(int is_event, const unsigned short* name, unsigned chars)
{
    struct
    {
        unsigned short Length;
        unsigned short MaximumLength;
        const unsigned short* Buffer;
    } us = {(unsigned short)(chars * 2u), (unsigned short)(chars * 2u), name};
    struct
    {
        unsigned long Length;
        void* RootDirectory;
        void* ObjectName;
        unsigned long Attributes;
        void* SecurityDescriptor;
        void* SecurityQualityOfService;
    } oa = {sizeof(oa), 0, &us, 0, 0, 0};
    HANDLE handle = 0;
    return (unsigned int)(is_event ? NtOpenEvent(&handle, 0, &oa) : NtOpenMutant(&handle, 0, &oa));
}

/* which: 0 second chance, 1 unhandled first chance, 2 RtlUnwindEx with no
 * continuation, 3 NtContinue(NULL). */
void dp_fatal_ntdll(int which, unsigned int code)
{
    static unsigned char rec[152] __attribute__((aligned(16)));
    static unsigned char ctx[1232] __attribute__((aligned(16)));
    *(unsigned int*)rec = code;
    if (which == 0)
        NtRaiseException(rec, ctx, 0);
    else if (which == 1)
        KiUserExceptionDispatcherImpl(rec, ctx);
    else if (which == 2)
        RtlUnwindEx(0, 0, rec, 0, ctx, 0);
    else
        NtContinue(0, 0);
}
