#include "ntdll_internal.h"

/*
 * userland/libs/ntdll/ntdll.c
 *
 * Freestanding DuetOS ntdll.dll — the foundational Windows
 * DLL. Retires the prior flat-stub rows for
 * ntdll.dll / __chkstk / Nt* / Zw* / Rtl* / Ldr*.
 *
 * Layout:
 *   1. __chkstk — x86_64 stack probe. Lives in chkstk.S; the
 *      page-walk mirrors the kernel-side bytecode thunk.
 *   2. Nt* primitives with real syscall bindings (NtClose,
 *      NtYield, NtDelay, NtQueryPerfCounter / SystemTime,
 *      NtTerminate{Process,Thread}, NtAllocateVirtualMemory,
 *      NtFreeVirtualMemory, NtSetEvent / ResetEvent,
 *      NtWaitForSingleObject, NtReleaseMutant).
 *   3. Nt* with no real backing — all forward to a single
 *      `NtReturnNotImpl` function returning
 *      STATUS_NOT_IMPLEMENTED (0xC00000BB).
 *   4. Zw* aliases emitted via lld-link /export:Zw=Nt (done
 *      in the build script — keeps one copy of each function
 *      but exposes both names).
 *   5. Rtl* — kernel32.dll equivalents, inlined here so we
 *      don't depend on kernel32 being loaded first.
 *   6. Ldr* — return STATUS_NOT_IMPLEMENTED.
 *
 * Build: tools/build/build-ntdll-dll.sh at /base:0x10060000.
 */

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned long ULONG;
typedef unsigned long long SIZE_T;
typedef unsigned long NTSTATUS; /* 32-bit on MSVC LLP64 */
typedef unsigned short wchar_t16;

#define NTSTATUS_SUCCESS 0x00000000UL
#define NTSTATUS_NOT_IMPLEMENTED 0xC00000BBUL
#define NTSTATUS_NO_MEMORY 0xC0000017UL
#define NTSTATUS_INVALID_PARAMETER 0xC000000DUL

#define NTDLL_NORETURN __attribute__((noreturn))
#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

/* ------------------------------------------------------------------
 * __chkstk lives in chkstk.S — real x86_64 stack-probe per the
 * Microsoft x64 ABI. Exported by the link script.
 * ------------------------------------------------------------------ */

/* ------------------------------------------------------------------
 * STATUS_NOT_IMPLEMENTED sink — every Nt / Zw / Ldr entry
 * without a real impl aliases to this via
 * /export:Name=NtReturnNotImpl.
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS NtReturnNotImpl(void)
{
    return NTSTATUS_NOT_IMPLEMENTED;
}

/* ------------------------------------------------------------------
 * Real Nt* primitives
 *
 * Native syscall bindings (same as kernel32.dll's Win32 calls —
 * Nt* is just the NT ABI underneath):
 *   SYS_EXIT         = 0  — NtTerminateProcess / Thread / NtContinue
 *   SYS_YIELD        = 3  — NtYieldExecution
 *   SYS_FILE_CLOSE   = 22 — NtClose
 *   SYS_VM_ALLOCATE  = 148 — NtAllocateVirtualMemory
 *   SYS_VM_FREE      = 149 — NtFreeVirtualMemory
 *   SYS_VM_PROTECT   = 150 — NtProtectVirtualMemory
 *   SYS_EVENT_SET    = 31 — NtSetEvent
 *   SYS_EVENT_RESET  = 32 — NtResetEvent
 *   SYS_EVENT_WAIT   = 33 / SYS_MUTEX_WAIT = 26 / SYS_SEM_WAIT = 53 /
 *                    SYS_THREAD_WAIT = 54 — NtWaitForSingleObject
 *   SYS_MUTEX_RELEASE= 27 — NtReleaseMutant
 *   SYS_GETTIME_FT   = 17 — NtQuerySystemTime
 *   SYS_NOW_NS       = 18 — NtQueryPerformanceCounter
 *   SYS_SLEEP_MS     = 19 — NtDelayExecution (millisecond delay)
 *   SYS_GETLASTERROR = 9, SYS_SETLASTERROR = 10 — Rtl* aliases
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS NtClose(HANDLE h)
{
    if (h == (HANDLE)0 || h == (HANDLE)(long long)-1)
        return NTSTATUS_INVALID_HANDLE;

    long long rv;
    const long long syscall_number = ntdll_has_job_handle_tag(h) ? 168 : 22; /* SYS_JOB_CLOSE / SYS_FILE_CLOSE */
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(syscall_number), "D"((long long)h) : "memory");
    if (rv < 0)
        return NTSTATUS_INVALID_HANDLE;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtYieldExecution(void)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)3) : "memory");
    return NTSTATUS_SUCCESS;
}

/* Relative NT timeout (negative, 100 ns units) to milliseconds, rounded up so
 * that a wait is never cut short. NULL means INFINITE. A positive value is an
 * absolute time, which is approximated as "already due". */
unsigned long long ntdll_timeout_ms(const long long* timeout100ns)
{
    if (timeout100ns == (const long long*)0)
        return 0xFFFFFFFFull;
    if (*timeout100ns >= 0)
        return 0;
    const unsigned long long ms = (0ull - (unsigned long long)*timeout100ns + 9999ull) / 10000ull;
    return ms > 0xFFFFFFFEull ? 0xFFFFFFFEull : ms;
}

/* SYS_WAIT_MULTI (48), with the queued APCs run when they end the wait. */
NTSTATUS ntdll_wait_multi(ULONG count, const HANDLE* handles, int wait_all, int alertable, unsigned long long ms)
{
    /* 0x40000000 = kWaitModeAlertable in kernel wait_syscall.h. */
    const long long mode = (alertable ? 0x40000000LL : 0LL) | (wait_all ? 1LL : 0LL);
    long long rv;
    register long long r10_reg __asm__("r10") = (long long)ms;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)48), "D"((long long)count), "S"((long long)handles), "d"(mode), "r"(r10_reg)
                     : "memory");
    if (rv < 0)
        return (NTSTATUS)0xC0000008; /* STATUS_INVALID_HANDLE */
    if (rv == 0xC0)
        (void)ntdll_run_user_apcs();
    return (NTSTATUS)rv; /* index, abandoned, user APC, alerted or timeout */
}

/* NtDelayExecution(bAlertable=rcx, DelayInterval=rdx).
 * DelayInterval is a pointer to LARGE_INTEGER (100 ns units).
 * Negative value = relative; positive = absolute. v0 converts
 * relative intervals to milliseconds and issues SYS_SLEEP_MS;
 * absolute times are approximated as a zero-delay yield. */
__declspec(dllexport) NTSTATUS NtDelayExecution(BOOL bAlertable, const long long* DelayInterval)
{
    if (DelayInterval == (const long long*)0)
        return NtYieldExecution();
    const unsigned long long ms = ntdll_timeout_ms(DelayInterval);
    if (bAlertable)
    {
        const NTSTATUS st = ntdll_wait_multi(0, (const HANDLE*)0, 0, 1, ms);
        return st == NTSTATUS_TIMEOUT ? NTSTATUS_SUCCESS : st;
    }
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)19), "D"((long long)ms) : "memory");
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtQueryPerformanceCounter(long long* counter, long long* freq)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)18) : "memory");
    if (counter != (long long*)0)
        *counter = rv;
    if (freq != (long long*)0)
        *freq = 1000000000LL; /* 1 GHz — pairs with SYS_NOW_NS returning ns. */
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtQuerySystemTime(long long* SystemTime)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)17) : "memory");
    if (SystemTime != (long long*)0)
        *SystemTime = rv;
    return NTSTATUS_SUCCESS;
}

/* NtTerminateProcess: kill an entire process (every thread).
 *   hProcess = (HANDLE)-1 → self-process, every sibling thread
 *              brought down before the calling thread exits.
 *   hProcess = foreign Win32 process handle from NtOpenProcess
 *              → SYS_PROCESS_TERMINATE (cap-gated on kCapDebug).
 * Self path is [[noreturn]]; foreign path returns the count of
 * tasks signalled (NTSTATUS_SUCCESS proxy — caller usually
 * ignores it). */
__declspec(dllexport) NTSTATUS NtTerminateProcess(HANDLE hProcess, NTSTATUS exit_status)
{
    long long status;
    /* SYS_PROCESS_TERMINATE = 145. Self-handle is -1; the
     * kernel's self path calls SchedExit and never returns, so
     * the asm below uses a non-noreturn pattern but the self
     * branch effectively never falls through. */
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)145), "D"((long long)hProcess), "S"((long long)exit_status)
                     : "memory");
    return (NTSTATUS)status;
}

/* NtTerminateThread:
 *   hThread = (HANDLE)-2 → self-thread, equivalent to SYS_EXIT.
 *   hThread = local thread handle from CreateThread →
 *              SYS_THREAD_TERMINATE, no extra cap.
 *   hThread = foreign thread handle from NtOpenThread →
 *              SYS_THREAD_TERMINATE, cap-gated on kCapDebug.
 * Self path is effectively [[noreturn]]. */
__declspec(dllexport) NTSTATUS NtTerminateThread(HANDLE hThread, NTSTATUS exit_status)
{
    long long status;
    /* SYS_THREAD_TERMINATE = 146. */
    __asm__ volatile("int $0x80"
                     : "=a"(status)
                     : "a"((long long)146), "D"((long long)hThread), "S"((long long)exit_status)
                     : "memory");
    return (NTSTATUS)status;
}

/* NtContinue — resume execution from a Microsoft CONTEXT. With
 * the T6-02 SEH engine this is real: RtlRestoreContext loads every
 * register and jumps to context->Rip. Used by exception handlers
 * (and KiUserExceptionDispatcher's ContinueExecution path) to
 * return to the interrupted code. Does not return. bTestAlert
 * (deliver a pending APC first) is a no-op — no alertable APC
 * delivery on this path in v0. */
__declspec(dllexport) NTDLL_NORETURN NTSTATUS NtContinue(void* context, BOOL bTestAlert)
{
    (void)bTestAlert;
    if (context != (void*)0)
        RtlRestoreContext(context, (void*)0); /* noreturn */
    /* Null context: nothing to resume — terminate. */
    __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)0));
    DUET_USER_TRAP_UNREACHABLE();
}

/* NtAllocateVirtualMemory — honours hProcess (NtCurrentProcess()
 * = -1 for self; foreign Win32 process handle gated on
 * kCapDebug). Routes through SYS_VM_ALLOCATE = 148 which lands
 * a fresh user-VA range with the requested protection (W^X
 * silently downgrades RWX to RW + NX).
 *
 * Args (rdi=op-handle, rsi=hint, rdx=size, r10=type, r8=protect, r9=&out_base). */
__declspec(dllexport) NTSTATUS NtAllocateVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T ZeroBits,
                                                       SIZE_T* RegionSize, ULONG AllocationType, ULONG Protect)
{
    (void)ZeroBits;
    if (RegionSize == (SIZE_T*)0 || BaseAddress == (void**)0)
        return NTSTATUS_INVALID_PARAMETER;
    long long hint = (long long)*BaseAddress;
    long long sz = (long long)*RegionSize;
    long long out_base = 0;
    long long status;
    __asm__ volatile("mov %[allocation_type], %%r10\n\t"
                     "mov %[protect], %%r8\n\t"
                     "mov %[out_base], %%r9\n\t"
                     "int $0x80"
                     : "=a"(status)
                     : "a"((long long)148), "D"((long long)hProcess), "S"(hint),
                       "d"(sz), [allocation_type] "r"((long long)AllocationType), [protect] "r"((long long)Protect),
                       [out_base] "r"((long long)&out_base)
                     : "r10", "r8", "r9", "rcx", "r11", "memory");
    if (status != 0)
        return (NTSTATUS)status;
    *BaseAddress = (void*)out_base;
    /* *RegionSize stays as-passed — v0 honours exactly what was
     * asked, page-aligned upward inside the kernel. */
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS ZwAllocateVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T ZeroBits,
                                                       SIZE_T* RegionSize, ULONG AllocationType, ULONG Protect)
{
    return NtAllocateVirtualMemory(hProcess, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
}

__declspec(dllexport) NTSTATUS NtFreeVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                   ULONG FreeType)
{
    if (BaseAddress == (void**)0 || RegionSize == (SIZE_T*)0)
        return NTSTATUS_INVALID_PARAMETER;
    long long va = (long long)*BaseAddress;
    long long sz = (long long)*RegionSize;
    long long status;
    __asm__ volatile("mov %[free_type], %%r10\n\t"
                     "int $0x80"
                     : "=a"(status)
                     : "a"((long long)149), "D"((long long)hProcess), "S"(va),
                       "d"(sz), [free_type] "r"((long long)FreeType)
                     : "r10", "rcx", "r11", "memory");
    return (NTSTATUS)status;
}

__declspec(dllexport) NTSTATUS ZwFreeVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                   ULONG FreeType)
{
    return NtFreeVirtualMemory(hProcess, BaseAddress, RegionSize, FreeType);
}

/* NtProtectVirtualMemory — change page protection on an
 * already-mapped range. v0 honours self + foreign (cap-gated).
 * A base inside a VirtualAlloc region goes through the region
 * tracker (same code as VirtualProtect); other ranges are probed
 * page-by-page before any change. W^X is enforced either way. */
__declspec(dllexport) NTSTATUS NtProtectVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                      ULONG NewProtect, ULONG* OldProtect)
{
    if (BaseAddress == (void**)0 || RegionSize == (SIZE_T*)0)
        return NTSTATUS_INVALID_PARAMETER;
    long long va = (long long)*BaseAddress;
    long long sz = (long long)*RegionSize;
    long long status;
    __asm__ volatile("mov %[new_protect], %%r10\n\t"
                     "mov %[old_protect], %%r8\n\t"
                     "int $0x80"
                     : "=a"(status)
                     : "a"((long long)150), "D"((long long)hProcess), "S"(va),
                       "d"(sz), [new_protect] "r"((long long)NewProtect), [old_protect] "r"((long long)OldProtect)
                     : "r10", "r8", "rcx", "r11", "memory");
    return (NTSTATUS)status;
}

__declspec(dllexport) NTSTATUS ZwProtectVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                      ULONG NewProtect, ULONG* OldProtect)
{
    return NtProtectVirtualMemory(hProcess, BaseAddress, RegionSize, NewProtect, OldProtect);
}

__declspec(dllexport) NTSTATUS NtSetEvent(HANDLE h, long* previous_state)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)31), "D"((long long)h) : "memory");
    if (previous_state != (long*)0)
        *previous_state = 0;
    return rv == 0 ? NTSTATUS_SUCCESS : NTSTATUS_INVALID_PARAMETER;
}

__declspec(dllexport) NTSTATUS NtResetEvent(HANDLE h, long* previous_state)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)32), "D"((long long)h) : "memory");
    if (previous_state != (long*)0)
        *previous_state = 0;
    return rv == 0 ? NTSTATUS_SUCCESS : NTSTATUS_INVALID_PARAMETER;
}

/* NtReleaseMutant -> SYS_MUTEX_RELEASE (27). */
__declspec(dllexport) NTSTATUS NtReleaseMutant(HANDLE h, long* previous_count)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)27), "D"((long long)h) : "memory");
    if (previous_count != (long*)0)
        *previous_count = 0;
    return rv == 0 ? NTSTATUS_SUCCESS : NTSTATUS_INVALID_PARAMETER;
}

/* ------------------------------------------------------------------
 * NtCreateMutant / NtOpenMutant / NtReleaseMutant — Win32 mutexes.
 *
 * Mutant is the NT-internal name for what Win32 calls a mutex.
 * Without a name NtCreateMutant forwards to SYS_MUTEX_CREATE. With one,
 * it and NtOpenMutant go to SYS_NAMED_KOBJ_OPEN_OR_CREATE (185), the
 * same table that kernel32 CreateMutexW uses.
 * OBJECT_ATTRIBUTES->ObjectName carries the UNICODE_STRING; ASCII
 * subset only (matches kernel32 CreateMutexW path).
 * ------------------------------------------------------------------ */

/* The object name as ASCII: 1 = copied, 0 = no name, -1 = a name the kernel
 * cannot hold. It is refused, not cut or masked: that could be the name of
 * another object. *attributes gets the OBJ_* flags.
 *
 * UNICODE_STRING / OBJECT_ATTRIBUTES layouts are inlined here so
 * this helper can live above the full typedefs further down in the
 * TU; field order matches the Win32 ABI exactly. */
// GAP: an NT path ("\BaseNamedObjects\X") is taken as it is and does not meet the Win32 name "X" - revisit with an object directory
static int ntdll_object_name(void* object_attributes, char name[64], unsigned long* attributes)
{
    typedef struct
    {
        unsigned short Length;
        unsigned short MaximumLength;
        unsigned short* Buffer;
    } _OA_UniStr;
    typedef struct
    {
        unsigned long Length;
        void* RootDirectory;
        _OA_UniStr* ObjectName;
        unsigned long Attributes;
        void* SecurityDescriptor;
        void* SecurityQualityOfService;
    } _OA_View;
    if (object_attributes == (void*)0)
        return 0;
    const _OA_View* oa = (const _OA_View*)object_attributes;
    if (oa->ObjectName == (_OA_UniStr*)0 || oa->ObjectName->Buffer == (unsigned short*)0 || oa->ObjectName->Length == 0)
        return 0;
    const unsigned int chars = oa->ObjectName->Length / 2u;
    if (chars == 0u || chars > 63u)
        return -1;
    for (unsigned int i = 0; i < chars; ++i)
    {
        const unsigned short c = oa->ObjectName->Buffer[i];
        if (c == 0u || c >= 0x7Fu)
            return -1;
        name[i] = (char)c;
    }
    name[chars] = 0;
    *attributes = oa->Attributes;
    return 1;
}

#ifndef DUETOS_NTDLL_HOST_TEST
static long long ntdll_sys_named_kobj(unsigned int type, const char* name, unsigned long long init, int open_only)
{
    long long rv;
    register long long r10 __asm__("r10") = (long long)init;
    register long long r8 __asm__("r8") = open_only;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)185), "D"((long long)type), "S"((long long)name), "d"((long long)64), "r"(r10),
                       "r"(r8)
                     : "memory");
    return rv;
}
#endif

/* type: 0=mutex, 1=event, 2=semaphore. The handle, or 0 (the caller reports
 * STATUS_OBJECT_NAME_NOT_FOUND) on a miss or a bad name. */
static long long ntdll_named_kobj_open(unsigned int type, void* object_attributes)
{
    char name[64];
    unsigned long attributes = 0;
    if (ntdll_object_name(object_attributes, name, &attributes) <= 0)
        return 0;
    return ntdll_sys_named_kobj(type, name, 0, 1);
}

int ntdll_create_named(unsigned int kind, void* object_attributes, unsigned long long init, HANDLE* out,
                       NTSTATUS* status)
{
    char name[64];
    unsigned long attributes = 0;
    const int named = ntdll_object_name(object_attributes, name, &attributes);
    if (named == 0)
        return 0;
    if (named < 0)
    {
        *status = (NTSTATUS)0xC0000033; /* STATUS_OBJECT_NAME_INVALID */
        return 1;
    }
    /* 0x100: bit 31 of the handle reports an object that was already there. */
    const long long rv = ntdll_sys_named_kobj(kind | 0x100u, name, init, 0);
    if (rv <= 0)
    {
        *status = (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED */
        return 1;
    }
    const HANDLE handle = (HANDLE)(rv & 0x7FFFFFFFLL);
    const int existed = (rv & 0x80000000LL) != 0;
    if (existed && (attributes & 0x80u /* OBJ_OPENIF */) == 0)
    {
        (void)NtClose(handle);
        *status = (NTSTATUS)0xC0000035; /* STATUS_OBJECT_NAME_COLLISION */
        return 1;
    }
    *out = handle;
    *status = existed ? (NTSTATUS)0x40000000 /* STATUS_OBJECT_NAME_EXISTS */ : NTSTATUS_SUCCESS;
    return 1;
}

__declspec(dllexport) NTSTATUS NtCreateMutant(HANDLE* MutantHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                              BOOL InitialOwner)
{
    (void)DesiredAccess;
    if (MutantHandle == (HANDLE*)0)
        return NTSTATUS_INVALID_PARAMETER;
    NTSTATUS status;
    if (ntdll_create_named(0, ObjectAttributes, InitialOwner ? 1u : 0u, MutantHandle, &status))
        return status;
    long long handle;
    /* SYS_MUTEX_CREATE = 25. rdi = bInitialOwner. */
    __asm__ volatile("int $0x80" : "=a"(handle) : "a"((long long)25), "D"((long long)InitialOwner) : "memory");
    if (handle < 0)
        return NTSTATUS_NO_MEMORY;
    *MutantHandle = (HANDLE)handle;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS ZwCreateMutant(HANDLE* MutantHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                              BOOL InitialOwner)
{
    return NtCreateMutant(MutantHandle, DesiredAccess, ObjectAttributes, InitialOwner);
}

__declspec(dllexport) NTSTATUS NtOpenMutant(HANDLE* MutantHandle, ULONG DesiredAccess, void* ObjectAttributes)
{
    (void)DesiredAccess;
    if (MutantHandle == (HANDLE*)0)
        return NTSTATUS_INVALID_PARAMETER;
    const long long handle = ntdll_named_kobj_open(0, ObjectAttributes);
    if (handle <= 0)
        return (NTSTATUS)0xC0000034; /* STATUS_OBJECT_NAME_NOT_FOUND */
    *MutantHandle = (HANDLE)handle;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS ZwOpenMutant(HANDLE* MutantHandle, ULONG DesiredAccess, void* ObjectAttributes)
{
    return NtOpenMutant(MutantHandle, DesiredAccess, ObjectAttributes);
}

/* ------------------------------------------------------------------
 * NtCreateEvent / NtOpenEvent — Win32 events.
 *
 * EVENT_TYPE: 0 = NotificationEvent (manual reset),
 *             1 = SynchronizationEvent (auto reset).
 *
 * Maps to SYS_EVENT_CREATE which takes (bManualReset,
 * bInitialState), or to the named-object table when there is a name.
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtCreateEvent(HANDLE* EventHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                             ULONG EventType, BOOL InitialState)
{
    (void)DesiredAccess;
    if (EventHandle == (HANDLE*)0)
        return NTSTATUS_INVALID_PARAMETER;
    NTSTATUS status;
    if (ntdll_create_named(1, ObjectAttributes, (EventType == 0 ? 1u : 0u) | (InitialState ? 2u : 0u), EventHandle,
                           &status))
        return status;
    long long handle;
    /* SYS_EVENT_CREATE = 30. rdi = bManualReset, rsi = bInitialState. */
    const long long manual_reset = (EventType == 0) ? 1 : 0;
    __asm__ volatile("int $0x80"
                     : "=a"(handle)
                     : "a"((long long)30), "D"(manual_reset), "S"((long long)InitialState)
                     : "memory");
    if (handle < 0)
        return NTSTATUS_NO_MEMORY;
    *EventHandle = (HANDLE)handle;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS ZwCreateEvent(HANDLE* EventHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                             ULONG EventType, BOOL InitialState)
{
    return NtCreateEvent(EventHandle, DesiredAccess, ObjectAttributes, EventType, InitialState);
}

__declspec(dllexport) NTSTATUS NtOpenEvent(HANDLE* EventHandle, ULONG DesiredAccess, void* ObjectAttributes)
{
    (void)DesiredAccess;
    if (EventHandle == (HANDLE*)0)
        return NTSTATUS_INVALID_PARAMETER;
    const long long handle = ntdll_named_kobj_open(1, ObjectAttributes);
    if (handle <= 0)
        return (NTSTATUS)0xC0000034;
    *EventHandle = (HANDLE)handle;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS ZwOpenEvent(HANDLE* EventHandle, ULONG DesiredAccess, void* ObjectAttributes)
{
    return NtOpenEvent(EventHandle, DesiredAccess, ObjectAttributes);
}

/* NtReleaseMutant -> SYS_MUTEX_RELEASE (27). The existing
 * NtReleaseMutant thunk lives further down in this file —
 * declared here as a forward so the create/open block reads
 * cohesively without scrolling. */

/* NtWaitForSingleObject — dispatch by handle range (same as
 * kernel32!WaitForSingleObject). */
__declspec(dllexport) NTSTATUS NtWaitForSingleObject(HANDLE h, BOOL bAlertable, const long long* timeout100ns)
{
    unsigned long long handle = (unsigned long long)h;
    const unsigned long long low_tag = handle & 0xFFFULL;
    const int opaque_kobj = handle <= 0x7FFFFFFFULL && (handle >> 12) != 0;
    long long syscall_num;
    /* Mutex / event / semaphore handles carry a non-zero generation in
     * bits 12..30 and a type+identity tag in the low 12 bits. Preserve the
     * full value for the syscall; classify only valid positive opaque tokens. */
    if (opaque_kobj && low_tag > 0x200ULL && low_tag < 0x240ULL)
        syscall_num = 26; /* SYS_MUTEX_WAIT */
    else if (opaque_kobj && low_tag > 0x300ULL && low_tag < 0x380ULL)
        syscall_num = 33; /* SYS_EVENT_WAIT */
    else if (opaque_kobj && low_tag > 0x500ULL && low_tag < 0x540ULL)
        syscall_num = 53; /* SYS_SEM_WAIT */
    else if (handle >= 0x400 && handle < 0x440)
        syscall_num = 54; /* SYS_THREAD_WAIT */
    else if ((opaque_kobj && low_tag >= 0x700ULL && low_tag < 0x708ULL) || (handle >= 0x800 && handle < 0x808) ||
             handle >= ~1ULL)
        syscall_num = 48; /* process, foreign thread, current process / thread: SYS_WAIT_MULTI only */
    else
        return NTSTATUS_SUCCESS; /* Unknown — pseudo-signal. */
    const unsigned long long ms = ntdll_timeout_ms(timeout100ns);
    if (bAlertable || syscall_num == 48)
        return ntdll_wait_multi(1, &h, 0, bAlertable, ms);
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(syscall_num), "D"((long long)h), "S"((long long)ms) : "memory");
    return (NTSTATUS)rv;
}
