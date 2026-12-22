#include "ntdll_internal.h"

#include "../common/duet_security_acl.h"

/* ------------------------------------------------------------------
 * NT misc sync + APC + event extras + token write surface
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtPulseEvent(HANDLE EventHandle, long* PreviousState)
{
    long long rv1, rv2;
    __asm__ volatile("int $0x80" : "=a"(rv1) : "a"((long long)31), "D"((long long)EventHandle) : "memory");
    __asm__ volatile("int $0x80" : "=a"(rv2) : "a"((long long)32), "D"((long long)EventHandle) : "memory");
    if (PreviousState != (long*)0)
        *PreviousState = 0;
    if (rv1 != 0 || rv2 != 0)
        return (NTSTATUS)0xC0000008;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtClearEvent(HANDLE EventHandle)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)32), "D"((long long)EventHandle) : "memory");
    return rv == 0 ? NTSTATUS_SUCCESS : (NTSTATUS)0xC0000008;
}

__declspec(dllexport) NTSTATUS NtQueryEvent(HANDLE EventHandle, ULONG EventInformationClass, void* EventInformation,
                                            ULONG EventInformationLength, ULONG* ReturnLength)
{
    (void)EventHandle;
    (void)EventInformationClass;
    if (EventInformation == (void*)0 || EventInformationLength < 8)
        return NTSTATUS_INVALID_PARAMETER;
    unsigned char* out = (unsigned char*)EventInformation;
    for (unsigned i = 0; i < 8; ++i)
        out[i] = 0;
    if (ReturnLength != (ULONG*)0)
        *ReturnLength = 8;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtSignalAndWaitForSingleObject(HANDLE ObjectToSignal, HANDLE WaitableObject,
                                                              BOOL Alertable, void* Time)
{
    /* Mutex / event / semaphore on both sides: SYS_WIN32_EXT_OP op 10
     * (SignalAndWait) signals and waits in one kernel call. Both handles
     * are validated first, and a manual-reset event pulse that lands
     * between the halves still releases the waiter (the kernel
     * snapshots the event's set epoch before signalling). Other wait
     * targets (thread handles) and alertable waits take the two-step
     * path below, which is still safe for level-triggered objects. */
    unsigned long long sig_handle = (unsigned long long)ObjectToSignal;
    unsigned sig_low_tag = (unsigned)sig_handle & 0xFFFu;
    unsigned sig_generation = (unsigned)sig_handle >> 12;
    int sig_is_opaque = sig_handle != 0 && sig_handle <= 0x7FFFFFFFu && sig_generation != 0;
    if (!Alertable)
    {
        unsigned long long ms;
        if (Time == (void*)0)
            ms = 0xFFFFFFFFull; /* INFINITE */
        else if (*(const long long*)Time < 0)
            ms = (unsigned long long)(-*(const long long*)Time) / 10000ULL;
        else
            ms = 0; /* absolute deadline: approximated as a poll, as NtWaitForSingleObject does */
        if (ms > 0xFFFFFFFEull && Time != (void*)0)
            ms = 0xFFFFFFFEull;
        register long long r10 __asm__("r10") = (long long)ms;
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)240), /* SYS_WIN32_EXT_OP */
                           "D"((long long)10), "S"((long long)sig_handle), "d"((long long)WaitableObject), "r"(r10)
                         : "memory");
        if (rv == 0 || rv == 0x80 || rv == 0x102)
            return (NTSTATUS)rv; /* STATUS_SUCCESS / STATUS_ABANDONED / STATUS_TIMEOUT */
        if (rv == 0x12A)
            return (sig_is_opaque && sig_low_tag > 0x200u && sig_low_tag < 0x240u)
                       ? (NTSTATUS)0xC0000046  /* STATUS_MUTANT_NOT_OWNED */
                       : (NTSTATUS)0xC0000047; /* STATUS_SEMAPHORE_LIMIT_EXCEEDED */
    }
    long long sig_status = 0;
    if (sig_is_opaque && sig_low_tag > 0x200u && sig_low_tag < 0x240u)
        __asm__ volatile("int $0x80"
                         : "=a"(sig_status)
                         : "a"((long long)27), "D"((long long)ObjectToSignal)
                         : "memory");
    else if (sig_is_opaque && sig_low_tag > 0x300u && sig_low_tag < 0x380u)
        __asm__ volatile("int $0x80"
                         : "=a"(sig_status)
                         : "a"((long long)31), "D"((long long)ObjectToSignal)
                         : "memory");
    else if (sig_is_opaque && sig_low_tag > 0x500u && sig_low_tag < 0x540u)
    {
        /* SYS_SEM_RELEASE returns the previous count (>= 0) on success. */
        __asm__ volatile("int $0x80"
                         : "=a"(sig_status)
                         : "a"((long long)52), /* SYS_SEM_RELEASE */
                           "D"((long long)ObjectToSignal), "S"((long long)1)
                         : "memory");
        if (sig_status >= 0)
            sig_status = 0;
    }
    if (sig_status != 0)
        return (NTSTATUS)0xC0000008;
    return NtWaitForSingleObject(WaitableObject, Alertable, (const long long*)Time);
}

/* NtQueueApcThread / NtQueueApcThreadEx — route user-mode APCs
 * through the kernel-resident queue (SYS_QUEUE_USER_APC = 187).
 * The native Win32 contract: ApcRoutine is invoked as
 *   ApcRoutine(NormalContext, SystemArgument1, SystemArgument2)
 * when the target enters an alertable wait. The kernel queue
 * stores all three values verbatim (see Process::ApcSlot) so a
 * future drain path can replay the full three-arg call; today's
 * kernel32!win32_drain_apc_queue still calls the pfn with the
 * single-arg PAPCFUNC convention (NormalContext only) but that
 * is a userland-shim concern, not a kernel ABI gap.
 *
 * Returns STATUS_SUCCESS on success, STATUS_NOT_IMPLEMENTED
 * when the kernel refuses (-1): unknown / dead tid, full queue, or a
 * cross-process target without kCapDebug. A foreign thread handle
 * from NtOpenThread (kCapDebug) is accepted and the APC lands in the
 * target process's queue. The thread handle is opaque; v0 takes the
 * low 32 bits as the target tid, the same convention
 * kernel32!QueueUserAPC uses.
 */
__declspec(dllexport) NTSTATUS NtQueueApcThread(HANDLE ThreadHandle, void* ApcRoutine, void* NormalContext,
                                                void* SystemArgument1, void* SystemArgument2)
{
    if (ApcRoutine == (void*)0)
        return (NTSTATUS)0xC000000DL; /* STATUS_INVALID_PARAMETER */
    long long target_tid = (long long)(unsigned long long)ThreadHandle;
    register long long r10 __asm__("r10") = (long long)SystemArgument1;
    register long long r8 __asm__("r8") = (long long)SystemArgument2;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)187), /* SYS_QUEUE_USER_APC */
                       "D"(target_tid), "S"((long long)ApcRoutine), "d"((long long)NormalContext), "r"(r10), "r"(r8)
                     : "memory");
    if (rv != 0)
        return (NTSTATUS)0xC0000002L; /* STATUS_NOT_IMPLEMENTED — caller falls back */
    return (NTSTATUS)0;
}

__declspec(dllexport) NTSTATUS NtQueueApcThreadEx(HANDLE ThreadHandle, HANDLE ReserveHandle, void* ApcRoutine,
                                                  void* NormalContext, void* SystemArgument1, void* SystemArgument2)
{
    (void)ReserveHandle;
    return NtQueueApcThread(ThreadHandle, ApcRoutine, NormalContext, SystemArgument1, SystemArgument2);
}

__declspec(dllexport) NTSTATUS NtAlertThread(HANDLE ThreadHandle)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)56) /* SYS_NT_INVOKE */, "D"((long long)0x0070) /* NtAlertThread */,
                       "S"((long long)(unsigned long long)ThreadHandle)
                     : "memory");
    return (NTSTATUS)rv;
}

__declspec(dllexport) NTSTATUS NtCallbackReturn(void* OutputBuffer, ULONG OutputLength, NTSTATUS Status)
{
    (void)OutputBuffer;
    (void)OutputLength;
    return Status;
}

/* ------------------------------------------------------------------
 * Token write / query surface (E-S17).
 *
 * Every answer here comes from one userland token view: the default
 * non-elevated snapshot the shared security engine
 * (../common/duet_security_acl.h) builds, which is the same token
 * advapi32's CheckTokenMembership / AccessCheck / GetTokenInformation
 * evaluate. The kernel CapSet stays the real gate on every effect;
 * these calls only answer questions a PE asks before deciding for
 * itself (an RPC or service PE authorising its client), so they must
 * never answer "yes" to something the token does not hold.
 *
 * Writes that would lower a token (drop groups, set a lower integrity
 * level) have no backing store, so they fail instead of reporting a
 * reduction that did not happen: a sandbox shim that believes it
 * lowered its child would launch it with full authority.
 * ------------------------------------------------------------------ */
#define NTDLL_STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002UL)
#define NTDLL_STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023UL)
#define NTDLL_STATUS_INVALID_SID ((NTSTATUS)0xC0000078UL)
#define NTDLL_STATUS_INVALID_SECURITY_DESCR ((NTSTATUS)0xC0000079UL)

/* PRIVILEGE_SET header is PrivilegeCount + Control (two ULONGs), then
 * LUID_AND_ATTRIBUTES[PrivilegeCount] of 12 bytes each. */
#define NTDLL_PRIVILEGE_SET_HEADER_BYTES 8u
#define NTDLL_LUID_AND_ATTRIBUTES_BYTES 12u
#define NTDLL_PRIVILEGE_SET_ALL_NECESSARY 1u
#define NTDLL_SE_PRIVILEGE_USED_FOR_ACCESS 0x80000000u
/* Local bound on a caller-supplied PrivilegeCount; Windows defines far
 * fewer privileges than this, so a larger count is malformed input. */
#define NTDLL_PRIVILEGE_CHECK_MAX 64u

/* The token every check below evaluates. SYS_TOKEN_ADJUST is the only
 * kernel token call and enabling a privilege through it can start a
 * broker prompt, so it cannot be used as a query. */
// GAP: default non-elevated snapshot (as advapi32), not the live CapSet — revisit when a token-query syscall lands.
static void ntdll_token_view(DuetTokenState* tok)
{
    duet_sec_token_init_from_caps(tok, DUET_CAP_BIT_FS_READ | DUET_CAP_BIT_FS_WRITE, 1u);
}

__declspec(dllexport) NTSTATUS NtAdjustGroupsToken(HANDLE TokenHandle, BOOL ResetToDefault, void* NewState,
                                                   ULONG BufferLength, void* PreviousState, ULONG* ReturnLength)
{
    (void)TokenHandle;
    (void)ResetToDefault;
    (void)NewState;
    (void)BufferLength;
    (void)PreviousState;
    if (ReturnLength != (ULONG*)0)
        *ReturnLength = 0;
    // STUB: no per-token group store to disable groups in; fails rather than claiming the change.
    return NTDLL_STATUS_NOT_IMPLEMENTED;
}

__declspec(dllexport) NTSTATUS NtSetInformationToken(HANDLE TokenHandle, ULONG TokenInformationClass,
                                                     void* TokenInformation, ULONG TokenInformationLength)
{
    (void)TokenHandle;
    (void)TokenInformationClass;
    (void)TokenInformation;
    (void)TokenInformationLength;
    // STUB: no writable token object (integrity level, default DACL, session); fails rather than claiming the change.
    return NTDLL_STATUS_NOT_IMPLEMENTED;
}

__declspec(dllexport) NTSTATUS NtCheckTokenMembership(HANDLE TokenHandle, void* SidToCheck, BOOL* IsMember)
{
    (void)TokenHandle; /* single userland token view; see ntdll_token_view */
    if (IsMember == (BOOL*)0)
        return NTSTATUS_INVALID_PARAMETER;
    *IsMember = 0;
    if (SidToCheck == (void*)0 || !duet_sec_sid_is_valid(SidToCheck))
        return NTDLL_STATUS_INVALID_SID;
    DuetTokenState tok;
    ntdll_token_view(&tok);
    int member = 0;
    if (!duet_sec_check_token_membership(&tok, SidToCheck, &member))
        return NTDLL_STATUS_INVALID_SID;
    *IsMember = member ? 1 : 0;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtPrivilegeObjectAuditAlarm(void* SubsystemName, void* HandleId, HANDLE ClientToken,
                                                           ULONG DesiredAccess, void* Privileges, BOOL AccessGranted)
{
    (void)SubsystemName;
    (void)HandleId;
    (void)ClientToken;
    (void)DesiredAccess;
    (void)Privileges;
    (void)AccessGranted;
    return NTSTATUS_SUCCESS;
}

/* ------------------------------------------------------------------
 * NT timer family — explicit NotImpl facades.
 *
 * Win32 NT timers are kernel-coordinated dispatcher objects.
 * v0 has no APC dispatch + no kernel timer queue exposed via
 * the timer-handle ABI. Callers wanting time-based wakes use
 * Sleep / NtDelayExecution (already implemented).
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtCreateTimer(HANDLE* TimerHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                             ULONG TimerType)
{
    (void)TimerHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)TimerType;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtSetTimer(HANDLE TimerHandle, void* DueTime, void* TimerApcRoutine, void* TimerContext,
                                          BOOL ResumeTimer, ULONG Period, BOOL* PreviousState)
{
    (void)TimerHandle;
    (void)DueTime;
    (void)TimerApcRoutine;
    (void)TimerContext;
    (void)ResumeTimer;
    (void)Period;
    (void)PreviousState;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtCancelTimer(HANDLE TimerHandle, BOOL* CurrentState)
{
    (void)TimerHandle;
    if (CurrentState != (BOOL*)0)
        *CurrentState = 0;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtOpenTimer(HANDLE* TimerHandle, ULONG DesiredAccess, void* ObjectAttributes)
{
    (void)TimerHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    return (NTSTATUS)0xC0000034;
}

/* ------------------------------------------------------------------
 * NT IO-completion family — explicit NotImpl facades.
 * Used by Win32 IOCP server frameworks. v0 has no async-I/O
 * completion queue.
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtCreateIoCompletion(HANDLE* IoCompletionHandle, ULONG DesiredAccess,
                                                    void* ObjectAttributes, ULONG NumberOfConcurrentThreads)
{
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)NumberOfConcurrentThreads;
    if (IoCompletionHandle == (HANDLE*)0)
        return NTSTATUS_INVALID_PARAMETER;
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)159) : "memory"); /* SYS_IOCP_CREATE */
    if (rv < 0)
        return (NTSTATUS)0xC0000002;
    *IoCompletionHandle = (HANDLE)rv;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtOpenIoCompletion(HANDLE* IoCompletionHandle, ULONG DesiredAccess,
                                                  void* ObjectAttributes)
{
    (void)IoCompletionHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    /* No named-object table — open-by-name returns NAME_NOT_FOUND. */
    return (NTSTATUS)0xC0000034;
}

__declspec(dllexport) NTSTATUS NtSetIoCompletion(HANDLE IoCompletionHandle, void* CompletionKey, void* CompletionValue,
                                                 NTSTATUS CompletionStatus, ULONG NumberOfBytesTransferred)
{
    long long rv;
    __asm__ volatile("mov %[status], %%r10\n\t"
                     "mov %[bytes], %%r8\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long long)160), /* SYS_IOCP_SET */
                       "D"((long long)IoCompletionHandle), "S"((long long)CompletionKey),
                       "d"((long long)CompletionValue), [status] "r"((long long)CompletionStatus),
                       [bytes] "r"((long long)NumberOfBytesTransferred)
                     : "r10", "r8", "rcx", "r11", "memory");
    if (rv < 0)
        return (NTSTATUS)0xC0000008; /* INVALID_HANDLE */
    return NTSTATUS_SUCCESS;
}

/* Convert an NT LARGE_INTEGER* Timeout (100 ns units) to a Win32 millisecond
 * budget for SYS_IOCP_REMOVE:
 *   - NULL          -> 0xFFFFFFFF (INFINITE)
 *   - *Timeout == 0 -> 0 (immediate non-blocking probe)
 *   - *Timeout < 0  -> relative duration in 100 ns units, rounded up to ms
 *                      (sub-ms -1..-9999 -> 1 ms; INT64_MIN safe; capped at
 *                      0xFFFFFFFE so a finite timeout never becomes INFINITE)
 *   - *Timeout > 0  -> absolute FILETIME compared against NtQuerySystemTime */
static unsigned long long ntdll_iocp_timeout_ms(const void* Timeout)
{
    if (Timeout == (const void*)0)
        return 0xFFFFFFFFULL;
    const long long raw = *(const long long*)Timeout;
    if (raw == 0LL)
        return 0ULL;
    unsigned long long ns100 = 0ULL;
    if (raw < 0LL)
    {
        ns100 = 0ULL - (unsigned long long)raw;
    }
    else
    {
        long long now_ft = 0LL;
        (void)NtQuerySystemTime(&now_ft);
        if (raw <= now_ft)
            return 0ULL;
        ns100 = (unsigned long long)(raw - now_ft);
    }
    unsigned long long ms = (ns100 / 10000ULL) + ((ns100 % 10000ULL) != 0ULL ? 1ULL : 0ULL);
    if (ms >= 0xFFFFFFFFULL)
        ms = 0xFFFFFFFEULL;
    return ms;
}

static long long ntdll_iocp_remove_raw(HANDLE IoCompletionHandle, void* CompletionKey, void* CompletionValue,
                                       void* IoStatusBlock, unsigned long long timeout_arg)
{
    long long rv;
    __asm__ volatile("mov %[iosb], %%r10\n\t"
                     "mov %[timeout], %%r8\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long long)161), /* SYS_IOCP_REMOVE */
                       "D"((long long)IoCompletionHandle), "S"((long long)CompletionKey),
                       "d"((long long)CompletionValue), [iosb] "r"((long long)IoStatusBlock), [timeout] "r"(timeout_arg)
                     : "r10", "r8", "rcx", "r11", "memory");
    return rv;
}

__declspec(dllexport) NTSTATUS NtTestAlert(void);

typedef struct
{
    void* KeyContext;
    void* ApcContext;
    NTSTATUS Status;
    ULONG _pad_status;
    unsigned long long Information;
} DUETOS_FILE_IO_COMPLETION_INFORMATION;

__declspec(dllexport) NTSTATUS NtRemoveIoCompletion(HANDLE IoCompletionHandle, void* CompletionKey,
                                                    void* CompletionValue, void* IoStatusBlock, void* Timeout)
{
    if (IoCompletionHandle == (HANDLE)0 || IoCompletionHandle == (HANDLE)(long long)-1)
        return NTSTATUS_INVALID_HANDLE;
    const unsigned long long timeout_ms = ntdll_iocp_timeout_ms(Timeout);
    long long rv;
    __asm__ volatile("mov %[iosb], %%r10\n\t"
                     "mov %[timeout], %%r8\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long long)161), /* SYS_IOCP_REMOVE */
                       "D"((long long)IoCompletionHandle), "S"((long long)CompletionKey),
                       "d"((long long)CompletionValue), [iosb] "r"((long long)IoStatusBlock), [timeout] "r"(timeout_ms)
                     : "r10", "r8", "rcx", "r11", "memory");
    if (rv == 1)
        return NTSTATUS_SUCCESS;
    if (rv == 0)
        return (NTSTATUS)0x00000102UL; /* STATUS_TIMEOUT */
    if (rv == -2)
        return (NTSTATUS)0x00000080UL; /* STATUS_ABANDONED_WAIT_0 */
    return NTSTATUS_INVALID_HANDLE;
}

__declspec(dllexport) NTSTATUS NtRemoveIoCompletionEx(HANDLE IoCompletionHandle,
                                                      DUETOS_FILE_IO_COMPLETION_INFORMATION* IoCompletionInformation,
                                                      ULONG Count, ULONG* NumEntriesRemoved, void* Timeout,
                                                      unsigned char Alertable)
{
    if (NumEntriesRemoved != (ULONG*)0)
        *NumEntriesRemoved = 0UL;
    if (Count == 0UL || IoCompletionInformation == (DUETOS_FILE_IO_COMPLETION_INFORMATION*)0 ||
        NumEntriesRemoved == (ULONG*)0)
        return NTSTATUS_INVALID_PARAMETER;
    if (IoCompletionHandle == (HANDLE)0 || IoCompletionHandle == (HANDLE)(long long)-1)
        return NTSTATUS_INVALID_HANDLE;

    const unsigned long long first_ms = ntdll_iocp_timeout_ms(Timeout);
    const unsigned long long timeout_ms = Alertable ? ((1ULL << 62) | first_ms) : first_ms;

    unsigned long long key = 0;
    unsigned long long apc = 0;
    unsigned long long iosb[2] = {0, 0};
    long long rv;
    __asm__ volatile("mov %[iosb], %%r10\n\t"
                     "mov %[timeout], %%r8\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long long)161), /* SYS_IOCP_REMOVE */
                       "D"((long long)IoCompletionHandle), "S"((long long)&key),
                       "d"((long long)&apc), [iosb] "r"((long long)iosb), [timeout] "r"(timeout_ms)
                     : "r10", "r8", "rcx", "r11", "memory");
    if (rv == 2)
    {
        (void)NtTestAlert();
        return (NTSTATUS)0x000000C0UL; /* STATUS_USER_APC */
    }
    if (rv == 3)
        return (NTSTATUS)0x00000101UL; /* STATUS_ALERTED */
    if (rv == -2)
        return (NTSTATUS)0x00000080UL; /* STATUS_ABANDONED_WAIT_0 */
    if (rv < 0)
        return NTSTATUS_INVALID_HANDLE;
    if (rv == 0)
    {
        if (Alertable)
        {
            const NTSTATUS alert_st = NtTestAlert();
            if (alert_st == (NTSTATUS)0x000000C0UL || alert_st == (NTSTATUS)0x00000101UL)
                return alert_st;
        }
        return (NTSTATUS)0x00000102UL; /* STATUS_TIMEOUT */
    }

    IoCompletionInformation[0].KeyContext = (void*)key;
    IoCompletionInformation[0].ApcContext = (void*)apc;
    IoCompletionInformation[0].Status = (NTSTATUS)iosb[0];
    IoCompletionInformation[0]._pad_status = 0UL;
    IoCompletionInformation[0].Information = iosb[1];

    ULONG filled = 1UL;
    while (filled < Count)
    {
        key = 0;
        apc = 0;
        iosb[0] = 0;
        iosb[1] = 0;
        if (ntdll_iocp_remove_raw(IoCompletionHandle, &key, &apc, iosb, 0ULL) != 1)
            break;
        IoCompletionInformation[filled].KeyContext = (void*)key;
        IoCompletionInformation[filled].ApcContext = (void*)apc;
        IoCompletionInformation[filled].Status = (NTSTATUS)iosb[0];
        IoCompletionInformation[filled]._pad_status = 0UL;
        IoCompletionInformation[filled].Information = iosb[1];
        ++filled;
    }
    *NumEntriesRemoved = filled;
    return NTSTATUS_SUCCESS;
}

/* PostQueuedCompletionStatus — Win32-shaped post onto a
 * kernel-backed IOCP handle (a positive generation-tagged opaque
 * value whose low tag is 0xB01..0xB3F, minted by
 * NtCreateIoCompletion above). Thin wrapper over SYS_IOCP_POST.
 *
 * Exported from ntdll (not kernel32) deliberately: kernel32's
 * current PostQueuedCompletionStatus services its own in-process
 * v0 ring (0x8000-range handles) and keeps that export; PEs
 * importing the name from KERNEL32 bind there, so the two
 * coexist. When kernel32's IOCP surface consolidates onto the
 * kernel ports, its wrapper re-routes through this same syscall
 * and the in-process ring retires. */
__declspec(dllexport) BOOL PostQueuedCompletionStatus(HANDLE IoCompletionHandle, DWORD NumberOfBytesTransferred,
                                                      unsigned long long CompletionKey, void* Overlapped)
{
    long long rv;
    __asm__ volatile("mov %[overlapped], %%r10\n\t"
                     "int $0x80"
                     : "=a"(rv)
                     : "a"((long long)213), /* SYS_IOCP_POST */
                       "D"((long long)IoCompletionHandle), "S"((long long)NumberOfBytesTransferred),
                       "d"((long long)CompletionKey), [overlapped] "r"((long long)Overlapped)
                     : "r10", "rcx", "r11", "memory");
    return rv == 0 ? 1 : 0;
}

/* ------------------------------------------------------------------
 * NT transaction (KTM) family — explicit NotImpl facades.
 * Kernel Transaction Manager surface. v0 has no KTM.
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtCreateTransaction(HANDLE* TransactionHandle, ULONG DesiredAccess,
                                                   void* ObjectAttributes, void* Uow, HANDLE TmHandle,
                                                   ULONG CreateOptions, ULONG IsolationLevel, ULONG IsolationFlags,
                                                   void* Timeout, void* Description)
{
    (void)TransactionHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)Uow;
    (void)TmHandle;
    (void)CreateOptions;
    (void)IsolationLevel;
    (void)IsolationFlags;
    (void)Timeout;
    (void)Description;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtCommitTransaction(HANDLE TransactionHandle, BOOL Wait)
{
    (void)TransactionHandle;
    (void)Wait;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtRollbackTransaction(HANDLE TransactionHandle, BOOL Wait)
{
    (void)TransactionHandle;
    (void)Wait;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtOpenTransaction(HANDLE* TransactionHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                                 void* Uow, HANDLE TmHandle)
{
    (void)TransactionHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)Uow;
    (void)TmHandle;
    return (NTSTATUS)0xC0000034;
}

/* ------------------------------------------------------------------
 * NT misc — NtRaiseException, NtContinue (already exists),
 * NtYieldExecution, NtFlushInstructionCache, NtTestAlert.
 * Most are tractable as success no-ops or simple forwards.
 * ------------------------------------------------------------------ */
/* NtYieldExecution lives at line ~99 (forwards to SYS_YIELD). */

__declspec(dllexport) NTSTATUS NtFlushInstructionCache(HANDLE ProcessHandle, void* BaseAddress, SIZE_T Length)
{
    (void)ProcessHandle;
    (void)BaseAddress;
    (void)Length;
    /* x86_64 has coherent I-cache vs D-cache; flush is a no-op. */
    return NTSTATUS_SUCCESS;
}

/* Run every queued user-mode APC of this thread, oldest first, via
 * SYS_DRAIN_USER_APC (188). Returns how many ran. */
unsigned int ntdll_run_user_apcs(void)
{
    unsigned int fired = 0;
    for (;;)
    {
        unsigned long long pfn_raw = 0;
        unsigned long long data = 0;
        unsigned long long arg1 = 0;
        unsigned long long arg2 = 0;
        register long long r10 __asm__("r10") = (long long)&arg2;
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)188) /* SYS_DRAIN_USER_APC */, "D"((long long)&pfn_raw),
                           "S"((long long)&data), "d"((long long)&arg1), "r"(r10)
                         : "memory");
        if (rv != 1)
            break;
        typedef void (*PIO_APC_ROUTINE)(unsigned long long, unsigned long long, unsigned long long);
        PIO_APC_ROUTINE pfn3 = (PIO_APC_ROUTINE)(void*)pfn_raw;
        if (pfn3 != (PIO_APC_ROUTINE)0)
        {
            pfn3(data, arg1, arg2);
            ++fired;
        }
    }
    return fired;
}

__declspec(dllexport) NTSTATUS NtTestAlert(void)
{
    /* Run the queued APCs, then consume any pending kernel alert flag
     * via SYS_NT_INVOKE(NtTestAlert). Returns STATUS_USER_APC (0x000000C0)
     * if any APC executed, STATUS_ALERTED (0x00000101) if an alert flag was
     * set with no APCs, else NTSTATUS_SUCCESS (0x00000000). */
    const unsigned int fired = ntdll_run_user_apcs();
    long long alert_rv = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(alert_rv)
                     : "a"((long long)56) /* SYS_NT_INVOKE */, "D"((long long)0x01D3) /* NtTestAlert */
                     : "memory");
    if (fired > 0)
        return (NTSTATUS)0x000000C0; /* STATUS_USER_APC */
    if ((NTSTATUS)alert_rv == (NTSTATUS)0x00000101)
        return (NTSTATUS)0x00000101; /* STATUS_ALERTED */
    return NTSTATUS_SUCCESS;
}

/* NtRaiseException now lives in ntdll_dispatch.c (real first-chance
 * user SEH dispatch, T6-02 slice 3). */

/* ------------------------------------------------------------------
 * NT process-creation thunks — explicit NotImpl facades.
 *
 * v0 has no Win32 PE process spawn pipeline. Process creation
 * happens at boot via the loader. NtCreateProcess / NtCreateProcessEx
 * take an image SECTION handle, and NtCreateSection here is
 * anonymous (pagefile-backed) only, so there is no SEC_IMAGE-from-file
 * path to build one from; they stay STATUS_NOT_IMPLEMENTED. Runtime PE
 * spawn goes through NtCreateUserProcess below, which names the image
 * by path and is wired to SYS_PROCESS_SPAWN_EX.
 *
 * NtSuspendProcess / NtResumeProcess work at the per-process
 * granularity by walking every thread; v0 returns NotImpl
 * because that walk needs the §11.7-style suspend infrastructure
 * extended to whole-process scope. Per-thread NtSuspendThread is
 * the working alternative.
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtCreateProcess(HANDLE* ProcessHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                               HANDLE ParentProcess, BOOL InheritObjectTable, HANDLE SectionHandle,
                                               HANDLE DebugPort, HANDLE ExceptionPort)
{
    (void)ProcessHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)ParentProcess;
    (void)InheritObjectTable;
    (void)SectionHandle;
    (void)DebugPort;
    (void)ExceptionPort;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwCreateProcess(HANDLE* ProcessHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                               HANDLE ParentProcess, BOOL InheritObjectTable, HANDLE SectionHandle,
                                               HANDLE DebugPort, HANDLE ExceptionPort)
{
    return NtCreateProcess(ProcessHandle, DesiredAccess, ObjectAttributes, ParentProcess, InheritObjectTable,
                           SectionHandle, DebugPort, ExceptionPort);
}

__declspec(dllexport) NTSTATUS NtCreateProcessEx(HANDLE* ProcessHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                                 HANDLE ParentProcess, ULONG Flags, HANDLE SectionHandle,
                                                 HANDLE DebugPort, HANDLE ExceptionPort, ULONG JobMemberLevel)
{
    (void)ProcessHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)ParentProcess;
    (void)Flags;
    (void)SectionHandle;
    (void)DebugPort;
    (void)ExceptionPort;
    (void)JobMemberLevel;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwCreateProcessEx(HANDLE* ProcessHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                                 HANDLE ParentProcess, ULONG Flags, HANDLE SectionHandle,
                                                 HANDLE DebugPort, HANDLE ExceptionPort, ULONG JobMemberLevel)
{
    return NtCreateProcessEx(ProcessHandle, DesiredAccess, ObjectAttributes, ParentProcess, Flags, SectionHandle,
                             DebugPort, ExceptionPort, JobMemberLevel);
}

/* RTL_USER_PROCESS_PARAMETERS — Windows process-parameters block.
 * Only the fields v0 actually consumes are named; the rest is
 * skipped via byte-offset reads so we don't need the full layout
 * here. ImagePathName is the path to the .exe we're spawning;
 * CommandLine (+0x70) and CurrentDirectory.DosPath (+0x38) are also
 * consumed (NtCreateUserProcess forwards them to SYS_PROCESS_SPAWN_EX).
 * The environment block (+0x80) and console / std handles are not read:
 * a child inherits the spawner's environment, and stdio inheritance is
 * the SYS_PROCESS_SPAWN_EX bundle Win32 CreateProcess builds from
 * STARTUPINFO, which this native entry point has no equivalent of.
 *
 * UNICODE_STRING layout on x64:
 *   +0x00  Length        (USHORT, byte count, NOT including NUL)
 *   +0x02  MaximumLength (USHORT)
 *   +0x04  Padding
 *   +0x08  Buffer        (PWSTR — 8 bytes)
 *
 * Inside RTL_USER_PROCESS_PARAMETERS, ImagePathName lives at +0x60.
 * Independently verified against ntdll.dll on Windows 10 / 11 25H2.
 */
#define NTDLL_PP_OFFSET_IMAGE_PATH 0x60

/* Translate a Windows-shaped image path (UNICODE_STRING.Buffer +
 * Length-in-bytes) into the kernel's "/disk/N/..." form. Mirrors
 * the kernel32 NormalizePathW translator inline so ntdll stays
 * freestanding (kernel32 isn't guaranteed loaded yet at the time
 * a PE may issue NtCreateUserProcess).
 *
 * Strips up to one "\??\" or "\\?\" extended-length prefix, maps
 * a drive letter ("C:") to "/disk/N" (C → /disk/0, D → /disk/1,
 * ...), and converts "\" to "/" for the rest. Returns 1 on success, 0
 * on capacity overrun / no recognisable shape / a code unit with no byte
 * form (above U+00FF), which would otherwise name another program. */
static int ntdll_translate_image_path(const wchar_t16* buf, unsigned chars, char* out, unsigned cap)
{
    if (out == (char*)0 || cap == 0)
        return 0;
    out[0] = '\0';
    if (buf == (wchar_t16*)0 || chars == 0)
        return 0;

    unsigned ci = 0;
    /* "\??\" or "\\?\" extended-length prefix — strip once. */
    if (chars >= 4)
    {
        unsigned short a = buf[0];
        unsigned short b = buf[1];
        unsigned short c = buf[2];
        unsigned short d = buf[3];
        if ((a == L'\\' || a == L'/') && (b == L'\\' || b == L'?' || b == L'/') && (c == L'?' || c == L'\\') &&
            (d == L'\\' || d == L'/'))
        {
            ci = 4;
        }
    }

    unsigned oi = 0;
    /* Drive-letter prefix? */
    if (ci + 1 < chars)
    {
        unsigned short letter = buf[ci];
        unsigned short colon = buf[ci + 1];
        if (((letter >= L'A' && letter <= L'Z') || (letter >= L'a' && letter <= L'z')) && colon == L':')
        {
            char upper = (letter >= L'a' && letter <= L'z') ? (char)(letter - L'a' + L'A') : (char)letter;
            int idx = (upper < 'C') ? 0 : (upper - 'C');
            const char* prefix = "/disk/";
            for (unsigned p = 0; prefix[p] != '\0'; ++p)
            {
                if (oi + 1 >= cap)
                    return 0;
                out[oi++] = prefix[p];
            }
            if (idx >= 10)
            {
                if (oi + 1 >= cap)
                    return 0;
                out[oi++] = (char)('0' + (idx / 10));
            }
            if (oi + 1 >= cap)
                return 0;
            out[oi++] = (char)('0' + (idx % 10));
            ci += 2;
        }
    }

    while (ci < chars)
    {
        unsigned short w = buf[ci++];
        char c;
        if (w == L'\\')
            c = '/';
        else if (w != 0 && w <= 0xFFu)
            c = (char)(unsigned char)w;
        else
            return 0;
        if (oi + 1 >= cap)
            return 0;
        out[oi++] = c;
    }
    out[oi] = '\0';
    return 1;
}

/* Narrow the UNICODE_STRING at `us` (x64 layout: USHORT Length at +0,
 * PWSTR Buffer at +8) into `out` as NUL-terminated bytes. Returns 1 when a
 * non-empty string fit, 0 when it is absent or oversized and -1 when a code
 * unit has no byte form; out[0] = 0 unless 1. */
static int ntdll_narrow_unicode_string(const unsigned char* us, char* out, unsigned cap)
{
    out[0] = '\0';
    const unsigned short length_bytes = *(const unsigned short*)us;
    const unsigned short* buf = *(const unsigned short* const*)(us + 8);
    const unsigned chars = (unsigned)(length_bytes / 2);
    if (buf == (const unsigned short*)0 || chars == 0 || chars >= cap)
        return 0;
    for (unsigned i = 0; i < chars; ++i)
    {
        if (buf[i] > 0xFFu)
        {
            out[0] = '\0';
            return -1;
        }
        out[i] = (char)(unsigned char)buf[i];
    }
    out[chars] = '\0';
    return 1;
}

/* NtCreateUserProcess — backed by SYS_PROCESS_SPAWN_EX = 190.
 *
 * Pulls ImagePathName, CommandLine and CurrentDirectory out of
 * RTL_USER_PROCESS_PARAMETERS, translates the image path to the
 * kernel's "/disk/N/..." form, and issues SYS_PROCESS_SPAWN_EX.
 * Writes the new pid (cast to HANDLE) to *ProcessHandle and the real
 * primary-thread handle the kernel hands back to *ThreadHandle.
 * THREAD_CREATE_FLAGS_CREATE_SUSPENDED (ThreadFlags bit 0) starts the
 * child suspended.
 *
 * Not consumed, because DuetOS has nothing to apply them to:
 * ProcessFlags (no PROCESS_CREATE_FLAGS_* semantics beyond what the
 * spawn syscall already does); CreateInfo / AttributeList (the
 * PS_ATTRIBUTE list is Windows-internal); object attributes (there is
 * no NT object namespace to name the process in).
 */
__declspec(dllexport) NTSTATUS NtCreateUserProcess(HANDLE* ProcessHandle, HANDLE* ThreadHandle,
                                                   ULONG ProcessDesiredAccess, ULONG ThreadDesiredAccess,
                                                   void* ProcessObjectAttributes, void* ThreadObjectAttributes,
                                                   ULONG ProcessFlags, ULONG ThreadFlags, void* ProcessParameters,
                                                   void* CreateInfo, void* AttributeList)
{
    (void)ProcessDesiredAccess;
    (void)ThreadDesiredAccess;
    (void)ProcessObjectAttributes;
    (void)ThreadObjectAttributes;
    (void)ProcessFlags;
    (void)CreateInfo;
    (void)AttributeList;
    if (ProcessHandle == (HANDLE*)0 || ThreadHandle == (HANDLE*)0 || ProcessParameters == (void*)0)
        return NTSTATUS_INVALID_PARAMETER;

    const unsigned char* pp = (const unsigned char*)ProcessParameters;
    const unsigned char* image = pp + NTDLL_PP_OFFSET_IMAGE_PATH;
    const unsigned short length_bytes = *(const unsigned short*)(image + 0);
    const wchar_t16* buffer = *(const wchar_t16* const*)(image + 8);
    if (buffer == (wchar_t16*)0 || length_bytes == 0)
        return NTSTATUS_INVALID_PARAMETER;

    char path[128];
    const unsigned chars = (unsigned)(length_bytes / 2);
    if (!ntdll_translate_image_path(buffer, chars, path, sizeof(path)))
        return NTSTATUS_INVALID_PARAMETER;

    /* CommandLine (+0x70) and CurrentDirectory.DosPath (+0x38), narrowed
     * to bytes into buffers sized for the kernel's 384-byte cmdline /
     * 128-byte cwd copies. An absent or oversized string is simply not
     * passed, so the child gets the defaults; one with no byte form fails
     * the call, as in CreateProcessW. */
    char cmdline[384];
    char cwd[128];
    const int have_cmdline = ntdll_narrow_unicode_string(pp + 0x70, cmdline, sizeof(cmdline));
    const int have_cwd = ntdll_narrow_unicode_string(pp + 0x38, cwd, sizeof(cwd));
    if (have_cmdline < 0 || have_cwd < 0)
        return NTSTATUS_INVALID_PARAMETER;

    struct
    {
        unsigned long long thread_handle;
        unsigned long long thread_id;
        unsigned long long process_handle;
    } thread_out;
    thread_out.thread_handle = 0;
    thread_out.thread_id = 0;
    thread_out.process_handle = 0;

    /* SYS_PROCESS_SPAWN_EX = 190: rdi = path, rsi = flags (bit0 cmdline,
     * bit1 suspended, bit2 cwd, bit3 out-thread, bit4 out-process),
     * rdx = stdio bundle (none), r10 = cmdline, r8 = cwd, r9 = out struct. */
    const long long spawn_flags =
        (have_cmdline ? 1LL : 0LL) | ((ThreadFlags & 0x1u) ? 2LL : 0LL) | (have_cwd ? 4LL : 0LL) | 8LL | 16LL;
    register long long r10_reg __asm__("r10") = have_cmdline ? (long long)cmdline : 0LL;
    register long long r8_reg __asm__("r8") = have_cwd ? (long long)cwd : 0LL;
    register long long r9_reg __asm__("r9") = (long long)&thread_out;
    long long pid;
    __asm__ volatile("int $0x80"
                     : "=a"(pid)
                     : "a"((long long)190), "D"((long long)path), "S"(spawn_flags), "d"(0LL), "r"(r10_reg), "r"(r8_reg),
                       "r"(r9_reg)
                     : "memory");
    if (pid < 0)
        return (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED — most likely cap miss */

    *ProcessHandle = (HANDLE)thread_out.process_handle;
    *ThreadHandle = thread_out.thread_handle != 0 ? (HANDLE)thread_out.thread_handle : (HANDLE)-1;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS ZwCreateUserProcess(HANDLE* ProcessHandle, HANDLE* ThreadHandle,
                                                   ULONG ProcessDesiredAccess, ULONG ThreadDesiredAccess,
                                                   void* ProcessObjectAttributes, void* ThreadObjectAttributes,
                                                   ULONG ProcessFlags, ULONG ThreadFlags, void* ProcessParameters,
                                                   void* CreateInfo, void* AttributeList)
{
    return NtCreateUserProcess(ProcessHandle, ThreadHandle, ProcessDesiredAccess, ThreadDesiredAccess,
                               ProcessObjectAttributes, ThreadObjectAttributes, ProcessFlags, ThreadFlags,
                               ProcessParameters, CreateInfo, AttributeList);
}

__declspec(dllexport) NTSTATUS NtSuspendProcess(HANDLE ProcessHandle)
{
    (void)ProcessHandle;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtResumeProcess(HANDLE ProcessHandle)
{
    (void)ProcessHandle;
    return (NTSTATUS)0xC0000002;
}

/* ------------------------------------------------------------------
 * NT access-check / privilege / impersonation.
 *
 * NtAccessCheck and NtPrivilegeCheck evaluate the caller's security
 * descriptor / PRIVILEGE_SET against the token view above with the
 * shared engine's canonical DACL walk (deny-before-allow, empty DACL
 * denies, NULL DACL grants), the same answer advapi32 AccessCheck
 * gives. They used to grant everything (E-S17), which let any PE that
 * authorises its own clients with these calls accept anyone. The
 * kernel still gates every real object access on its CapSet.
 *
 * NtRevertToSelf is success-no-op (no impersonation token to revert
 * from).
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtAccessCheck(void* SecurityDescriptor, HANDLE ClientToken, ULONG DesiredAccess,
                                             void* GenericMapping, void* PrivilegeSet, ULONG* PrivilegeSetLength,
                                             ULONG* GrantedAccess, NTSTATUS* AccessStatus)
{
    (void)ClientToken; /* single userland token view; see ntdll_token_view */
    if (GenericMapping == (void*)0 || GrantedAccess == (ULONG*)0 || AccessStatus == (NTSTATUS*)0)
        return NTSTATUS_INVALID_PARAMETER;
    *GrantedAccess = 0;
    *AccessStatus = NTSTATUS_ACCESS_DENIED;
    if (SecurityDescriptor == (void*)0 || !duet_sec_sd_is_valid(SecurityDescriptor))
        return NTDLL_STATUS_INVALID_SECURITY_DESCR;

    /* No privilege ever widens the grant here, so the PRIVILEGE_SET
     * written back is always empty (count 0, control 0). */
    if (PrivilegeSet != (void*)0)
    {
        if (PrivilegeSetLength == (ULONG*)0)
            return NTSTATUS_INVALID_PARAMETER;
        if (*PrivilegeSetLength < NTDLL_PRIVILEGE_SET_HEADER_BYTES)
        {
            *PrivilegeSetLength = NTDLL_PRIVILEGE_SET_HEADER_BYTES;
            return NTDLL_STATUS_BUFFER_TOO_SMALL;
        }
        duet_sec_wr32((uint8_t*)PrivilegeSet, 0u);
        duet_sec_wr32((uint8_t*)PrivilegeSet + 4u, 0u);
        *PrivilegeSetLength = NTDLL_PRIVILEGE_SET_HEADER_BYTES;
    }

    DuetTokenState tok;
    ntdll_token_view(&tok);
    uint32_t granted = 0u;
    int access_ok = 0;
    uint32_t err = 0u;
    if (!duet_sec_access_check(SecurityDescriptor, &tok, (uint32_t)DesiredAccess,
                               (const DuetGenericMapping*)GenericMapping, &granted, &access_ok, &err))
        return NTSTATUS_INVALID_PARAMETER;
    if (access_ok)
    {
        *GrantedAccess = (ULONG)granted;
        *AccessStatus = NTSTATUS_SUCCESS;
    }
    return NTSTATUS_SUCCESS;
}

/* RequiredPrivileges is a PRIVILEGE_SET. Each entry the token holds
 * enabled gets SE_PRIVILEGE_USED_FOR_ACCESS; *Result is TRUE when every
 * entry is held (PRIVILEGE_SET_ALL_NECESSARY) or any one is (otherwise). */
__declspec(dllexport) NTSTATUS NtPrivilegeCheck(HANDLE ClientToken, void* RequiredPrivileges, BOOL* Result)
{
    (void)ClientToken; /* single userland token view; see ntdll_token_view */
    if (RequiredPrivileges == (void*)0 || Result == (BOOL*)0)
        return NTSTATUS_INVALID_PARAMETER;
    *Result = 0;
    uint8_t* set = (uint8_t*)RequiredPrivileges;
    const uint32_t count = duet_sec_rd32(set);
    const uint32_t control = duet_sec_rd32(set + 4u);
    if (count > NTDLL_PRIVILEGE_CHECK_MAX)
        return NTSTATUS_INVALID_PARAMETER;

    DuetTokenState tok;
    ntdll_token_view(&tok);
    uint8_t held[128];
    uint32_t held_len = 0u;
    uint32_t err = 0u;
    if (!duet_sec_get_token_info(&tok, DUET_TOKEN_PRIVILEGES, held, (uint32_t)sizeof(held), &held_len, &err))
        return NTSTATUS_UNSUCCESSFUL;
    const uint32_t held_count = duet_sec_rd32(held);

    uint32_t matched = 0u;
    for (uint32_t i = 0; i < count; ++i)
    {
        uint8_t* entry = set + NTDLL_PRIVILEGE_SET_HEADER_BYTES + i * NTDLL_LUID_AND_ATTRIBUTES_BYTES;
        const uint32_t luid_low = duet_sec_rd32(entry);
        const uint32_t luid_high = duet_sec_rd32(entry + 4u);
        int has = 0;
        /* Every real privilege LUID has HighPart 0; anything else is forged. */
        for (uint32_t j = 0; luid_high == 0u && j < held_count && !has; ++j)
        {
            const uint8_t* h = held + 4u + j * NTDLL_LUID_AND_ATTRIBUTES_BYTES;
            has = duet_sec_rd32(h) == luid_low && (duet_sec_rd32(h + 8u) & DUET_SE_PRIVILEGE_ENABLED) != 0u;
        }
        uint32_t attrs = duet_sec_rd32(entry + 8u);
        attrs = has ? (attrs | NTDLL_SE_PRIVILEGE_USED_FOR_ACCESS) : (attrs & ~NTDLL_SE_PRIVILEGE_USED_FOR_ACCESS);
        duet_sec_wr32(entry + 8u, attrs);
        if (has)
            ++matched;
    }
    if ((control & NTDLL_PRIVILEGE_SET_ALL_NECESSARY) != 0u)
        *Result = (matched == count) ? 1 : 0;
    else
        *Result = (matched != 0u) ? 1 : 0;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS NtImpersonateThread(HANDLE ServerThreadHandle, HANDLE ClientThreadHandle,
                                                   void* SecurityQos)
{
    (void)ServerThreadHandle;
    (void)ClientThreadHandle;
    (void)SecurityQos;
    /* Fail closed: no thread impersonation engine exists, so claiming success
     * would mislead security-sensitive callers into thinking the thread adopted
     * a lower-privilege client identity. */
    return (NTSTATUS)0xC0000002UL; /* STATUS_NOT_IMPLEMENTED */
}

__declspec(dllexport) NTSTATUS NtImpersonateAnonymousToken(HANDLE ThreadHandle)
{
    (void)ThreadHandle;
    return (NTSTATUS)0xC0000002UL; /* STATUS_NOT_IMPLEMENTED */
}

/* RtlSetImpersonationToken — referenced by some Win32 callers
 * for thread-token swap; same single-user façade. */
__declspec(dllexport) NTSTATUS NtSetInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass,
                                                      void* ThreadInformation, ULONG ThreadInformationLength)
{
    /* Forward to the kernel handler (NtDoSetInformationThread) through
     * SYS_NT_INVOKE: rdi = NT number 0x000D, rsi = handle, rdx = class,
     * r10 = info pointer, r8 = length. The kernel validates the handle
     * and the per-class buffer length. */
    register long long r10 __asm__("r10") = (long long)(unsigned long long)ThreadInformation;
    register long long r8 __asm__("r8") = (long long)(unsigned long long)ThreadInformationLength;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)56) /* SYS_NT_INVOKE */, "D"((long long)0x000D) /* NtSetInformationThread */,
                       "S"((long long)(unsigned long long)ThreadHandle),
                       "d"((long long)(unsigned long long)ThreadInformationClass), "r"(r10), "r"(r8)
                     : "memory");
    return (NTSTATUS)rv;
}

__declspec(dllexport) NTSTATUS NtQueryInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass,
                                                        void* ThreadInformation, ULONG ThreadInformationLength,
                                                        ULONG* ReturnLength)
{
    (void)ThreadHandle;
    (void)ThreadInformation;
    (void)ThreadInformationLength;
    if (ReturnLength != (ULONG*)0)
        *ReturnLength = 0;
    /* ThreadBasicInformation (0): the canonical first probe.
     * Returns a 48-byte struct; v0 emits zeros. Callers that
     * need real values land in §11.7's Get/SetContext path
     * instead, which IS implemented. */
    if (ThreadInformationClass == 0 && ThreadInformation != (void*)0 && ThreadInformationLength >= 48)
    {
        unsigned char* out = (unsigned char*)ThreadInformation;
        for (unsigned i = 0; i < 48; ++i)
            out[i] = 0;
        if (ReturnLength != (ULONG*)0)
            *ReturnLength = 48;
        return NTSTATUS_SUCCESS;
    }
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwSetInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass,
                                                      void* ThreadInformation, ULONG ThreadInformationLength)
{
    return NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
}

__declspec(dllexport) NTSTATUS ZwQueryInformationThread(HANDLE ThreadHandle, ULONG ThreadInformationClass,
                                                        void* ThreadInformation, ULONG ThreadInformationLength,
                                                        ULONG* ReturnLength)
{
    return NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength,
                                    ReturnLength);
}

/* NtSetInformationProcess — write counterpart to NtQueryInformationProcess.
 * Most callers set ProcessBasicInformation (write-back of PEB)
 * or ProcessIoCounters; both are no-op success. v0 doesn't gate
 * on any of these for actual behaviour. */
__declspec(dllexport) NTSTATUS NtSetInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass,
                                                       void* ProcessInformation, ULONG ProcessInformationLength)
{
    (void)ProcessHandle;
    (void)ProcessInformationClass;
    (void)ProcessInformation;
    (void)ProcessInformationLength;
    return NTSTATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS ZwSetInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass,
                                                       void* ProcessInformation, ULONG ProcessInformationLength)
{
    return NtSetInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation,
                                   ProcessInformationLength);
}

/* ------------------------------------------------------------------
 * NT keyed-event surface — explicit NotImpl. KEs are a
 * Vista-era kernel-coordinated wait primitive used internally by
 * RtlAcquireSRWLockShared etc. v0's mutex/event surface covers
 * the same use cases through SYS_MUTEX_* / SYS_EVENT_*.
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtCreateKeyedEvent(HANDLE* KeyedEventHandle, ULONG DesiredAccess, void* ObjectAttributes,
                                                  ULONG Flags)
{
    (void)KeyedEventHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)Flags;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtOpenKeyedEvent(HANDLE* KeyedEventHandle, ULONG DesiredAccess, void* ObjectAttributes)
{
    (void)KeyedEventHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtWaitForKeyedEvent(HANDLE KeyedEventHandle, void* Key, BOOL Alertable, void* Timeout)
{
    (void)KeyedEventHandle;
    (void)Key;
    (void)Alertable;
    (void)Timeout;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS NtReleaseKeyedEvent(HANDLE KeyedEventHandle, void* Key, BOOL Alertable, void* Timeout)
{
    (void)KeyedEventHandle;
    (void)Key;
    (void)Alertable;
    (void)Timeout;
    return (NTSTATUS)0xC0000002;
}

/* ------------------------------------------------------------------
 * NT debug surface — userland-only NotImpl stubs.
 *
 * v0 has no debug-event engine (no DBG_PRINTEXCEPTION_C dispatch,
 * no debug-port queue, no Wait-for-debug-event blocking). The
 * Win32 cap-gating model — kCapDebug — is what gates cross-
 * process inspection (via NtOpenProcess / NtOpenThread / VM read
 * + write / Get/SetContext). The classic NtDebug* family that
 * a Windows debugger uses is a separate rope; v0 doesn't pull
 * it. These stubs return STATUS_NOT_IMPLEMENTED explicitly so
 * callers see a clean "no debugger here" instead of generic
 * kSysNtNotImpl noise.
 *
 * NB: this is a FACADE per the subsystem-isolation rule. The
 * Win32 NtDebug* surface does not gate DuetOS-level debug
 * authority — that's still kCapDebug, enforced kernel-side on
 * SYS_PROCESS_VM_READ / SYS_THREAD_GET_CONTEXT / etc.
 * ------------------------------------------------------------------ */
__declspec(dllexport) NTSTATUS NtCreateDebugObject(HANDLE* DebugObjectHandle, ULONG DesiredAccess,
                                                   void* ObjectAttributes, ULONG Flags)
{
    (void)DebugObjectHandle;
    (void)DesiredAccess;
    (void)ObjectAttributes;
    (void)Flags;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwCreateDebugObject(HANDLE* DebugObjectHandle, ULONG DesiredAccess,
                                                   void* ObjectAttributes, ULONG Flags)
{
    return NtCreateDebugObject(DebugObjectHandle, DesiredAccess, ObjectAttributes, Flags);
}

__declspec(dllexport) NTSTATUS NtDebugActiveProcess(HANDLE ProcessHandle, HANDLE DebugObjectHandle)
{
    (void)ProcessHandle;
    (void)DebugObjectHandle;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwDebugActiveProcess(HANDLE ProcessHandle, HANDLE DebugObjectHandle)
{
    return NtDebugActiveProcess(ProcessHandle, DebugObjectHandle);
}

__declspec(dllexport) NTSTATUS NtDebugContinue(HANDLE DebugObjectHandle, void* ClientId, ULONG ContinueStatus)
{
    (void)DebugObjectHandle;
    (void)ClientId;
    (void)ContinueStatus;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwDebugContinue(HANDLE DebugObjectHandle, void* ClientId, ULONG ContinueStatus)
{
    return NtDebugContinue(DebugObjectHandle, ClientId, ContinueStatus);
}

__declspec(dllexport) NTSTATUS NtWaitForDebugEvent(HANDLE DebugObjectHandle, BOOL Alertable, void* Timeout,
                                                   void* WaitStateChange)
{
    (void)DebugObjectHandle;
    (void)Alertable;
    (void)Timeout;
    (void)WaitStateChange;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwWaitForDebugEvent(HANDLE DebugObjectHandle, BOOL Alertable, void* Timeout,
                                                   void* WaitStateChange)
{
    return NtWaitForDebugEvent(DebugObjectHandle, Alertable, Timeout, WaitStateChange);
}

__declspec(dllexport) NTSTATUS NtRemoveProcessDebug(HANDLE ProcessHandle, HANDLE DebugObjectHandle)
{
    (void)ProcessHandle;
    (void)DebugObjectHandle;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwRemoveProcessDebug(HANDLE ProcessHandle, HANDLE DebugObjectHandle)
{
    return NtRemoveProcessDebug(ProcessHandle, DebugObjectHandle);
}

__declspec(dllexport) NTSTATUS NtSetInformationDebugObject(HANDLE DebugObjectHandle, ULONG DebugObjectInformationClass,
                                                           void* DebugInformation, ULONG DebugInformationLength,
                                                           ULONG* ReturnLength)
{
    (void)DebugObjectHandle;
    (void)DebugObjectInformationClass;
    (void)DebugInformation;
    (void)DebugInformationLength;
    (void)ReturnLength;
    return (NTSTATUS)0xC0000002;
}

__declspec(dllexport) NTSTATUS ZwSetInformationDebugObject(HANDLE DebugObjectHandle, ULONG DebugObjectInformationClass,
                                                           void* DebugInformation, ULONG DebugInformationLength,
                                                           ULONG* ReturnLength)
{
    return NtSetInformationDebugObject(DebugObjectHandle, DebugObjectInformationClass, DebugInformation,
                                       DebugInformationLength, ReturnLength);
}

__declspec(dllexport) NTSTATUS NtQueryDebugFilterState(ULONG ComponentId, ULONG Level)
{
    (void)ComponentId;
    (void)Level;
    /* TRUE = component logging enabled. v0 returns FALSE
     * uniformly — no debug logging filter. */
    return 0;
}
