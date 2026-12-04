/*
 * userland/libs/ntdll_32/ntdll_32.c
 *
 * Freestanding DuetOS ntdll.dll (i386 / PE32 companion) — native NT
 * syscalls, Rtl* string/heap/NLS/sync/version helpers, and 32-bit
 * fs:[0] SEH unwinding (RtlUnwind).
 */

#include "../common/duet32_syscall.h"

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned short WCHAR;
typedef unsigned int UINT;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef int LONG;
typedef int NTSTATUS;
typedef unsigned int SIZE_T;
typedef void* HANDLE;
typedef unsigned char BOOLEAN;

#define STATUS_SUCCESS ((NTSTATUS)0x00000000)
#define STATUS_TIMEOUT ((NTSTATUS)0x00000102)
#define STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define STATUS_NO_MEMORY ((NTSTATUS)0xC0000017)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define STATUS_NO_MORE_ENTRIES ((NTSTATUS)0x8000001A)

#define DUET32_HEAP_VA 0x50000000u

typedef struct _UNICODE_STRING32
{
    WORD Length;
    WORD MaximumLength;
    WCHAR* Buffer;
} UNICODE_STRING32;

typedef struct _ANSI_STRING32
{
    WORD Length;
    WORD MaximumLength;
    char* Buffer;
} ANSI_STRING32;

typedef struct _OBJECT_ATTRIBUTES32
{
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING32* ObjectName;
    ULONG Attributes;
    void* SecurityDescriptor;
    void* SecurityQualityOfService;
} OBJECT_ATTRIBUTES32;

typedef struct _RTL_CRITICAL_SECTION32
{
    void* DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG SpinCount;
} RTL_CRITICAL_SECTION32;

typedef struct _OSVERSIONINFOW32
{
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} OSVERSIONINFOW32;

typedef struct _EXCEPTION_REGISTRATION_RECORD32
{
    struct _EXCEPTION_REGISTRATION_RECORD32* Next;
    int(__cdecl* Handler)(void* ExceptionRecord, void* EstablisherFrame, void* ContextRecord, void* DispatcherContext);
} EXCEPTION_REGISTRATION_RECORD32;

typedef struct _EXCEPTION_RECORD32
{
    DWORD ExceptionCode;
    DWORD ExceptionFlags;
    struct _EXCEPTION_RECORD32* ExceptionRecord;
    void* ExceptionAddress;
    DWORD NumberParameters;
    DWORD ExceptionInformation[15];
} EXCEPTION_RECORD32;

/* ------------------------------------------------------------------
 * Memory & error helpers
 * ------------------------------------------------------------------ */

__declspec(dllexport) void __stdcall RtlZeroMemory(void* dst, SIZE_T len)
{
    BYTE* p = (BYTE*)dst;
    for (SIZE_T i = 0; i < len; ++i)
        p[i] = 0;
}

__declspec(dllexport) void __stdcall RtlFillMemory(void* dst, SIZE_T len, BYTE fill)
{
    BYTE* p = (BYTE*)dst;
    for (SIZE_T i = 0; i < len; ++i)
        p[i] = fill;
}

__declspec(dllexport) void __stdcall RtlMoveMemory(void* dst, const void* src, SIZE_T len)
{
    BYTE* d = (BYTE*)dst;
    const BYTE* s = (const BYTE*)src;
    if (d < s)
    {
        for (SIZE_T i = 0; i < len; ++i)
            d[i] = s[i];
    }
    else
    {
        for (SIZE_T i = len; i > 0; --i)
            d[i - 1] = s[i - 1];
    }
}

__declspec(dllexport) void __stdcall RtlCopyMemory(void* dst, const void* src, SIZE_T len)
{
    RtlMoveMemory(dst, src, len);
}

__declspec(dllexport) SIZE_T __stdcall RtlCompareMemory(const void* a, const void* b, SIZE_T len)
{
    const BYTE* x = (const BYTE*)a;
    const BYTE* y = (const BYTE*)b;
    SIZE_T i = 0;
    while (i < len && x[i] == y[i])
        ++i;
    return i;
}

__declspec(dllexport) DWORD __stdcall RtlGetLastWin32Error(void)
{
    return (DWORD)duet_syscall0(9 /* SYS_GETLASTERROR */);
}

__declspec(dllexport) void __stdcall RtlSetLastWin32Error(DWORD err)
{
    duet_syscall1(10 /* SYS_SETLASTERROR */, err);
}

__declspec(dllexport) ULONG __stdcall RtlNtStatusToDosError(NTSTATUS status)
{
    switch ((ULONG)status)
    {
    case 0x00000000u:
        return 0u;
    case 0xC0000002u:
        return 120u; /* ERROR_CALL_NOT_IMPLEMENTED */
    case 0xC0000004u:
        return 24u; /* ERROR_BAD_LENGTH */
    case 0xC0000008u:
        return 6u; /* ERROR_INVALID_HANDLE */
    case 0xC000000Du:
        return 87u; /* ERROR_INVALID_PARAMETER */
    case 0xC000000Fu:
    case 0xC0000034u:
        return 2u; /* ERROR_FILE_NOT_FOUND */
    case 0xC0000017u:
        return 8u; /* ERROR_NOT_ENOUGH_MEMORY */
    case 0xC0000022u:
        return 5u; /* ERROR_ACCESS_DENIED */
    case 0xC0000023u:
        return 122u; /* ERROR_INSUFFICIENT_BUFFER */
    case 0xC000003Au:
        return 3u; /* ERROR_PATH_NOT_FOUND */
    case 0x8000001Au:
        return 259u; /* ERROR_NO_MORE_ITEMS */
    default:
        return 317u; /* ERROR_MR_MID_NOT_FOUND */
    }
}

__declspec(dllexport) void* __stdcall RtlEncodePointer(void* ptr)
{
    return (void*)((ULONG)ptr ^ 0x5A3C96A5u);
}

__declspec(dllexport) void* __stdcall RtlDecodePointer(void* ptr)
{
    return (void*)((ULONG)ptr ^ 0x5A3C96A5u);
}

/* ------------------------------------------------------------------
 * Heap (wired to SYS_HEAPEX_* 194..197)
 * ------------------------------------------------------------------ */

__declspec(dllexport) void* __stdcall RtlAllocateHeap(HANDLE hHeap, ULONG flags, SIZE_T size)
{
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    ULONG ptr = (ULONG)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, heap, size);
    if (ptr != 0 && (flags & 0x00000008u) != 0)
        RtlZeroMemory((void*)ptr, size);
    return (void*)ptr;
}

__declspec(dllexport) BOOLEAN __stdcall RtlFreeHeap(HANDLE hHeap, ULONG flags, void* ptr)
{
    (void)flags;
    if (ptr == (void*)0)
        return 1;
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    duet_syscall2(195 /* SYS_HEAPEX_FREE */, heap, (ULONG)ptr);
    return 1;
}

__declspec(dllexport) void* __stdcall RtlReAllocateHeap(HANDLE hHeap, ULONG flags, void* ptr, SIZE_T size)
{
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    ULONG rv = (ULONG)duet_syscall3(197 /* SYS_HEAPEX_REALLOC */, heap, (ULONG)ptr, size);
    if (rv != 0 && (flags & 0x00000008u) != 0 && ptr == (void*)0)
        RtlZeroMemory((void*)rv, size);
    return (void*)rv;
}

__declspec(dllexport) SIZE_T __stdcall RtlSizeHeap(HANDLE hHeap, ULONG flags, const void* ptr)
{
    (void)flags;
    if (ptr == (const void*)0)
        return 0;
    ULONG heap = hHeap ? (ULONG)hHeap : DUET32_HEAP_VA;
    return (SIZE_T)duet_syscall2(196 /* SYS_HEAPEX_SIZE */, heap, (ULONG)ptr);
}

/* ------------------------------------------------------------------
 * NLS & String conversions (used directly by SysWOW64/sort.exe etc.)
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall RtlMultiByteToUnicodeN(WCHAR* UnicodeString, ULONG MaxBytesInUnicodeString,
                                                                ULONG* BytesInUnicodeString,
                                                                const char* MultiByteString,
                                                                ULONG BytesInMultiByteString)
{
    if (MultiByteString == (const char*)0 && BytesInMultiByteString > 0)
        return STATUS_INVALID_PARAMETER;
    ULONG max_chars = MaxBytesInUnicodeString / 2u;
    ULONG n = BytesInMultiByteString < max_chars ? BytesInMultiByteString : max_chars;
    if (UnicodeString != (WCHAR*)0)
    {
        for (ULONG i = 0; i < n; ++i)
            UnicodeString[i] = (WCHAR)(unsigned char)MultiByteString[i];
    }
    if (BytesInUnicodeString != (ULONG*)0)
        *BytesInUnicodeString = n * 2u;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlOemToUnicodeN(WCHAR* UnicodeString, ULONG MaxBytesInUnicodeString,
                                                          ULONG* BytesInUnicodeString, const char* OemString,
                                                          ULONG BytesInOemString)
{
    return RtlMultiByteToUnicodeN(UnicodeString, MaxBytesInUnicodeString, BytesInUnicodeString, OemString,
                                  BytesInOemString);
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeToMultiByteN(char* MultiByteString, ULONG MaxBytesInMultiByteString,
                                                                ULONG* BytesInMultiByteString,
                                                                const WCHAR* UnicodeString, ULONG BytesInUnicodeString)
{
    if (UnicodeString == (const WCHAR*)0 && BytesInUnicodeString > 0)
        return STATUS_INVALID_PARAMETER;
    ULONG src_chars = BytesInUnicodeString / 2u;
    ULONG n = src_chars < MaxBytesInMultiByteString ? src_chars : MaxBytesInMultiByteString;
    if (MultiByteString != (char*)0)
    {
        for (ULONG i = 0; i < n; ++i)
        {
            WCHAR c = UnicodeString[i];
            MultiByteString[i] = (c <= 0xFFu) ? (char)(unsigned char)c : '?';
        }
    }
    if (BytesInMultiByteString != (ULONG*)0)
        *BytesInMultiByteString = n;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeToOemN(char* OemString, ULONG MaxBytesInOemString,
                                                          ULONG* BytesInOemString, const WCHAR* UnicodeString,
                                                          ULONG BytesInUnicodeString)
{
    return RtlUnicodeToMultiByteN(OemString, MaxBytesInOemString, BytesInOemString, UnicodeString,
                                  BytesInUnicodeString);
}

__declspec(dllexport) NTSTATUS __stdcall RtlMultiByteToUnicodeSize(ULONG* BytesInUnicodeString,
                                                                   const char* MultiByteString,
                                                                   ULONG BytesInMultiByteString)
{
    (void)MultiByteString;
    if (BytesInUnicodeString == (ULONG*)0)
        return STATUS_INVALID_PARAMETER;
    *BytesInUnicodeString = BytesInMultiByteString * 2u;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeToMultiByteSize(ULONG* BytesInMultiByteString,
                                                                   const WCHAR* UnicodeString,
                                                                   ULONG BytesInUnicodeString)
{
    (void)UnicodeString;
    if (BytesInMultiByteString == (ULONG*)0)
        return STATUS_INVALID_PARAMETER;
    *BytesInMultiByteString = BytesInUnicodeString / 2u;
    return STATUS_SUCCESS;
}

__declspec(dllexport) void __stdcall RtlInitUnicodeString(UNICODE_STRING32* dest, const WCHAR* src)
{
    if (dest == (UNICODE_STRING32*)0)
        return;
    if (src == (const WCHAR*)0)
    {
        dest->Length = 0;
        dest->MaximumLength = 0;
        dest->Buffer = (WCHAR*)0;
        return;
    }
    ULONG n = 0;
    while (n < 32766u && src[n] != 0)
        ++n;
    dest->Length = (WORD)(n * 2u);
    dest->MaximumLength = (WORD)((n + 1u) * 2u);
    dest->Buffer = (WCHAR*)src;
}

__declspec(dllexport) void __stdcall RtlInitAnsiString(ANSI_STRING32* dest, const char* src)
{
    if (dest == (ANSI_STRING32*)0)
        return;
    if (src == (const char*)0)
    {
        dest->Length = 0;
        dest->MaximumLength = 0;
        dest->Buffer = (char*)0;
        return;
    }
    ULONG n = 0;
    while (n < 65534u && src[n] != 0)
        ++n;
    dest->Length = (WORD)n;
    dest->MaximumLength = (WORD)(n + 1u);
    dest->Buffer = (char*)src;
}

__declspec(dllexport) void __stdcall RtlFreeUnicodeString(UNICODE_STRING32* s)
{
    if (s == (UNICODE_STRING32*)0)
        return;
    if (s->Buffer != (WCHAR*)0)
        RtlFreeHeap((HANDLE)DUET32_HEAP_VA, 0, s->Buffer);
    s->Length = 0;
    s->MaximumLength = 0;
    s->Buffer = (WCHAR*)0;
}

__declspec(dllexport) void __stdcall RtlFreeAnsiString(ANSI_STRING32* s)
{
    if (s == (ANSI_STRING32*)0)
        return;
    if (s->Buffer != (char*)0)
        RtlFreeHeap((HANDLE)DUET32_HEAP_VA, 0, s->Buffer);
    s->Length = 0;
    s->MaximumLength = 0;
    s->Buffer = (char*)0;
}

__declspec(dllexport) NTSTATUS __stdcall RtlAnsiStringToUnicodeString(UNICODE_STRING32* dest, const ANSI_STRING32* src,
                                                                      BOOLEAN alloc_dest)
{
    if (dest == (UNICODE_STRING32*)0 || src == (const ANSI_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    ULONG need = ((ULONG)src->Length + 1u) * 2u;
    if (alloc_dest)
    {
        WCHAR* buf = (WCHAR*)RtlAllocateHeap((HANDLE)DUET32_HEAP_VA, 0, need);
        if (buf == (WCHAR*)0)
            return STATUS_NO_MEMORY;
        dest->Buffer = buf;
        dest->MaximumLength = (WORD)need;
    }
    else if (dest->Buffer == (WCHAR*)0 || dest->MaximumLength < need)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }
    for (ULONG i = 0; i < src->Length; ++i)
        dest->Buffer[i] = (WCHAR)(unsigned char)src->Buffer[i];
    dest->Buffer[src->Length] = 0;
    dest->Length = (WORD)(src->Length * 2u);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlUnicodeStringToAnsiString(ANSI_STRING32* dest, const UNICODE_STRING32* src,
                                                                      BOOLEAN alloc_dest)
{
    if (dest == (ANSI_STRING32*)0 || src == (const UNICODE_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    ULONG chars = (ULONG)src->Length / 2u;
    ULONG need = chars + 1u;
    if (alloc_dest)
    {
        char* buf = (char*)RtlAllocateHeap((HANDLE)DUET32_HEAP_VA, 0, need);
        if (buf == (char*)0)
            return STATUS_NO_MEMORY;
        dest->Buffer = buf;
        dest->MaximumLength = (WORD)need;
    }
    else if (dest->Buffer == (char*)0 || dest->MaximumLength < need)
    {
        return STATUS_BUFFER_TOO_SMALL;
    }
    for (ULONG i = 0; i < chars; ++i)
    {
        WCHAR c = src->Buffer[i];
        dest->Buffer[i] = (c <= 0xFFu) ? (char)(unsigned char)c : '?';
    }
    dest->Buffer[chars] = '\0';
    dest->Length = (WORD)chars;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------
 * 32-bit fs:[0] SEH unwinding (RtlUnwind) + RtlCaptureContext
 * ------------------------------------------------------------------ */

static EXCEPTION_REGISTRATION_RECORD32* ntdll32_get_seh_head(void)
{
    EXCEPTION_REGISTRATION_RECORD32* head;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(head));
    return head;
}

static void ntdll32_set_seh_head(EXCEPTION_REGISTRATION_RECORD32* head)
{
    __asm__ volatile("movl %0, %%fs:0" : : "r"(head) : "memory");
}

__declspec(dllexport) void __stdcall RtlUnwind(void* TargetFrame, void* TargetIp, EXCEPTION_RECORD32* ExceptionRecord,
                                               void* ReturnValue)
{
    (void)TargetIp;
    (void)ReturnValue;
    EXCEPTION_RECORD32 local_rec;
    EXCEPTION_RECORD32* rec = ExceptionRecord;
    if (rec == (EXCEPTION_RECORD32*)0)
    {
        RtlZeroMemory(&local_rec, sizeof(local_rec));
        local_rec.ExceptionCode = 0xC0000027u;  /* STATUS_UNWIND */
        local_rec.ExceptionFlags = 0x00000002u; /* EXCEPTION_UNWINDING */
        rec = &local_rec;
    }
    else
    {
        rec->ExceptionFlags |= 0x00000002u; /* EXCEPTION_UNWINDING */
    }
    if (TargetFrame == (void*)0)
        rec->ExceptionFlags |= 0x00000004u; /* EXCEPTION_EXIT_UNWIND */

    BYTE dummy_ctx[716];
    RtlZeroMemory(dummy_ctx, sizeof(dummy_ctx));
    EXCEPTION_REGISTRATION_RECORD32* cur = ntdll32_get_seh_head();
    while (cur != (EXCEPTION_REGISTRATION_RECORD32*)0 && cur != (EXCEPTION_REGISTRATION_RECORD32*)0xFFFFFFFFu &&
           cur != (EXCEPTION_REGISTRATION_RECORD32*)TargetFrame)
    {
        EXCEPTION_REGISTRATION_RECORD32* next = cur->Next;
        void* disp = (void*)0;
        if (cur->Handler != 0)
            (void)cur->Handler(rec, cur, dummy_ctx, &disp);
        ntdll32_set_seh_head(next);
        cur = next;
    }
}

__declspec(dllexport) void __stdcall RtlCaptureContext(void* ContextRecord)
{
    if (ContextRecord != (void*)0)
        RtlZeroMemory(ContextRecord, 716);
}

/* ------------------------------------------------------------------
 * Synchronization (Critical Sections, SRW locks, WaitOnAddress)
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall RtlInitializeCriticalSectionAndSpinCount(RTL_CRITICAL_SECTION32* cs,
                                                                                  ULONG spin_count)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return STATUS_INVALID_PARAMETER;
    cs->DebugInfo = (void*)0;
    cs->LockCount = 0;
    cs->RecursionCount = 0;
    cs->OwningThread = (HANDLE)0;
    cs->LockSemaphore = (HANDLE)0;
    cs->SpinCount = spin_count;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlInitializeCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    return RtlInitializeCriticalSectionAndSpinCount(cs, 0);
}

__declspec(dllexport) NTSTATUS __stdcall RtlDeleteCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs != (RTL_CRITICAL_SECTION32*)0)
        RtlZeroMemory(cs, sizeof(*cs));
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall RtlEnterCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return STATUS_INVALID_PARAMETER;
    ULONG tid = (ULONG)duet_syscall0(1 /* SYS_GETPID */);
    for (;;)
    {
        ULONG expected = 0;
        if (__atomic_compare_exchange_n((ULONG volatile*)&cs->OwningThread, &expected, tid, 0, __ATOMIC_SEQ_CST,
                                        __ATOMIC_SEQ_CST))
        {
            cs->RecursionCount = 1;
            cs->LockCount = 1;
            return STATUS_SUCCESS;
        }
        if (expected == tid)
        {
            cs->RecursionCount += 1;
            cs->LockCount += 1;
            return STATUS_SUCCESS;
        }
        duet_syscall0(3 /* SYS_YIELD */);
    }
}

__declspec(dllexport) NTSTATUS __stdcall RtlLeaveCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return STATUS_INVALID_PARAMETER;
    cs->RecursionCount -= 1;
    cs->LockCount -= 1;
    if (cs->RecursionCount <= 0)
    {
        cs->RecursionCount = 0;
        __atomic_store_n((ULONG volatile*)&cs->OwningThread, 0u, __ATOMIC_RELEASE);
    }
    return STATUS_SUCCESS;
}

__declspec(dllexport) BOOLEAN __stdcall RtlTryEnterCriticalSection(RTL_CRITICAL_SECTION32* cs)
{
    if (cs == (RTL_CRITICAL_SECTION32*)0)
        return 0;
    ULONG tid = (ULONG)duet_syscall0(1 /* SYS_GETPID */);
    ULONG expected = 0;
    if (__atomic_compare_exchange_n((ULONG volatile*)&cs->OwningThread, &expected, tid, 0, __ATOMIC_SEQ_CST,
                                    __ATOMIC_SEQ_CST))
    {
        cs->RecursionCount = 1;
        cs->LockCount = 1;
        return 1;
    }
    if (expected == tid)
    {
        cs->RecursionCount += 1;
        cs->LockCount += 1;
        return 1;
    }
    return 0;
}

__declspec(dllexport) void __stdcall RtlInitializeSRWLock(void* srw)
{
    if (srw != (void*)0)
        *(ULONG*)srw = 0u;
}

__declspec(dllexport) void __stdcall RtlAcquireSRWLockExclusive(void* srw)
{
    if (srw == (void*)0)
        return;
    ULONG volatile* slot = (ULONG volatile*)srw;
    for (;;)
    {
        ULONG expected = 0;
        if (__atomic_compare_exchange_n(slot, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        duet_syscall0(3 /* SYS_YIELD */);
    }
}

__declspec(dllexport) void __stdcall RtlReleaseSRWLockExclusive(void* srw)
{
    if (srw != (void*)0)
        __atomic_store_n((ULONG volatile*)srw, 0u, __ATOMIC_RELEASE);
}

__declspec(dllexport) void __stdcall RtlAcquireSRWLockShared(void* srw)
{
    RtlAcquireSRWLockExclusive(srw);
}

__declspec(dllexport) void __stdcall RtlReleaseSRWLockShared(void* srw)
{
    RtlReleaseSRWLockExclusive(srw);
}

__declspec(dllexport) NTSTATUS __stdcall RtlWaitOnAddress(volatile void* addr, void* cmp, SIZE_T size,
                                                          const long long* timeout)
{
    if (addr == (volatile void*)0 || cmp == (void*)0 || (size != 1 && size != 2 && size != 4 && size != 8))
        return STATUS_INVALID_PARAMETER;
    ULONG ms = 0xFFFFFFFFu;
    if (timeout != (const long long*)0)
        ms = (*timeout == 0) ? 0u : 10u;
    int rv = duet_syscall4(208 /* SYS_WAIT_ON_ADDRESS */, (ULONG)addr, (ULONG)cmp, size, ms);
    return (rv == 258) ? STATUS_TIMEOUT : STATUS_SUCCESS;
}

__declspec(dllexport) void __stdcall RtlWakeAddressSingle(void* addr)
{
    duet_syscall2(209 /* SYS_WAKE_BY_ADDRESS */, (ULONG)addr, 0u);
}

__declspec(dllexport) void __stdcall RtlWakeAddressAll(void* addr)
{
    duet_syscall2(209 /* SYS_WAKE_BY_ADDRESS */, (ULONG)addr, 1u);
}

/* ------------------------------------------------------------------
 * Version & OS info
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall RtlGetVersion(OSVERSIONINFOW32* info)
{
    if (info == (OSVERSIONINFOW32*)0)
        return STATUS_INVALID_PARAMETER;
    info->dwMajorVersion = 10u;
    info->dwMinorVersion = 0u;
    info->dwBuildNumber = 19045u;
    info->dwPlatformId = 2u;
    info->szCSDVersion[0] = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) unsigned long long __stdcall VerSetConditionMask(unsigned long long mask, ULONG type_mask,
                                                                       BYTE cond)
{
    ULONG bit = 0;
    ULONG t = type_mask;
    while (t > 1u)
    {
        t >>= 1;
        ++bit;
    }
    return mask | (((unsigned long long)(cond & 7u)) << (bit * 3u));
}

__declspec(dllexport) NTSTATUS __stdcall RtlVerifyVersionInfo(void* info, ULONG type_mask, unsigned long long cond_mask)
{
    (void)info;
    (void)type_mask;
    (void)cond_mask;
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------
 * Core Nt* syscalls
 * ------------------------------------------------------------------ */

__declspec(dllexport) NTSTATUS __stdcall NtClose(HANDLE h)
{
    int rv = duet_syscall1(22 /* SYS_FILE_CLOSE */, (ULONG)h);
    return rv < 0 ? STATUS_INVALID_HANDLE : STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall ZwClose(HANDLE h)
{
    return NtClose(h);
}

__declspec(dllexport) NTSTATUS __stdcall NtTerminateProcess(HANDLE hProcess, NTSTATUS ExitStatus)
{
    (void)hProcess;
    duet_syscall1(0 /* SYS_EXIT */, (ULONG)ExitStatus);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall ZwTerminateProcess(HANDLE hProcess, NTSTATUS ExitStatus)
{
    return NtTerminateProcess(hProcess, ExitStatus);
}

__declspec(dllexport) NTSTATUS __stdcall NtYieldExecution(void)
{
    duet_syscall0(3 /* SYS_YIELD */);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtDelayExecution(BOOLEAN Alertable, const long long* DelayInterval)
{
    (void)Alertable;
    ULONG ms = 0;
    if (DelayInterval != (const long long*)0 && *DelayInterval < 0)
    {
        /* Approximate (-interval) / 10000 using 32-bit arithmetic (avoids _aulldiv). */
        unsigned long long neg = (unsigned long long)(-(*DelayInterval));
        ULONG lo = (ULONG)(neg & 0xFFFFFFFFULL);
        ULONG hi = (ULONG)(neg >> 32);
        ms = (hi != 0) ? 1000u : (lo / 10000u);
    }
    duet_syscall1(19 /* SYS_SLEEP_MS */, ms);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryPerformanceCounter(long long* counter, long long* freq)
{
    if (counter != (long long*)0)
        *counter = (long long)(unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */);
    if (freq != (long long*)0)
        *freq = 100LL;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQuerySystemTime(long long* sys_time)
{
    if (sys_time == (long long*)0)
        return STATUS_INVALID_PARAMETER;
    *sys_time = 0x01DA43B5DC9E0000LL + ((long long)(unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) * 100000LL);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQuerySystemInformation(ULONG cls, void* buf, ULONG len, ULONG* ret_len)
{
    if (buf == (void*)0 && len != 0)
        return STATUS_INVALID_PARAMETER;
    if (cls == 0u /* SystemBasicInformation */)
    {
        const ULONG total = 44u; /* x86 SYSTEM_BASIC_INFORMATION */
        if (ret_len)
            *ret_len = total;
        if (len < total || buf == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(buf, total);
        BYTE* out = (BYTE*)buf;
        *(ULONG*)(out + 4) = 10000u;  /* TimerResolution */
        *(ULONG*)(out + 8) = 4096u;   /* PageSize */
        *(ULONG*)(out + 24) = 65536u; /* AllocationGranularity */
        out[40] = 1;                  /* NumberOfProcessors */
        return STATUS_SUCCESS;
    }
    if (cls == 1u /* SystemProcessorInformation */)
    {
        const ULONG total = 12u;
        if (ret_len)
            *ret_len = total;
        if (len < total || buf == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(buf, total);
        BYTE* out = (BYTE*)buf;
        *(WORD*)(out + 0) = 0u; /* PROCESSOR_ARCHITECTURE_INTEL */
        *(WORD*)(out + 2) = 6u;
        *(WORD*)(out + 6) = 1u;
        return STATUS_SUCCESS;
    }
    if (cls == 3u /* SystemTimeOfDayInformation */)
    {
        const ULONG total = 32u;
        if (ret_len)
            *ret_len = total;
        if (len < total || buf == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(buf, total);
        long long now = 0;
        NtQuerySystemTime(&now);
        *(long long*)buf = now;
        *(long long*)((BYTE*)buf + 8) = now;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_IMPLEMENTED;
}

__declspec(dllexport) NTSTATUS __stdcall ZwQuerySystemInformation(ULONG cls, void* buf, ULONG len, ULONG* ret_len)
{
    return NtQuerySystemInformation(cls, buf, len, ret_len);
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryInformationProcess(HANDLE hProcess, ULONG cls, void* info, ULONG len,
                                                                   ULONG* ret_len)
{
    (void)hProcess;
    if (info == (void*)0 && len != 0)
        return STATUS_INVALID_PARAMETER;
    if (cls == 0u /* ProcessBasicInformation (x86 = 24B) */)
    {
        if (ret_len)
            *ret_len = 24u;
        if (len < 24u || info == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        RtlZeroMemory(info, 24u);
        ULONG* u = (ULONG*)info;
        ULONG peb = 0;
        __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
        u[1] = peb;
        u[4] = (ULONG)duet_syscall0(8 /* SYS_GETPROCID */);
        return STATUS_SUCCESS;
    }
    if (cls == 26u /* ProcessWow64Information */)
    {
        if (ret_len)
            *ret_len = 4u;
        if (len < 4u || info == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        *(ULONG*)info = 1u; /* Running under WoW64 */
        return STATUS_SUCCESS;
    }
    if (cls == 7u /* ProcessDebugPort */)
    {
        if (ret_len)
            *ret_len = 4u;
        if (len < 4u || info == (void*)0)
            return STATUS_INFO_LENGTH_MISMATCH;
        *(ULONG*)info = 0u;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_IMPLEMENTED;
}

__declspec(dllexport) NTSTATUS __stdcall ZwQueryInformationProcess(HANDLE hProcess, ULONG cls, void* info, ULONG len,
                                                                   ULONG* ret_len)
{
    return NtQueryInformationProcess(hProcess, cls, info, len, ret_len);
}

__declspec(dllexport) NTSTATUS __stdcall NtAllocateVirtualMemory(HANDLE hProcess, void** BaseAddress, ULONG ZeroBits,
                                                                 SIZE_T* RegionSize, ULONG AllocType, ULONG Protect)
{
    (void)hProcess;
    (void)ZeroBits;
    (void)AllocType;
    (void)Protect;
    if (BaseAddress == (void**)0 || RegionSize == (SIZE_T*)0)
        return STATUS_INVALID_PARAMETER;
    SIZE_T sz = (*RegionSize + 4095u) & ~4095u;
    if (sz == 0)
        sz = 4096u;
    int rv = duet_syscall2(28 /* SYS_VMAP */, (ULONG)*BaseAddress, sz);
    if (rv == 0 || rv == -1)
        return STATUS_NO_MEMORY;
    *BaseAddress = (void*)(ULONG)rv;
    *RegionSize = sz;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtFreeVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                             ULONG FreeType)
{
    (void)hProcess;
    (void)FreeType;
    if (BaseAddress == (void**)0 || RegionSize == (SIZE_T*)0)
        return STATUS_INVALID_PARAMETER;
    duet_syscall2(29 /* SYS_VUNMAP */, (ULONG)*BaseAddress, *RegionSize);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtProtectVirtualMemory(HANDLE hProcess, void** BaseAddress, SIZE_T* RegionSize,
                                                                ULONG NewProtect, ULONG* OldProtect)
{
    (void)hProcess;
    (void)BaseAddress;
    (void)RegionSize;
    (void)NewProtect;
    if (OldProtect != (ULONG*)0)
        *OldProtect = 0x04u; /* PAGE_READWRITE */
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtWaitForSingleObject(HANDLE h, BOOLEAN alertable, const long long* timeout)
{
    (void)alertable;
    ULONG ms = (timeout == (const long long*)0) ? 0xFFFFFFFFu : ((*timeout == 0) ? 0u : 100u);
    ULONG raw = (ULONG)h;
    ULONG low = raw & 0xFFFu;
    int nr = 33; /* SYS_EVENT_WAIT */
    if (low > 0x200u && low < 0x240u)
        nr = 26; /* SYS_MUTEX_WAIT */
    else if (raw >= 0x400u && raw < 0x440u)
        nr = 54; /* SYS_THREAD_WAIT */
    else if (low > 0x500u && low < 0x540u)
        nr = 53; /* SYS_SEM_WAIT */
    int rv = duet_syscall2(nr, (ULONG)h, ms);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    return (rv == 258) ? STATUS_TIMEOUT : STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateEvent(HANDLE* out, ULONG access, OBJECT_ATTRIBUTES32* oa, ULONG type,
                                                       BOOLEAN initial)
{
    (void)access;
    (void)oa;
    if (out == (HANDLE*)0)
        return STATUS_INVALID_PARAMETER;
    int rv = duet_syscall2(30 /* SYS_EVENT_CREATE */, type == 0 ? 1u : 0u, initial ? 1u : 0u);
    if (rv < 0)
        return STATUS_NO_MEMORY;
    *out = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtSetEvent(HANDLE h, LONG* prev)
{
    int rv = duet_syscall1(31 /* SYS_EVENT_SET */, (ULONG)h);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtResetEvent(HANDLE h, LONG* prev)
{
    int rv = duet_syscall1(32 /* SYS_EVENT_RESET */, (ULONG)h);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateMutant(HANDLE* out, ULONG access, OBJECT_ATTRIBUTES32* oa,
                                                        BOOLEAN initial_owner)
{
    (void)access;
    (void)oa;
    if (out == (HANDLE*)0)
        return STATUS_INVALID_PARAMETER;
    int rv = duet_syscall1(25 /* SYS_MUTEX_CREATE */, initial_owner ? 1u : 0u);
    if (rv < 0)
        return STATUS_NO_MEMORY;
    *out = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtReleaseMutant(HANDLE h, LONG* prev)
{
    int rv = duet_syscall1(27 /* SYS_MUTEX_RELEASE */, (ULONG)h);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = 0;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateSemaphore(HANDLE* out, ULONG access, OBJECT_ATTRIBUTES32* oa,
                                                           LONG initial, LONG max_cnt)
{
    (void)access;
    (void)oa;
    if (out == (HANDLE*)0 || max_cnt <= 0 || initial < 0 || initial > max_cnt)
        return STATUS_INVALID_PARAMETER;
    int rv = duet_syscall2(51 /* SYS_SEM_CREATE */, (ULONG)initial, (ULONG)max_cnt);
    if (rv < 0)
        return STATUS_NO_MEMORY;
    *out = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtReleaseSemaphore(HANDLE h, LONG count, LONG* prev)
{
    if (count <= 0)
        return STATUS_INVALID_PARAMETER;
    int rv = duet_syscall2(52 /* SYS_SEM_RELEASE */, (ULONG)h, (ULONG)count);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    if (prev)
        *prev = rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtDuplicateObject(HANDLE src_proc, HANDLE src_h, HANDLE dst_proc,
                                                           HANDLE* dst_h, ULONG access, ULONG attrs, ULONG opts)
{
    (void)access;
    (void)attrs;
    (void)opts;
    if (dst_h == (HANDLE*)0)
        return STATUS_INVALID_PARAMETER;
    if (((ULONG)src_proc == 0xFFFFFFFFu || src_proc == (HANDLE)0) &&
        ((ULONG)dst_proc == 0xFFFFFFFFu || dst_proc == (HANDLE)0))
    {
        *dst_h = src_h;
        return STATUS_SUCCESS;
    }
    return STATUS_NOT_IMPLEMENTED;
}

__declspec(dllexport) NTSTATUS __stdcall NtOpenKey(HANDLE* KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES32* oa)
{
    (void)DesiredAccess;
    if (KeyHandle == (HANDLE*)0 || oa == (OBJECT_ATTRIBUTES32*)0 || oa->ObjectName == (UNICODE_STRING32*)0 ||
        oa->ObjectName->Buffer == (WCHAR*)0)
        return STATUS_INVALID_PARAMETER;
    char path[128];
    ULONG chars = (ULONG)oa->ObjectName->Length / 2u;
    if (chars > 127u)
        chars = 127u;
    for (ULONG i = 0; i < chars; ++i)
        path[i] = (char)(oa->ObjectName->Buffer[i] & 0xFFu);
    path[chars] = '\0';
    int rv = duet_syscall3(130 /* SYS_REGISTRY */, 1u /* kOpOpenKey */, (ULONG)oa->RootDirectory, (ULONG)path);
    if (rv < 0)
        return STATUS_OBJECT_NAME_NOT_FOUND;
    *KeyHandle = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtCreateKey(HANDLE* KeyHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES32* oa,
                                                     ULONG TitleIndex, UNICODE_STRING32* Class, ULONG CreateOptions,
                                                     ULONG* Disposition)
{
    (void)DesiredAccess;
    (void)TitleIndex;
    (void)Class;
    (void)CreateOptions;
    if (KeyHandle == (HANDLE*)0 || oa == (OBJECT_ATTRIBUTES32*)0 || oa->ObjectName == (UNICODE_STRING32*)0 ||
        oa->ObjectName->Buffer == (WCHAR*)0)
        return STATUS_INVALID_PARAMETER;
    char path[128];
    ULONG chars = (ULONG)oa->ObjectName->Length / 2u;
    if (chars > 127u)
        chars = 127u;
    for (ULONG i = 0; i < chars; ++i)
        path[i] = (char)(oa->ObjectName->Buffer[i] & 0xFFu);
    path[chars] = '\0';
    int rv = duet_syscall4(130 /* SYS_REGISTRY */, 10u /* kOpCreateKey */, (ULONG)oa->RootDirectory, (ULONG)path,
                           (ULONG)Disposition);
    if (rv < 0)
        return STATUS_OBJECT_NAME_NOT_FOUND;
    *KeyHandle = (HANDLE)(ULONG)rv;
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtDeleteKey(HANDLE KeyHandle)
{
    int rv = duet_syscall3(130 /* SYS_REGISTRY */, 11u /* kOpDeleteKey */, (ULONG)KeyHandle, 0u);
    return rv < 0 ? STATUS_OBJECT_NAME_NOT_FOUND : STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryValueKey(HANDLE KeyHandle, const UNICODE_STRING32* ValueName,
                                                         ULONG InfoClass, void* Info, ULONG Len, ULONG* ResultLen)
{
    (void)InfoClass;
    if (ValueName == (const UNICODE_STRING32*)0 || ResultLen == (ULONG*)0)
        return STATUS_INVALID_PARAMETER;
    char vname[64];
    ULONG chars = (ULONG)ValueName->Length / 2u;
    if (chars > 63u)
        chars = 63u;
    for (ULONG i = 0; i < chars; ++i)
        vname[i] = (char)(ValueName->Buffer[i] & 0xFFu);
    vname[chars] = '\0';
    BYTE payload[128];
    ULONG vtype = 0;
    int got = duet_syscall6(130 /* SYS_REGISTRY */, 3u /* kOpQueryValue */, (ULONG)KeyHandle, (ULONG)vname,
                            (ULONG)payload, sizeof(payload), (ULONG)&vtype);
    if (got < 0)
        return STATUS_OBJECT_NAME_NOT_FOUND;
    ULONG need = 12u + (ULONG)got;
    *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    ULONG* hdr = (ULONG*)Info;
    hdr[0] = 0u;
    hdr[1] = vtype;
    hdr[2] = (ULONG)got;
    RtlCopyMemory((BYTE*)Info + 12, payload, (SIZE_T)got);
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtSetValueKey(HANDLE KeyHandle, const UNICODE_STRING32* ValueName,
                                                       ULONG TitleIndex, ULONG Type, const void* Data, ULONG DataSize)
{
    (void)TitleIndex;
    if (ValueName == (const UNICODE_STRING32*)0)
        return STATUS_INVALID_PARAMETER;
    char vname[64];
    ULONG chars = (ULONG)ValueName->Length / 2u;
    if (chars > 63u)
        chars = 63u;
    for (ULONG i = 0; i < chars; ++i)
        vname[i] = (char)(ValueName->Buffer[i] & 0xFFu);
    vname[chars] = '\0';
    struct
    {
        unsigned long long key_handle;
        unsigned long long name_va;
        unsigned long long type;
        unsigned long long data_va;
        unsigned long long data_len;
    } args;
    args.key_handle = (unsigned long long)(ULONG)KeyHandle;
    args.name_va = (unsigned long long)(ULONG)vname;
    args.type = (unsigned long long)Type;
    args.data_va = (unsigned long long)(ULONG)Data;
    args.data_len = (unsigned long long)DataSize;
    int rv = duet_syscall2(130 /* SYS_REGISTRY */, 4u /* kOpSetValue */, (ULONG)&args);
    return rv < 0 ? STATUS_INVALID_HANDLE : STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtEnumerateKey(HANDLE KeyHandle, ULONG Index, ULONG InfoClass, void* Info,
                                                        ULONG Len, ULONG* ResultLen)
{
    (void)InfoClass;
    char name[64];
    int got = duet_syscall5(130 /* SYS_REGISTRY */, 9u /* kOpEnumerateKey */, (ULONG)KeyHandle, Index, (ULONG)name,
                            sizeof(name));
    if (got < 0)
        return STATUS_NO_MORE_ENTRIES;
    ULONG name_bytes = (ULONG)got * 2u;
    ULONG need = 16u + name_bytes;
    if (ResultLen)
        *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(Info, need);
    *(ULONG*)((BYTE*)Info + 12) = name_bytes;
    WCHAR* dst = (WCHAR*)((BYTE*)Info + 16);
    for (int i = 0; i < got; ++i)
        dst[i] = (WCHAR)(unsigned char)name[i];
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtEnumerateValueKey(HANDLE KeyHandle, ULONG Index, ULONG InfoClass, void* Info,
                                                             ULONG Len, ULONG* ResultLen)
{
    (void)InfoClass;
    struct
    {
        unsigned long long key_handle;
        unsigned long long index;
        unsigned long long name_buf_va;
        unsigned long long name_cap;
        unsigned long long type_out_va;
        unsigned long long data_buf_va;
        unsigned long long data_cap;
        unsigned long long data_len_out_va;
    } req;
    char name[64];
    BYTE data[128];
    unsigned long long vtype = 0;
    unsigned long long dlen = 0;
    req.key_handle = (unsigned long long)(ULONG)KeyHandle;
    req.index = (unsigned long long)Index;
    req.name_buf_va = (unsigned long long)(ULONG)name;
    req.name_cap = sizeof(name);
    req.type_out_va = (unsigned long long)(ULONG)&vtype;
    req.data_buf_va = (unsigned long long)(ULONG)data;
    req.data_cap = sizeof(data);
    req.data_len_out_va = (unsigned long long)(ULONG)&dlen;
    int nlen = duet_syscall2(130 /* SYS_REGISTRY */, 7u /* kOpEnumerateValue */, (ULONG)&req);
    if (nlen < 0)
        return STATUS_NO_MORE_ENTRIES;
    ULONG need = 12u + (ULONG)nlen * 2u;
    if (ResultLen)
        *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    ULONG* hdr = (ULONG*)Info;
    hdr[0] = 0u;
    hdr[1] = (ULONG)vtype;
    hdr[2] = (ULONG)nlen * 2u;
    WCHAR* dst = (WCHAR*)((BYTE*)Info + 12);
    for (int i = 0; i < nlen; ++i)
        dst[i] = (WCHAR)(unsigned char)name[i];
    return STATUS_SUCCESS;
}

__declspec(dllexport) NTSTATUS __stdcall NtQueryKey(HANDLE KeyHandle, ULONG InfoClass, void* Info, ULONG Len,
                                                    ULONG* ResultLen)
{
    (void)InfoClass;
    struct
    {
        unsigned long long subkey_count;
        unsigned long long max_subkey_name_len;
        unsigned long long value_count;
        unsigned long long max_value_name_len;
        unsigned long long max_value_data_len;
    } q;
    RtlZeroMemory(&q, sizeof(q));
    int rv = duet_syscall3(130 /* SYS_REGISTRY */, 8u /* kOpQueryKey */, (ULONG)KeyHandle, (ULONG)&q);
    if (rv < 0)
        return STATUS_INVALID_HANDLE;
    const ULONG need = 44u;
    if (ResultLen)
        *ResultLen = need;
    if (Info == (void*)0 || Len < need)
        return STATUS_BUFFER_TOO_SMALL;
    RtlZeroMemory(Info, need);
    ULONG* u = (ULONG*)Info;
    u[5] = (ULONG)q.subkey_count;
    u[6] = (ULONG)q.max_subkey_name_len * 2u;
    u[8] = (ULONG)q.value_count;
    u[9] = (ULONG)q.max_value_name_len * 2u;
    u[10] = (ULONG)q.max_value_data_len;
    return STATUS_SUCCESS;
}
