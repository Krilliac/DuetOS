#include "../common/duet_handle_bands.h"
#include "../common/duet_srwlock.h"
#include "kernel32_internal.h"
#include "kernel32_wpath.h"
#include "wtimer_apc.h"

typedef unsigned long NTSTATUS;

#define STATUS_SUCCESS 0x00000000UL
#define ERROR_INVALID_PARAMETER 87UL
#define ERROR_TIMEOUT_ 1460UL

extern NTSTATUS NtQueryInformationProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, void* ProcessInformation,
                                          ULONG ProcessInformationLength, ULONG* ReturnLength);
extern ULONG RtlNtStatusToDosError(NTSTATUS Status);

/* ------------------------------------------------------------------
 * Time queries
 *
 * SYS_GETTIME_FT = 17 — Windows FILETIME (100 ns ticks since 1601).
 * SYS_NOW_NS     = 18 — nanoseconds since boot (HPET-backed).
 *
 * QueryPerformanceFrequency reports 1 GHz so QPC/QPF division
 * yields seconds with ~70 ns granularity.
 * ------------------------------------------------------------------ */

__declspec(dllexport) void GetSystemTimeAsFileTime(long long* lpFileTime)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)17) /* SYS_GETTIME_FT */ : "memory");
    if (lpFileTime != (long long*)0)
        *lpFileTime = rv;
}

__declspec(dllexport) BOOL QueryPerformanceCounter(long long* lpPerformanceCount)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)18) /* SYS_NOW_NS */ : "memory");
    if (lpPerformanceCount != (long long*)0)
        *lpPerformanceCount = rv;
    return 1;
}

__declspec(dllexport) BOOL QueryPerformanceFrequency(long long* lpFrequency)
{
    /* 1 GHz — pairs with QPC's nanosecond return so subtraction
     * + division yields seconds. */
    if (lpFrequency != (long long*)0)
        *lpFrequency = 1000000000LL;
    return 1;
}

/* ------------------------------------------------------------------
 * Heap aliases
 *
 * These all alias to the per-process heap via SYS_HEAP_*.
 * GetProcessHeap returns a sentinel; HeapAlloc/Free/Size/ReAlloc
 * ignore the heap handle (single-heap-per-process v0). HeapCreate /
 * HeapDestroy pretend to succeed.
 * ------------------------------------------------------------------ */

__declspec(dllexport) HANDLE GetProcessHeap(void)
{
    /* Sentinel — matches the kernel-side default-heap base
     * (kWin32HeapVa = 0x50000000). The kernel resolves both 0
     * and 0x50000000 to the default heap; either value is
     * legal for routing. */
    return (HANDLE)0x50000000ULL;
}

/* HeapAlloc / HeapFree / HeapSize / HeapReAlloc — route through
 * SYS_HEAPEX_* (192-197) so a HeapCreate-supplied heap handle
 * targets the right secondary heap. The default-heap sentinel
 * (0x50000000) and 0 both resolve to the per-process default
 * heap on the kernel side. dwFlags is honoured for HEAP_ZERO_MEMORY
 * (0x00000008) — the alloc paths zero the payload before
 * returning. Other flags (HEAP_GENERATE_EXCEPTIONS,
 * HEAP_NO_SERIALIZE) are ignored.
 */
#define HEAP_ZERO_MEMORY 0x00000008u

__declspec(dllexport) void* HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)194), /* SYS_HEAPEX_ALLOC */
                       "D"((long long)(unsigned long long)(UINT_PTR)hHeap), "S"((long long)dwBytes)
                     : "memory");
    if (rv != 0 && (dwFlags & HEAP_ZERO_MEMORY) != 0)
    {
        unsigned char* dst = (unsigned char*)(unsigned long long)rv;
        for (SIZE_T i = 0; i < dwBytes; ++i)
            dst[i] = 0;
    }
    return (void*)rv;
}

__declspec(dllexport) BOOL HeapFree(HANDLE hHeap, DWORD dwFlags, void* lpMem)
{
    (void)dwFlags;
    if (lpMem == (void*)0)
        return 1;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)195), /* SYS_HEAPEX_FREE */
                       "D"((long long)(unsigned long long)(UINT_PTR)hHeap), "S"((long long)lpMem)
                     : "memory");
    return 1;
}

__declspec(dllexport) SIZE_T HeapSize(HANDLE hHeap, DWORD dwFlags, const void* lpMem)
{
    (void)dwFlags;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)196), /* SYS_HEAPEX_SIZE */
                       "D"((long long)(unsigned long long)(UINT_PTR)hHeap), "S"((long long)lpMem)
                     : "memory");
    return (SIZE_T)rv;
}

__declspec(dllexport) void* HeapReAlloc(HANDLE hHeap, DWORD dwFlags, void* lpMem, SIZE_T dwBytes)
{
    SIZE_T old_size = 0;
    if ((dwFlags & HEAP_ZERO_MEMORY) != 0 && lpMem != (void*)0)
        old_size = HeapSize(hHeap, 0, lpMem);
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)197), /* SYS_HEAPEX_REALLOC */
                       "D"((long long)(unsigned long long)(UINT_PTR)hHeap), "S"((long long)lpMem),
                       "d"((long long)dwBytes)
                     : "memory");
    if (rv != 0 && (dwFlags & HEAP_ZERO_MEMORY) != 0 && dwBytes > old_size)
    {
        unsigned char* dst = (unsigned char*)(unsigned long long)rv;
        for (SIZE_T i = old_size; i < dwBytes; ++i)
            dst[i] = 0;
    }
    return (void*)rv;
}

__declspec(dllexport) HANDLE HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize)
{
    (void)flOptions;
    (void)dwMaximumSize;
    /* Round initial size up to pages (4 KiB). Cap at 16 pages
     * (kWin32ExtraHeapPagesMax) on the kernel side; passing more
     * is silently clamped. dwInitialSize == 0 -> 1 page. */
    unsigned long long pages = ((unsigned long long)dwInitialSize + 0xFFFULL) >> 12;
    if (pages == 0)
        pages = 1;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)192), /* SYS_HEAPEX_CREATE */
                       "D"((long long)pages)
                     : "memory");
    if (rv == 0)
        return (HANDLE)0;
    return (HANDLE)(UINT_PTR)rv;
}

__declspec(dllexport) BOOL HeapDestroy(HANDLE hHeap)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)193), /* SYS_HEAPEX_DESTROY */
                       "D"((long long)(unsigned long long)(UINT_PTR)hHeap)
                     : "memory");
    return rv != 0;
}

/* HeapSetInformation — the two documented information classes are
 * both *hints*, which is why this is the single most-imported
 * missing kernel32 export across the x64 System32 set: the CRT
 * startup path calls it before main and ignores nothing else.
 *
 *   HeapCompatibilityInformation (0) — asks for the low-fragmentation
 *     allocator. A hint about allocator strategy; the caller cannot
 *     observe the difference except through timing.
 *   HeapEnableTerminationOnCorruption (1) — asks the heap to
 *     terminate rather than continue once it notices corruption.
 *
 * An unrecognised class is refused, so a caller probing for a
 * newer class learns the truth instead of getting a blind TRUE. */
//
// Both classes are recorded per heap (a NULL handle means the process
// default heap) in the table below and are readable through
// duetos_heap_info_recorded(). Enforcement is what is missing:
// GAP: the DuetOS heap has neither an LFH tier nor block-header
// corruption detection, so a recorded EnableTerminationOnCorruption
// buys no extra safety, and HeapQueryInformation (kernel32_io.c) does
// not yet consult duetos_heap_info_recorded().
#define DUETOS_HEAPINFO_MAX 32
typedef struct
{
    volatile unsigned long long key; /* heap handle; 0 = free slot */
    volatile DWORD compat;           /* HeapCompatibilityInformation value */
    volatile DWORD term_on_corrupt;  /* HeapEnableTerminationOnCorruption set */
} DUETOS_HEAPINFO;
static DUETOS_HEAPINFO g_heapinfo[DUETOS_HEAPINFO_MAX];

static DUETOS_HEAPINFO* heapinfo_slot(HANDLE h, int create)
{
    unsigned long long key = (unsigned long long)(UINT_PTR)h;
    if (key == 0)
        key = 0x50000000ULL; /* process default heap sentinel */
    for (int i = 0; i < DUETOS_HEAPINFO_MAX; ++i)
        if (g_heapinfo[i].key == key)
            return &g_heapinfo[i];
    if (!create)
        return (DUETOS_HEAPINFO*)0;
    for (int i = 0; i < DUETOS_HEAPINFO_MAX; ++i)
    {
        if (g_heapinfo[i].key == 0 && __sync_bool_compare_and_swap(&g_heapinfo[i].key, 0ULL, key))
        {
            g_heapinfo[i].compat = 2; /* LFH: Windows' default report */
            g_heapinfo[i].term_on_corrupt = 0;
            return &g_heapinfo[i];
        }
    }
    return (DUETOS_HEAPINFO*)0;
}

/* Read back what HeapSetInformation recorded for `heap`. Returns 1 and
 * fills the outputs when the heap has a record, else 0. */
int duetos_heap_info_recorded(HANDLE heap, DWORD* compat, DWORD* term_on_corrupt)
{
    DUETOS_HEAPINFO* s = heapinfo_slot(heap, 0);
    if (s == (DUETOS_HEAPINFO*)0)
        return 0;
    if (compat != (DWORD*)0)
        *compat = s->compat;
    if (term_on_corrupt != (DWORD*)0)
        *term_on_corrupt = s->term_on_corrupt;
    return 1;
}

__declspec(dllexport) BOOL HeapSetInformation(HANDLE HeapHandle, int HeapInformationClass, void* HeapInformation,
                                              SIZE_T HeapInformationLength)
{
    if (HeapInformationClass == 0 /* HeapCompatibilityInformation */)
    {
        if (HeapInformation == (void*)0 || HeapInformationLength < sizeof(DWORD))
        {
            SetLastError(24 /* ERROR_BAD_LENGTH */);
            return 0;
        }
        const DWORD v = *(const DWORD*)HeapInformation;
        if (v > 2)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return 0;
        }
        DUETOS_HEAPINFO* s = heapinfo_slot(HeapHandle, 1);
        if (s == (DUETOS_HEAPINFO*)0)
        {
            SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0;
        }
        s->compat = v;
        return 1;
    }
    if (HeapInformationClass == 1 /* HeapEnableTerminationOnCorruption */)
    {
        DUETOS_HEAPINFO* s = heapinfo_slot(HeapHandle, 1);
        if (s == (DUETOS_HEAPINFO*)0)
        {
            SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return 0;
        }
        s->term_on_corrupt = 1;
        return 1;
    }
    SetLastError(87 /* ERROR_INVALID_PARAMETER */);
    return 0;
}

/* ------------------------------------------------------------------
 * Locale / code page
 *
 * v0 reports a US-English / Latin-1 locale across the board.
 * Programs that branch on these mostly just want a sane default.
 * ------------------------------------------------------------------ */

__declspec(dllexport) UINT GetACP(void)
{
    return 1252; /* Western European Latin-1 ANSI code page. */
}

__declspec(dllexport) UINT GetOEMCP(void)
{
    return 437; /* Same as GetConsoleCP. */
}

__declspec(dllexport) BOOL IsValidCodePage(UINT codepage)
{
    /* Accept 437 / 1252 (the two we report) and 65001 (UTF-8). */
    return (codepage == 437 || codepage == 1252 || codepage == 65001) ? 1 : 0;
}

/* ------------------------------------------------------------------
 * MultiByteToWideChar / WideCharToMultiByte
 *
 * v0 only supports a 1:1 byte-to-wchar conversion (low byte of
 * the wchar = the source byte). Sufficient for ASCII and
 * passable for Latin-1; ignores codepage entirely. The flat
 * stubs at kOffMBtoWC / kOffWCtoMB do the same.
 * ------------------------------------------------------------------ */

__declspec(dllexport) int MultiByteToWideChar(UINT codepage, DWORD dwFlags, const char* lpMultiByteStr, int cbMultiByte,
                                              wchar_t16* lpWideCharStr, int cchWideChar)
{
    (void)codepage;
    (void)dwFlags;
    if (lpMultiByteStr == (const char*)0)
        return 0;
    /* cbMultiByte == -1 means "input is NUL-terminated; include
     * the terminator in the output". Compute length first. */
    int in_len;
    if (cbMultiByte < 0)
    {
        int n = 0;
        while (lpMultiByteStr[n] != 0)
            ++n;
        in_len = n + 1; /* include the NUL */
    }
    else
        in_len = cbMultiByte;
    if (cchWideChar == 0 || lpWideCharStr == (wchar_t16*)0)
        return in_len; /* Caller is asking for required size. */
    int copy = in_len < cchWideChar ? in_len : cchWideChar;
    for (int i = 0; i < copy; ++i)
        lpWideCharStr[i] = (wchar_t16)(unsigned char)lpMultiByteStr[i];
    return copy;
}

__declspec(dllexport) int WideCharToMultiByte(UINT codepage, DWORD dwFlags, const wchar_t16* lpWideCharStr,
                                              int cchWideChar, char* lpMultiByteStr, int cbMultiByte,
                                              const char* lpDefaultChar, BOOL* lpUsedDefaultChar)
{
    (void)codepage;
    (void)dwFlags;
    (void)lpDefaultChar;
    if (lpUsedDefaultChar != (BOOL*)0)
        *lpUsedDefaultChar = 0;
    if (lpWideCharStr == (const WCHAR_t*)0)
        return 0;
    int in_len;
    if (cchWideChar < 0)
    {
        int n = 0;
        while (lpWideCharStr[n] != 0)
            ++n;
        in_len = n + 1;
    }
    else
        in_len = cchWideChar;
    if (cbMultiByte == 0 || lpMultiByteStr == (char*)0)
        return in_len;
    int copy = in_len < cbMultiByte ? in_len : cbMultiByte;
    for (int i = 0; i < copy; ++i)
        lpMultiByteStr[i] = (char)(lpWideCharStr[i] & 0xFF);
    return copy;
}

/* ------------------------------------------------------------------
 * TLS slots
 *
 * SYS_TLS_ALLOC = 34 / FREE = 35 / GET = 36 / SET = 37.
 * Process-wide allocation and lifetime generations pair with
 * per-task slot values. TLS_OUT_OF_INDEXES = 0xFFFFFFFF is
 * returned on allocation failure / invalid slot.
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD TlsAlloc(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)34) /* SYS_TLS_ALLOC */ : "memory");
    /* Kernel returns u32(-1) on failure; pass through. */
    return (DWORD)rv;
}

__declspec(dllexport) BOOL TlsFree(DWORD slot)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)35) /* SYS_TLS_FREE */, "D"((long long)slot) : "memory");
    return rv == 0 ? 1 : 0;
}

__declspec(dllexport) void* TlsGetValue(DWORD slot)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)36) /* SYS_TLS_GET */, "D"((long long)slot) : "memory");
    return (void*)rv;
}

__declspec(dllexport) BOOL TlsSetValue(DWORD slot, void* value)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)37) /* SYS_TLS_SET */, "D"((long long)slot), "S"((long long)value)
                     : "memory");
    return rv == 0 ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Win32 sync primitives — handle-based
 *
 * Kernel state lives in Process / kernel tables (mutex, event,
 * semaphore, thread). Named primitives route directly through the
 * kernel-resident namespace (SYS_NAMED_KOBJ_OPEN_OR_CREATE = 185),
 * which returns a fresh refcounted handle per open/create and
 * enforces access control — no process-local handle cache and no
 * silent fallback to unnamed objects on failure.
 * ------------------------------------------------------------------ */

#define WIN32_NAME_LEN 64

/* Narrow a wide sync object name strictly into `dst` (capacity `cap`).
 * Returns:
 *   0  if `w` is NULL or empty (unnamed object — caller proceeds to unnamed create),
 *  >0  narrowed byte length (named object),
 *  -1  if `w` contains an unrepresentable code unit (> 0xFF) or exceeds `cap`
 *      (LastError already set; caller MUST fail closed). */
static int win32_name_w_to_a(const WCHAR_t* w, char* dst, int cap)
{
    if (!w || w[0] == 0)
    {
        if (dst && cap > 0)
            dst[0] = 0;
        return 0;
    }
    const int n = Win32WidePathToNarrow(w, dst, cap);
    if (n < 0)
    {
        if (dst && cap > 0)
            dst[0] = 0;
        SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */
                                               : 123u /* ERROR_INVALID_NAME */);
        return -1;
    }
    return n;
}

/* SYS_NAMED_KOBJ_OPEN_OR_CREATE = 185. type: 0=mutex, 1=event,
 * 2=semaphore. open_only=1 for the Open* family (fail with -1
 * if no existing entry); 0 for the Create* family. Returns the
 * type-biased handle on success, (long long)-1 on failure. */
#ifndef DUETOS_K32_SYNC_HOST_TEST
static long long win32_named_kobj_call(unsigned int type, const char* name, unsigned long long init, int open_only)
{
    long long rv;
    register long long r10 __asm__("r10") = (long long)init;
    register long long r8 __asm__("r8") = (long long)open_only;
    /* Pass the maximum cap (64) as length cap so the kernel
     * walks at most 64 bytes — bounded by the user's NUL. */
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)185) /* SYS_NAMED_KOBJ_OPEN_OR_CREATE */, "D"((long long)type),
                       "S"((long long)name), "d"((long long)WIN32_NAME_LEN), "r"(r10), "r"(r8)
                     : "memory");
    return rv;
}

static long long k32_sync_sys_mutex_create(BOOL bInitialOwner)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)25) /* SYS_MUTEX_CREATE */, "D"((long long)bInitialOwner)
                     : "memory");
    return rv;
}

static long long k32_sync_sys_event_create(BOOL bManualReset, BOOL bInitialState)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)30) /* SYS_EVENT_CREATE */, "D"((long long)bManualReset),
                       "S"((long long)bInitialState)
                     : "memory");
    return rv;
}

static long long k32_sync_sys_sem_create(long initial, long maximum)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)51) /* SYS_SEM_CREATE */, "D"((long long)initial), "S"((long long)maximum)
                     : "memory");
    return rv;
}
#endif /* !DUETOS_K32_SYNC_HOST_TEST */

/* Type flag of syscall 185: bit 31 of the handle marks an object that was
 * already there. */
#define WIN32_NAMED_REPORT_EXISTING 0x100u

/* What every successful Create* leaves behind: the handle, and a last error of
 * ERROR_ALREADY_EXISTS or 0. Programs use it as "am I the first instance", so
 * an old value must not stay. */
static HANDLE win32_created_handle(long long rv, DWORD refused)
{
    if (rv <= 0)
    {
        SetLastError(refused);
        return (HANDLE)0;
    }
    SetLastError((rv & 0x80000000LL) != 0 ? 183u /* ERROR_ALREADY_EXISTS */ : 0u);
    return (HANDLE)(rv & 0x7FFFFFFFLL);
}

__declspec(dllexport) HANDLE CreateMutexW(void* sec, BOOL bInitialOwner, const WCHAR_t* name)
{
    (void)sec;
    char a_name[WIN32_NAME_LEN];
    const int nlen = win32_name_w_to_a(name, a_name, (int)sizeof(a_name));
    if (nlen < 0)
        return (HANDLE)0;
    if (nlen > 0)
    {
        /* Named — route through the kernel-resident namespace. Never fall back
         * to an unnamed mutex on denial or table exhaustion. */
        return win32_created_handle(win32_named_kobj_call(0u /*mutex*/ | WIN32_NAMED_REPORT_EXISTING, a_name,
                                                          (unsigned long long)bInitialOwner, 0),
                                    5u /* ERROR_ACCESS_DENIED */);
    }
    return win32_created_handle(k32_sync_sys_mutex_create(bInitialOwner), 8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE CreateMutexA(void* sec, BOOL bInitialOwner, const char* name)
{
    (void)sec;
    if (name && name[0] != 0)
    {
        return win32_created_handle(win32_named_kobj_call(0u /*mutex*/ | WIN32_NAMED_REPORT_EXISTING, name,
                                                          (unsigned long long)bInitialOwner, 0),
                                    5u /* ERROR_ACCESS_DENIED */);
    }
    return win32_created_handle(k32_sync_sys_mutex_create(bInitialOwner), 8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

/* OpenMutexA/W — query the kernel-resident named-object namespace directly. */
__declspec(dllexport) HANDLE OpenMutexA(DWORD dwDesiredAccess, BOOL bInheritHandle, const char* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    if (!name || name[0] == 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    long long rv = win32_named_kobj_call(0 /*mutex*/, name, 0, 1 /*open_only*/);
    if (rv <= 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

__declspec(dllexport) HANDLE OpenMutexW(DWORD dwDesiredAccess, BOOL bInheritHandle, const WCHAR_t* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    char a_name[WIN32_NAME_LEN];
    const int nlen = win32_name_w_to_a(name, a_name, (int)sizeof(a_name));
    if (nlen <= 0)
    {
        if (nlen == 0)
            SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    long long rv = win32_named_kobj_call(0 /*mutex*/, a_name, 0, 1 /*open_only*/);
    if (rv <= 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

__declspec(dllexport) BOOL ReleaseMutex(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)27) /* SYS_MUTEX_RELEASE */, "D"((long long)h) : "memory");
    return rv == 0 ? 1 : 0;
}

__declspec(dllexport) HANDLE CreateEventW(void* sec, BOOL bManualReset, BOOL bInitialState, const WCHAR_t* name)
{
    (void)sec;
    char a_name[WIN32_NAME_LEN];
    const int nlen = win32_name_w_to_a(name, a_name, (int)sizeof(a_name));
    if (nlen < 0)
        return (HANDLE)0;
    if (nlen > 0)
    {
        unsigned long long init = (unsigned long long)((bManualReset ? 1 : 0) | (bInitialState ? 2 : 0));
        return win32_created_handle(win32_named_kobj_call(1u /*event*/ | WIN32_NAMED_REPORT_EXISTING, a_name, init, 0),
                                    5u /* ERROR_ACCESS_DENIED */);
    }
    return win32_created_handle(k32_sync_sys_event_create(bManualReset, bInitialState),
                                8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE CreateEventA(void* sec, BOOL bManualReset, BOOL bInitialState, const char* name)
{
    (void)sec;
    if (name && name[0] != 0)
    {
        unsigned long long init = (unsigned long long)((bManualReset ? 1 : 0) | (bInitialState ? 2 : 0));
        return win32_created_handle(win32_named_kobj_call(1u /*event*/ | WIN32_NAMED_REPORT_EXISTING, name, init, 0),
                                    5u /* ERROR_ACCESS_DENIED */);
    }
    return win32_created_handle(k32_sync_sys_event_create(bManualReset, bInitialState),
                                8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE OpenEventA(DWORD dwDesiredAccess, BOOL bInheritHandle, const char* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    if (!name || name[0] == 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    long long rv = win32_named_kobj_call(1 /*event*/, name, 0, 1 /*open_only*/);
    if (rv <= 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

__declspec(dllexport) HANDLE OpenEventW(DWORD dwDesiredAccess, BOOL bInheritHandle, const WCHAR_t* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    char a_name[WIN32_NAME_LEN];
    const int nlen = win32_name_w_to_a(name, a_name, (int)sizeof(a_name));
    if (nlen <= 0)
    {
        if (nlen == 0)
            SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    long long rv = win32_named_kobj_call(1 /*event*/, a_name, 0, 1 /*open_only*/);
    if (rv <= 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

__declspec(dllexport) BOOL SetEvent(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)31) /* SYS_EVENT_SET */, "D"((long long)h) : "memory");
    return rv == 0 ? 1 : 0;
}

__declspec(dllexport) BOOL ResetEvent(HANDLE h)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)32) /* SYS_EVENT_RESET */, "D"((long long)h) : "memory");
    return rv == 0 ? 1 : 0;
}

__declspec(dllexport) HANDLE CreateSemaphoreW(void* sec, long initial, long maximum, const WCHAR_t* name)
{
    (void)sec;
    char a_name[WIN32_NAME_LEN];
    const int nlen = win32_name_w_to_a(name, a_name, (int)sizeof(a_name));
    if (nlen < 0)
        return (HANDLE)0;
    if (nlen > 0)
    {
        unsigned long long init =
            ((unsigned long long)(unsigned long)initial) | (((unsigned long long)(unsigned long)maximum) << 32);
        return win32_created_handle(win32_named_kobj_call(2u /*sem*/ | WIN32_NAMED_REPORT_EXISTING, a_name, init, 0),
                                    5u /* ERROR_ACCESS_DENIED */);
    }
    return win32_created_handle(k32_sync_sys_sem_create(initial, maximum), 8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE CreateSemaphoreA(void* sec, long initial, long maximum, const char* name)
{
    (void)sec;
    if (name && name[0] != 0)
    {
        unsigned long long init =
            ((unsigned long long)(unsigned long)initial) | (((unsigned long long)(unsigned long)maximum) << 32);
        return win32_created_handle(win32_named_kobj_call(2u /*sem*/ | WIN32_NAMED_REPORT_EXISTING, name, init, 0),
                                    5u /* ERROR_ACCESS_DENIED */);
    }
    return win32_created_handle(k32_sync_sys_sem_create(initial, maximum), 8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE OpenSemaphoreA(DWORD dwDesiredAccess, BOOL bInheritHandle, const char* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    if (!name || name[0] == 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    long long rv = win32_named_kobj_call(2 /*sem*/, name, 0, 1 /*open_only*/);
    if (rv <= 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

__declspec(dllexport) HANDLE OpenSemaphoreW(DWORD dwDesiredAccess, BOOL bInheritHandle, const WCHAR_t* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    char a_name[WIN32_NAME_LEN];
    const int nlen = win32_name_w_to_a(name, a_name, (int)sizeof(a_name));
    if (nlen <= 0)
    {
        if (nlen == 0)
            SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    long long rv = win32_named_kobj_call(2 /*sem*/, a_name, 0, 1 /*open_only*/);
    if (rv <= 0)
    {
        SetLastError(2u /* ERROR_FILE_NOT_FOUND */);
        return (HANDLE)0;
    }
    return (HANDLE)rv;
}

__declspec(dllexport) BOOL ReleaseSemaphore(HANDLE h, long releaseCount, long* lpPreviousCount)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)52) /* SYS_SEM_RELEASE */, "D"((long long)h), "S"((long long)releaseCount)
                     : "memory");
    /* SYS_SEM_RELEASE returns the PREVIOUS count on success and -1 on
     * failure (see DoSemRelease). Treating "not zero" as failure meant
     * every release of a semaphore whose count was already non-zero
     * reported FALSE to the caller even though the release succeeded —
     * and lpPreviousCount, which the kernel had computed and returned,
     * was thrown away and overwritten with 0. */
    if (rv < 0)
    {
        if (lpPreviousCount != (long*)0)
            *lpPreviousCount = 0;
        return 0;
    }
    if (lpPreviousCount != (long*)0)
        *lpPreviousCount = (long)rv;
    return 1;
}

/* ------------------------------------------------------------------
 * WaitForSingleObject — dispatch by opaque handle type tag
 *
 * Mutex low tag (0x201..0x23F)     -> SYS_MUTEX_WAIT (26)
 * Event low tag (0x302..0x37E)     -> SYS_EVENT_WAIT (33)
 * Semaphore low tag (0x501..0x53F) -> SYS_SEM_WAIT (53)
 * Thread (0x400..0x43F)   -> SYS_THREAD_WAIT (54)
 * Process, foreign thread, -1, -2 -> SYS_WAIT_MULTI (48)
 * Anything else            -> WAIT_OBJECT_0 (0) — pseudo-signal
 *                             (matches the flat-stub fallback)
 *
 * The low 12 bits carry the per-type band plus slot while bits 12..30
 * carry a non-zero generation. The per-type span mirrors the kernel's
 * kHandleTableCapacity (64); the DLL is freestanding, so keep this
 * value synchronized with ipc::kHandleTableCapacity.
 * ------------------------------------------------------------------ */

#define WAIT_OBJECT_0 0u
#define WAIT_TIMEOUT 0x102u
#define WIN32_HANDLE_CAP_PER_TYPE 0x40u /* = kernel kHandleTableCapacity (64) */
#define DUET_KOBJECT_TAG_MASK 0xFFFu
#define DUET_KOBJECT_POSITIVE_MAX 0x7FFFFFFFu

static int duet_is_kobject_handle(unsigned long long handle, unsigned tag_base)
{
    /* Event handles take two values per slot: bit 0 stays clear for the
     * OVERLAPPED.hEvent tag (kHandleEventTagBase in the kernel). */
    const unsigned span = WIN32_HANDLE_CAP_PER_TYPE * (tag_base == 0x300u ? 2u : 1u);
    unsigned low_tag;
    unsigned generation;
    if (handle == 0 || handle > DUET_KOBJECT_POSITIVE_MAX)
        return 0;
    low_tag = (unsigned)handle & DUET_KOBJECT_TAG_MASK;
    generation = (unsigned)handle >> 12;
    return generation != 0 && low_tag > tag_base && low_tag < tag_base + span;
}

#define ERROR_INVALID_HANDLE_ 6UL
#define WAIT_FAILED_ 0xFFFFFFFFu
#define WAIT_MODE_ALERTABLE_ 0x40000000u /* kWaitModeAlertable in kernel wait_syscall.h */

/* SYS_WAIT_MULTI (48). `mode` is 0 (any), 1 (all) or WAIT_MODE_ALERTABLE_
 * with bit 0 for all. */
#ifndef DUETOS_K32_SYNC_HOST_TEST
static DWORD k32_sys_wait_multi(DWORD count, const HANDLE* handles, unsigned mode, DWORD timeout_ms)
{
    long long rv;
    register long long r10_reg __asm__("r10") = (long long)(unsigned long long)timeout_ms;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)48), "D"((long long)(unsigned long long)count), "S"((long long)(UINT_PTR)handles),
                       "d"((long long)(unsigned long long)mode), "r"(r10_reg)
                     : "memory");
    return (DWORD)rv;
}
#endif

/* Process handles (0x700 band, generation-tagged), handles to threads of
 * other processes (0x800 band) and the GetCurrentProcess / GetCurrentThread
 * pseudo-handles have no single-object wait syscall. */
static int duet_is_multi_only_handle(unsigned long long handle)
{
    return handle == ~0ULL || handle == ~1ULL || duet_is_process_handle(handle) ||
           duet_is_foreign_thread_handle(handle);
}

/* True when WaitForSingleObject really waits on `handle` and does not
 * report it as signaled without asking the kernel. */
static int duet_is_waitable_handle(unsigned long long handle)
{
    return duet_is_kobject_handle(handle, 0x200u) || duet_is_kobject_handle(handle, 0x300u) ||
           duet_is_kobject_handle(handle, 0x500u) || (handle >= 0x400 && handle < 0x400 + WIN32_HANDLE_CAP_PER_TYPE) ||
           duet_is_multi_only_handle(handle);
}

__declspec(dllexport) DWORD WaitForSingleObject(HANDLE h, DWORD timeout_ms)
{
    unsigned long long handle = (unsigned long long)h;
    long long rv;
    long long syscall_num;
    if (handle == 0)
    {
        SetLastError((DWORD)ERROR_INVALID_HANDLE_);
        return WAIT_FAILED_;
    }
    if (duet_is_kobject_handle(handle, 0x200u))
        syscall_num = 26; /* SYS_MUTEX_WAIT */
    else if (duet_is_kobject_handle(handle, 0x300u))
        syscall_num = 33; /* SYS_EVENT_WAIT */
    else if (duet_is_kobject_handle(handle, 0x500u))
        syscall_num = 53; /* SYS_SEM_WAIT */
    else if (handle >= 0x400 && handle < 0x400 + WIN32_HANDLE_CAP_PER_TYPE)
        syscall_num = 54; /* SYS_THREAD_WAIT */
    else if (duet_is_multi_only_handle(handle))
    {
        const DWORD multi_rv = k32_sys_wait_multi(1u, &h, 0u, timeout_ms);
        if (multi_rv == WAIT_FAILED_)
            SetLastError((DWORD)ERROR_INVALID_HANDLE_);
        return multi_rv;
    }
    else
        /* GAP: file, console, pipe, job and IOCP handles report signaled at
         * once without asking the kernel — revisit when each gains a wait
         * object. */
        return WAIT_OBJECT_0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"(syscall_num), "D"((long long)h), "S"((long long)timeout_ms)
                     : "memory");
    if ((DWORD)rv == WAIT_FAILED_)
        SetLastError((DWORD)ERROR_INVALID_HANDLE_);
    return (DWORD)rv;
}

/* ------------------------------------------------------------------
 * APC queue v0 (T8-02 — single-thread, process-local)
 *
 * The Win32 contract: QueueUserAPC(pfn, hThread, ulData) appends
 * a user-mode APC to the target thread's queue. If the target is
 * inside an alertable wait (SleepEx(_, TRUE), WaitForSingleObjectEx
 * with bAlertable=TRUE), the wait returns WAIT_IO_COMPLETION
 * (0x000000C0) immediately and the queued callbacks execute in
 * order before control returns.
 *
 * v0 ships a process-local queue indexed by target TID. The
 * single-threaded case (caller queues to itself) works correctly:
 * SleepEx with bAlertable drains the queue, fires each callback,
 * and returns WAIT_IO_COMPLETION. Multi-thread cross-thread APC
 * delivery requires kernel-side per-thread APC queue + scheduler
 * wake — that's the T8-02 follow-on.
 * ------------------------------------------------------------------ */

#define WAIT_IO_COMPLETION 0xC0u
#define STATUS_USER_APC_ 0x000000C0UL
#define STATUS_ALERTED_ 0x00000101UL
#define WIN32_APC_QUEUE_SLOTS 16

typedef void(__stdcall* PAPCFUNC)(unsigned long long ulData);

typedef struct Win32ApcSlot
{
    DWORD target_tid;
    PAPCFUNC pfn;
    unsigned long long data;
    int in_use;
} Win32ApcSlot;

static Win32ApcSlot g_apc_queue[WIN32_APC_QUEUE_SLOTS];
static volatile int g_apc_queue_lock = 0;

static void win32_apc_lock(void)
{
    while (__atomic_exchange_n(&g_apc_queue_lock, 1, __ATOMIC_ACQUIRE) != 0)
        syscall_yield();
}

static void win32_apc_unlock(void)
{
    __atomic_store_n(&g_apc_queue_lock, 0, __ATOMIC_RELEASE);
}

/* Append to the local overflow queue in strict FIFO order (compact any holes
 * first so newly queued entries always sit after earlier entries). */
static int win32_apc_overflow_push(DWORD target_tid, PAPCFUNC pfn, unsigned long long data)
{
    int pushed = 0;
    win32_apc_lock();
    int write_idx = 0;
    for (int read_idx = 0; read_idx < WIN32_APC_QUEUE_SLOTS; ++read_idx)
    {
        if (g_apc_queue[read_idx].in_use)
        {
            if (write_idx != read_idx)
            {
                g_apc_queue[write_idx] = g_apc_queue[read_idx];
                g_apc_queue[read_idx].in_use = 0;
                g_apc_queue[read_idx].target_tid = 0;
                g_apc_queue[read_idx].pfn = (PAPCFUNC)0;
                g_apc_queue[read_idx].data = 0;
            }
            ++write_idx;
        }
    }
    if (write_idx < WIN32_APC_QUEUE_SLOTS)
    {
        g_apc_queue[write_idx].target_tid = target_tid;
        g_apc_queue[write_idx].pfn = pfn;
        g_apc_queue[write_idx].data = data;
        g_apc_queue[write_idx].in_use = 1;
        pushed = 1;
    }
    win32_apc_unlock();
    return pushed;
}

/* Pop the oldest overflow APC for `self_tid`, shifting subsequent entries left
 * so remaining entries preserve exact FIFO order. Lock is dropped before return
 * so re-entrant QueueUserAPC inside a callback never deadlocks. */
static int win32_apc_overflow_pop(DWORD self_tid, PAPCFUNC* out_pfn, unsigned long long* out_data)
{
    int found = 0;
    win32_apc_lock();
    for (int i = 0; i < WIN32_APC_QUEUE_SLOTS; ++i)
    {
        if (g_apc_queue[i].in_use && g_apc_queue[i].target_tid == self_tid)
        {
            *out_pfn = g_apc_queue[i].pfn;
            *out_data = g_apc_queue[i].data;
            for (int j = i + 1; j < WIN32_APC_QUEUE_SLOTS; ++j)
                g_apc_queue[j - 1] = g_apc_queue[j];
            g_apc_queue[WIN32_APC_QUEUE_SLOTS - 1].in_use = 0;
            g_apc_queue[WIN32_APC_QUEUE_SLOTS - 1].target_tid = 0;
            g_apc_queue[WIN32_APC_QUEUE_SLOTS - 1].pfn = (PAPCFUNC)0;
            g_apc_queue[WIN32_APC_QUEUE_SLOTS - 1].data = 0;
            found = 1;
            break;
        }
    }
    win32_apc_unlock();
    return found;
}

static int win32_apc_overflow_pending(DWORD self_tid)
{
    int found = 0;
    win32_apc_lock();
    for (int i = 0; i < WIN32_APC_QUEUE_SLOTS && !found; ++i)
        found = g_apc_queue[i].in_use && g_apc_queue[i].target_tid == self_tid;
    win32_apc_unlock();
    return found;
}

static DWORD win32_apc_errno_to_error(long long rv)
{
    if (rv == -11 /* -EAGAIN */ || rv == -12 /* -ENOMEM */)
        return 8u; /* ERROR_NOT_ENOUGH_MEMORY */
    if (rv == -28 /* -ENOSPC */)
        return 122u; /* ERROR_INSUFFICIENT_BUFFER */
    if (rv == -13 /* -EACCES */)
        return 5u; /* ERROR_ACCESS_DENIED */
    if (rv == -22 /* -EINVAL */)
        return (DWORD)ERROR_INVALID_PARAMETER;
    return (DWORD)ERROR_INVALID_HANDLE_;
}

__declspec(dllexport) DWORD QueueUserAPC(PAPCFUNC pfn, HANDLE hThread, unsigned long long dwData)
{
    if (pfn == (PAPCFUNC)0)
    {
        SetLastError((DWORD)ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* Recognize all Win32 self pseudo-handles (0, -1, -2, and 32-bit zero-extended
     * forms) as well as the caller's own TID. Real CreateThread handles (0x400..0x417)
     * and peer TIDs pass unmodified to SYS_QUEUE_USER_APC so the kernel validates
     * live same-process ownership and resolves win32_threads[] -> scheduler TID. */
    unsigned long long raw_h = (unsigned long long)(UINT_PTR)hThread;
    DWORD self_tid = (DWORD)syscall_get_tid();
    int is_self =
        (raw_h == 0ULL || raw_h == (unsigned long long)(long long)-1 || raw_h == (unsigned long long)(long long)-2 ||
         raw_h == 0xFFFFFFFFULL || raw_h == 0xFFFFFFFEULL || raw_h == (unsigned long long)self_tid);
    unsigned long long kernel_target = is_self ? 0ULL : raw_h;

    /* Try the kernel-resident queue first (SYS_QUEUE_USER_APC = 187). Zero r10/r8
     * explicitly so the kernel records SA1=SA2=0 for 1-arg PAPCFUNC callers. */
    register long long r10 __asm__("r10") = 0;
    register long long r8 __asm__("r8") = 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)187), /* SYS_QUEUE_USER_APC */
                       "D"((long long)kernel_target), "S"((long long)(unsigned long long)(UINT_PTR)pfn),
                       "d"((long long)dwData), "r"(r10), "r"(r8)
                     : "memory");
    if (rv == 0)
        return 1;

    /* Only self-targeted APCs fall back to the local overflow buffer (e.g. >16
     * queued self-APCs or cap-restricted sandboxes). Non-self failures preserve
     * distinct Win32 errors (queue full / OOM vs access / invalid handle). */
    if (!is_self)
    {
        SetLastError(win32_apc_errno_to_error(rv));
        return 0;
    }
    if (win32_apc_overflow_push(self_tid, pfn, dwData))
        return 1u;
    SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
    return 0u;
}

/* Drain APCs queued for the calling thread in strict FIFO order. Returns the
 * count fired. Called by SleepEx / WaitForSingleObjectEx / WaitForMultipleObjectsEx
 * when bAlertable=TRUE and by kernel32_test_alert. Drains both the kernel-resident
 * queue (SYS_DRAIN_USER_APC = 188) and the local overflow queue.
 *
 * Reads the full (pfn, NormalContext, SA1, SA2) tuple from the kernel slot so an
 * NtQueueApcThread caller that supplied SystemArgument1 / SystemArgument2 gets all
 * three args delivered to the routine. Single-arg PAPCFUNC pfns simply ignore the
 * trailing register inputs (Microsoft x64 ABI: arg0=RCX, arg1=RDX, arg2=R8). */
static unsigned int win32_drain_apc_queue(void)
{
    DWORD self_tid = (DWORD)syscall_get_tid();
    unsigned int fired = 0;
    /* Drain the kernel queue first (strict FIFO). Bound rounds to avoid an
     * infinite loop if an APC callback continuously re-queues itself. */
    for (unsigned int round = 0; round < 64u; ++round)
    {
        unsigned long long pfn_raw = 0;
        unsigned long long data = 0;
        unsigned long long arg1 = 0;
        unsigned long long arg2 = 0;
        /* SYS_DRAIN_USER_APC contract:
         *   rdi = &pfn  rsi = &data  rdx = &arg1  r10 = &arg2. */
        register long long r10 __asm__("r10") = (long long)(unsigned long long)(UINT_PTR)&arg2;
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)188), /* SYS_DRAIN_USER_APC */
                           "D"((long long)(unsigned long long)(UINT_PTR)&pfn_raw),
                           "S"((long long)(unsigned long long)(UINT_PTR)&data),
                           "d"((long long)(unsigned long long)(UINT_PTR)&arg1), "r"(r10)
                         : "memory");
        if (rv != 1)
            break;
        typedef void (*PIO_APC_ROUTINE)(unsigned long long, unsigned long long, unsigned long long);
        PIO_APC_ROUTINE pfn3 = (PIO_APC_ROUTINE)(void*)(UINT_PTR)pfn_raw;
        if (pfn3 != (PIO_APC_ROUTINE)0)
        {
            pfn3(data, arg1, arg2);
            ++fired;
        }
    }
    /* Then drain the local overflow queue in strict FIFO order. */
    for (unsigned int round = 0; round < WIN32_APC_QUEUE_SLOTS * 2u; ++round)
    {
        PAPCFUNC pfn = (PAPCFUNC)0;
        unsigned long long data = 0;
        if (!win32_apc_overflow_pop(self_tid, &pfn, &data))
            break;
        if (pfn != (PAPCFUNC)0)
        {
            pfn(data);
            ++fired;
        }
    }
    return fired;
}

/* Cross-TU internal helpers for kernel32.c / alertable wait consolidation. */
unsigned int kernel32_drain_user_apcs(void);
NTSTATUS kernel32_test_alert(void);
DWORD kernel32_wait_multiple_objects_ex(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds,
                                        BOOL bAlertable);

unsigned int kernel32_drain_user_apcs(void)
{
    return win32_drain_apc_queue();
}

/* Drain all queued user APCs via SYS_DRAIN_USER_APC (188) and consume the
 * calling thread's kernel alert flag via SYS_NT_INVOKE (56, NtTestAlert=0x01D3).
 * Returns STATUS_USER_APC (0xC0) if >= 1 APC executed, STATUS_ALERTED (0x101)
 * if alerted with no APCs, else STATUS_SUCCESS (0). */
NTSTATUS kernel32_test_alert(void)
{
    unsigned int fired = win32_drain_apc_queue();
    long long alert_rv = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(alert_rv)
                     : "a"((long long)56),    /* SYS_NT_INVOKE */
                       "D"((long long)0x01D3) /* NtTestAlert */
                     : "memory");
    if ((NTSTATUS)alert_rv == (NTSTATUS)STATUS_USER_APC_)
        fired += win32_drain_apc_queue();
    if (fired > 0u)
        return (NTSTATUS)STATUS_USER_APC_;
    if ((NTSTATUS)alert_rv == (NTSTATUS)STATUS_ALERTED_)
        return (NTSTATUS)STATUS_ALERTED_;
    return (NTSTATUS)STATUS_SUCCESS;
}

/* Alertable wait on `count` objects, or a plain alertable sleep when count is
 * 0. The kernel blocks once and wakes for an object, an APC or the deadline;
 * there is no slicing. An object that is already signaled wins over a pending
 * APC, as on NT, and the APC stays queued for the next alertable wait. */
static DWORD win32_wait_alertable(DWORD count, const HANDLE* handles, int wait_all, DWORD timeout_ms)
{
    const unsigned mode = WAIT_MODE_ALERTABLE_ | (wait_all ? 1u : 0u);
    const DWORD self_tid = (DWORD)syscall_get_tid();
    const ULONGLONG start = GetTickCount64();
    DWORD remaining = timeout_ms;
    for (;;)
    {
        /* APCs in this DLL's overflow queue are invisible to the kernel, so
         * with one pending only test the objects. */
        const int overflow = win32_apc_overflow_pending(self_tid);
        const DWORD rv = k32_sys_wait_multi(count, handles, mode, overflow ? 0u : remaining);
        if (rv == WAIT_IO_COMPLETION || (overflow && rv == WAIT_TIMEOUT))
        {
            if (win32_drain_apc_queue() > 0u)
                return WAIT_IO_COMPLETION;
        }
        else if (rv != (DWORD)STATUS_ALERTED_)
        {
            return rv;
        }
        /* NtAlertThread does not end a Win32 wait: go on with what is left. */
        if (timeout_ms != 0xFFFFFFFFu)
        {
            const ULONGLONG spent = GetTickCount64() - start;
            remaining = spent >= timeout_ms ? 0u : timeout_ms - (DWORD)spent;
        }
    }
}

/* Why SYS_WAIT_MULTI refused the call. */
static DWORD win32_wait_multiple_error(DWORD count, const HANDLE* handles, int wait_all)
{
    if (count == 0u || count > 64u || handles == (const HANDLE*)0)
        return (DWORD)ERROR_INVALID_PARAMETER;
    for (DWORD i = 1; wait_all && i < count; ++i)
        for (DWORD j = 0; j < i; ++j)
            if (handles[i] == handles[j])
                return (DWORD)ERROR_INVALID_PARAMETER;
    return (DWORD)ERROR_INVALID_HANDLE_;
}

DWORD kernel32_wait_multiple_objects_ex(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds,
                                        BOOL bAlertable)
{
    const int wait_all = bWaitAll != 0;
    DWORD rv = WAIT_FAILED_;
    if (nCount != 0u && lpHandles != (const HANDLE*)0)
        rv = bAlertable ? win32_wait_alertable(nCount, lpHandles, wait_all, dwMilliseconds)
                        : k32_sys_wait_multi(nCount, lpHandles, wait_all ? 1u : 0u, dwMilliseconds);
    if (rv == WAIT_FAILED_)
        SetLastError(win32_wait_multiple_error(nCount, lpHandles, wait_all));
    return rv;
}

__declspec(dllexport) DWORD WaitForSingleObjectEx(HANDLE h, DWORD timeout_ms, BOOL bAlertable)
{
    if (!bAlertable || !duet_is_waitable_handle((unsigned long long)h))
        return WaitForSingleObject(h, timeout_ms);
    const DWORD rv = win32_wait_alertable(1u, &h, 0, timeout_ms);
    if (rv == WAIT_FAILED_)
        SetLastError((DWORD)ERROR_INVALID_HANDLE_);
    return rv;
}

/* SleepEx(dwMilliseconds, bAlertable) - alertable variant of Sleep. Pending
 * APCs run in FIFO order and end the sleep with WAIT_IO_COMPLETION (0xC0); an
 * APC queued by another thread wakes it at once. SleepEx(0, TRUE) drains,
 * yields via SYS_SLEEP_MS(0), and drains again before returning 0. */
__declspec(dllexport) DWORD SleepEx(DWORD dwMilliseconds, BOOL bAlertable)
{
    if (bAlertable && dwMilliseconds != 0u)
        return win32_wait_alertable(0u, (const HANDLE*)0, 0, dwMilliseconds) == WAIT_IO_COMPLETION ? WAIT_IO_COMPLETION
                                                                                                   : 0u;
    if (bAlertable && win32_drain_apc_queue() > 0u)
        return WAIT_IO_COMPLETION;
    long long discard;
    __asm__ volatile("int $0x80"
                     : "=a"(discard)
                     : "a"((long long)19) /* SYS_SLEEP_MS */, "D"((long long)dwMilliseconds)
                     : "memory");
    if (bAlertable && win32_drain_apc_queue() > 0u)
        return WAIT_IO_COMPLETION;
    return 0;
}

/* ------------------------------------------------------------------
 * CriticalSection
 *
 * CRITICAL_SECTION is a 40-byte caller-owned struct. v0 uses the
 * first 16 bytes as:
 *   [cs + 0]: owner TID (0 = unowned)
 *   [cs + 8]: recursion count
 *
 * Same TID = SYS_GETPID (1). Spin-CAS with SYS_YIELD on
 * contention. Recursive re-entry just bumps the count.
 * Matches the flat-stub semantics at kOffEnterCritSecReal.
 * ------------------------------------------------------------------ */

typedef long long volatile* CritSecPtr;


__declspec(dllexport) BOOL InitializeCriticalSection(void* cs)
{
    /* Zero the 40-byte CRITICAL_SECTION. Byte loop keeps this
     * independent of memset. */
    if (cs != (void*)0)
    {
        unsigned char* b = (unsigned char*)cs;
        for (int i = 0; i < 40; ++i)
            b[i] = 0;
    }
    return 1;
}

__declspec(dllexport) BOOL InitializeCriticalSectionEx(void* cs, DWORD spin, DWORD flags)
{
    (void)spin;
    (void)flags;
    return InitializeCriticalSection(cs);
}

__declspec(dllexport) BOOL InitializeCriticalSectionAndSpinCount(void* cs, DWORD spin)
{
    (void)spin;
    return InitializeCriticalSection(cs);
}

__declspec(dllexport) void DeleteCriticalSection(void* cs)
{
    (void)cs;
    /* No allocations to free; flat stub is also a no-op. */
}

__declspec(dllexport) void EnterCriticalSection(void* cs)
{
    long long tid = syscall_get_tid();
    CritSecPtr owner = (CritSecPtr)cs;
    long long volatile* recur = (long long volatile*)cs + 1;
    for (;;)
    {
        long long expected = 0;
        if (__atomic_compare_exchange_n(owner, &expected, tid, /*weak=*/0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            /* First acquire: recursion := 1. */
            *recur = 1;
            return;
        }
        if (expected == tid)
        {
            /* Already held by us — bump recursion. */
            *recur = *recur + 1;
            return;
        }
        /* Contended — yield and retry. */
        syscall_yield();
    }
}

__declspec(dllexport) void LeaveCriticalSection(void* cs)
{
    CritSecPtr owner = (CritSecPtr)cs;
    long long volatile* recur = (long long volatile*)cs + 1;
    long long next = *recur - 1;
    *recur = next;
    if (next == 0)
        *owner = 0; /* Release: next acquirer's CAS wins. */
}

__declspec(dllexport) BOOL TryEnterCriticalSection(void* cs)
{
    long long tid = syscall_get_tid();
    CritSecPtr owner = (CritSecPtr)cs;
    long long volatile* recur = (long long volatile*)cs + 1;
    long long expected = 0;
    if (__atomic_compare_exchange_n(owner, &expected, tid, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
    {
        *recur = 1;
        return 1;
    }
    if (expected == tid)
    {
        *recur = *recur + 1;
        return 1;
    }
    return 0; /* Contended; do NOT spin. */
}

/* EnterCriticalSection for a lock of this DLL that ExitProcess needs. It always
 * returns with the lock: at once when the owner was terminated, and when one
 * owner lives but has got no further for about five seconds (it may be
 * suspended). The count in the third field tells work from standing still. */
void kernel32_critsec_take_at_exit(void* cs)
{
    CritSecPtr owner = (CritSecPtr)cs;
    long long seen_holder = 0;
    long long seen_steps = 0;
    for (int naps = 0; !TryEnterCriticalSection(cs);)
    {
        long long holder = __atomic_load_n(owner, __ATOMIC_SEQ_CST);
        if (holder == 0)
            continue;
        const long long steps = __atomic_load_n(owner + 2, __ATOMIC_SEQ_CST);
        if (holder != seen_holder || steps != seen_steps)
            naps = 0;
        seen_holder = holder;
        seen_steps = steps;
        if (naps >= 500 || kernel32_pipe_ext_op(9 /* kWin32ExtThreadAlive */, (unsigned long long)holder, 0) == 0)
        {
            if (__atomic_compare_exchange_n(owner, &holder, syscall_get_tid(), 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            {
                owner[1] = 1;
                return;
            }
            continue;
        }
        Sleep(10);
        ++naps;
    }
}

int kernel32_critsec_owned(void* cs)
{
    return __atomic_load_n((CritSecPtr)cs, __ATOMIC_SEQ_CST) == syscall_get_tid();
}

/* LeaveCriticalSection for a lock that ExitProcess may have taken meanwhile. The
 * owner goes from us to nobody in one step, so a lock that was taken stays. */
void kernel32_critsec_leave_owned(void* cs)
{
    CritSecPtr owner = (CritSecPtr)cs;
    long long tid = syscall_get_tid();
    if (__atomic_load_n(owner, __ATOMIC_SEQ_CST) != tid)
        return;
    if (owner[1] > 1)
        owner[1] = owner[1] - 1;
    else
        (void)__atomic_compare_exchange_n(owner, &tid, 0, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

/* ------------------------------------------------------------------
 * SRWLock — true multi-reader / single-writer 8-byte lock
 *
 * State machine lives in ../common/duet_srwlock.h so hosted C++
 * ASan+UBSan+TSan tests exercise the exact same code. Blocking
 * waits park via WaitOnAddress (SYS_WAIT_ON_ADDRESS) and releases
 * wake via WakeByAddressSingle / WakeByAddressAll
 * (SYS_WAKE_BY_ADDRESS) with zero busy-yield spinning.
 *
 * Real Win32 SRW locks are NOT reentrant — a second exclusive
 * acquire (or exclusive while holding shared) on the same thread
 * deadlocks. We preserve that contract.
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL WaitOnAddress(volatile void* Address, void* CompareAddress, SIZE_T AddressSize,
                                         DWORD dwMilliseconds);
__declspec(dllexport) void WakeByAddressSingle(void* Address);
__declspec(dllexport) void WakeByAddressAll(void* Address);

static int kernel32_srw_wait_cb(volatile void* address, const void* compare_address, size_t address_size,
                                uint32_t timeout_ms, void* ctx)
{
    (void)ctx;
    return WaitOnAddress(address, (void*)compare_address, (SIZE_T)address_size, (DWORD)timeout_ms) != 0 ? 1 : 0;
}

static void kernel32_srw_wake_single_cb(void* address, void* ctx)
{
    (void)ctx;
    WakeByAddressSingle(address);
}

static void kernel32_srw_wake_all_cb(void* address, void* ctx)
{
    (void)ctx;
    WakeByAddressAll(address);
}

static const DuetSrwOps g_kernel32_srw_ops = {
    kernel32_srw_wait_cb,
    kernel32_srw_wake_single_cb,
    kernel32_srw_wake_all_cb,
    (void*)0,
};

__declspec(dllexport) void InitializeSRWLock(void* lock)
{
    duet_srw_init((DuetSrwLock*)lock);
}

__declspec(dllexport) void AcquireSRWLockExclusive(void* lock)
{
    duet_srw_acquire_exclusive((DuetSrwLock*)lock, &g_kernel32_srw_ops);
}

__declspec(dllexport) void ReleaseSRWLockExclusive(void* lock)
{
    duet_srw_release_exclusive((DuetSrwLock*)lock, &g_kernel32_srw_ops);
}

__declspec(dllexport) BOOL TryAcquireSRWLockExclusive(void* lock)
{
    return duet_srw_try_acquire_exclusive((DuetSrwLock*)lock) ? 1 : 0;
}

__declspec(dllexport) void AcquireSRWLockShared(void* lock)
{
    duet_srw_acquire_shared((DuetSrwLock*)lock, &g_kernel32_srw_ops);
}

__declspec(dllexport) void ReleaseSRWLockShared(void* lock)
{
    duet_srw_release_shared((DuetSrwLock*)lock, &g_kernel32_srw_ops);
}

__declspec(dllexport) BOOL TryAcquireSRWLockShared(void* lock)
{
    return duet_srw_try_acquire_shared((DuetSrwLock*)lock) ? 1 : 0;
}

/* ------------------------------------------------------------------
 * InitOnceExecuteOnce
 *
 * The INIT_ONCE word uses the encoding described at
 * InitOnceBeginInitialize below.
 * ------------------------------------------------------------------ */

typedef BOOL (*InitOnceFn)(void* InitOnce, void* Parameter, void** Context);

__declspec(dllexport) BOOL InitOnceBeginInitialize(void* InitOnce, unsigned long dwFlags, BOOL* fPending,
                                                   void** lpContext);
__declspec(dllexport) BOOL InitOnceComplete(void* InitOnce, unsigned long dwFlags, void* lpContext);

/* The callback form over the two-call form, so both share one block encoding:
 * the stored context reaches every caller, a failed callback leaves the block
 * untouched for the next one, and waiters park instead of yield-spinning. */
__declspec(dllexport) BOOL InitOnceExecuteOnce(void* InitOnce, InitOnceFn InitFn, void* Parameter, void** Context)
{
    BOOL pending = 0;
    void* stored = (void*)0;
    if (!InitOnceBeginInitialize(InitOnce, 0u, &pending, &stored))
        return 0;
    if (pending)
    {
        /* A null callback means "mark done without running anything". */
        const BOOL ok = InitFn == (InitOnceFn)0 || InitFn(InitOnce, Parameter, &stored);
        const BOOL completed = InitOnceComplete(InitOnce, ok ? 0u : 0x4u /* INIT_ONCE_INIT_FAILED */, stored);
        if (!ok || !completed)
            return 0;
    }
    if (Context != (void**)0)
        *Context = stored;
    return 1;
}

/* ------------------------------------------------------------------
 * Address-keyed wait — WaitOnAddress / WakeByAddress*.
 *
 * The futex-shaped primitive V8 / Chrome build SRW + condition
 * variables on. SYS_WAIT_ON_ADDRESS = 208 (rdi=addr, rsi=expected
 * value, rdx=size, r10=timeout-ms), SYS_WAKE_BY_ADDRESS = 209
 * (rdi=addr, rsi=0 single / 1 all). The kernel allows spurious
 * wakeups, exactly as Win32 documents, so every caller that needs
 * an exact predicate loops.
 * ------------------------------------------------------------------ */

static long long waitaddr_load(const volatile void* p, unsigned long long size)
{
    switch (size)
    {
    case 1:
        return (long long)*(const volatile unsigned char*)p;
    case 2:
        return (long long)*(const volatile unsigned short*)p;
    case 4:
        return (long long)*(const volatile unsigned int*)p;
    case 8:
        return (long long)*(const volatile unsigned long long*)p;
    default:
        return 0;
    }
}

#ifndef DUETOS_K32_SYNC_HOST_TEST /* the host test supplies the wait and wake calls */
__declspec(dllexport) BOOL WaitOnAddress(volatile void* Address, void* CompareAddress, SIZE_T AddressSize,
                                         DWORD dwMilliseconds)
{
    if (Address == (void*)0 || CompareAddress == (void*)0)
        return 0;
    long long expected = waitaddr_load(CompareAddress, (unsigned long long)AddressSize);
    register long long _r10 asm("r10") = (long long)(unsigned long long)dwMilliseconds;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)208), /* SYS_WAIT_ON_ADDRESS */
                       "D"((long long)(unsigned long long)(UINT_PTR)Address), "S"(expected),
                       "d"((long long)(unsigned long long)AddressSize), "r"(_r10)
                     : "memory");
    return rv ? 1 : 0; /* 0 == timed out */
}

#endif
__declspec(dllexport) void WakeByAddressSingle(void* Address)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)209), /* SYS_WAKE_BY_ADDRESS */
                       "D"((long long)(unsigned long long)(UINT_PTR)Address), "S"((long long)0)
                     : "memory");
    (void)rv;
}
#ifndef DUETOS_K32_SYNC_HOST_TEST

__declspec(dllexport) void WakeByAddressAll(void* Address)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)209) /* SYS_WAKE_BY_ADDRESS */,
                       "D"((long long)(unsigned long long)(UINT_PTR)Address), "S"((long long)1)
                     : "memory");
    (void)rv;
}
#endif

/* ------------------------------------------------------------------
 * Condition variables — the standard sequence-counter algorithm
 * over WaitOnAddress. CONDITION_VARIABLE is pointer-sized; we use
 * its low 32 bits as a wake sequence. A sleeper samples the
 * sequence atomically WHILE holding the associated lock, drops the
 * lock, then WaitOnAddress(&seq, sampled): if a waker bumped the
 * sequence in the gap, WaitOnAddress returns immediately — no lost
 * wakeup. The lock is always re-acquired before returning, in the
 * exact mode requested (exclusive or CONDITION_VARIABLE_LOCKMODE_SHARED
 * for SRWLock).
 * ------------------------------------------------------------------ */

#define CONDITION_VARIABLE_LOCKMODE_SHARED 0x1u

__declspec(dllexport) void InitializeConditionVariable(void* cv)
{
    duet_condvar_init((DuetCondVar*)cv);
}

__declspec(dllexport) BOOL SleepConditionVariableCS(void* cv, void* cs, DWORD dwMilliseconds)
{
    if (cv == (void*)0 || cs == (void*)0)
    {
        SetLastError((DWORD)ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned seq = duet_srw_load32_seqcst_(&((DuetCondVar*)cv)->seq);
    LeaveCriticalSection(cs);
    BOOL woken = WaitOnAddress(cv, &seq, 4, dwMilliseconds);
    EnterCriticalSection(cs);
    if (!woken)
        SetLastError((DWORD)ERROR_TIMEOUT_);
    return woken;
}

__declspec(dllexport) BOOL SleepConditionVariableSRW(void* cv, void* srw, DWORD dwMilliseconds, unsigned long Flags)
{
    if (cv == (void*)0 || srw == (void*)0)
    {
        SetLastError((DWORD)ERROR_INVALID_PARAMETER);
        return 0;
    }
    BOOL woken = duet_condvar_sleep_srw((DuetCondVar*)cv, (DuetSrwLock*)srw, (uint32_t)dwMilliseconds, (uint32_t)Flags,
                                        &g_kernel32_srw_ops)
                     ? 1
                     : 0;
    if (!woken)
        SetLastError((DWORD)ERROR_TIMEOUT_);
    return woken;
}

__declspec(dllexport) void WakeConditionVariable(void* cv)
{
    duet_condvar_wake((DuetCondVar*)cv, &g_kernel32_srw_ops);
}

__declspec(dllexport) void WakeAllConditionVariable(void* cv)
{
    duet_condvar_wake_all((DuetCondVar*)cv, &g_kernel32_srw_ops);
}

/* ------------------------------------------------------------------
 * InitOnceBeginInitialize / InitOnceComplete — the explicit
 * two-call form of one-time init (InitOnceExecuteOnce above is the
 * callback form). Synchronous subset only.
 *
 * Block encoding matches NT's RtlRunOnce: the pointer-sized INIT_ONCE
 * word packs a 2-bit state into the low bits and the caller's context
 * pointer into the high bits (a Win32 INIT_ONCE context is required
 * to be 4-byte aligned, so the low 2 bits are free):
 *     state 0 = uninitialized
 *     state 1 = synchronous init in progress
 *     state 2 = done   (high bits = context pointer)
 *     state 3 = async init in progress (treated as synchronous here)
 * Losers on state 1/3 block on WaitOnAddress(slot) until the winner
 * bumps the word.
 *
 * Preserving the context is load-bearing, not cosmetic: a caller that
 * stores a context via InitOnceComplete and re-enters
 * InitOnceBeginInitialize on the already-done path expects its context
 * back. The prior version discarded it (returned NULL), and the
 * caller's caller dereferenced that NULL — observed as a charmap.exe
 * 0xc0000005 the second time its run-once-initialised singleton was
 * fetched (caller does `mov 0x8(%rax),%rax` on the returned context).
 *
 * INIT_ONCE_ASYNC: any number of threads may be "pending" at once and
 * none of them blocks. State 3 marks "async initialisation in flight";
 * the first InitOnceComplete moves it to done (or back to 0 on
 * INIT_ONCE_INIT_FAILED) and a later InitOnceComplete from a losing
 * thread fails with ERROR_GEN_FAILURE, as documented. Sync and async
 * callers must not be mixed on one INIT_ONCE, per the Win32 contract.
 * ------------------------------------------------------------------ */

#define INIT_ONCE_CHECK_ONLY 0x1u
#define INIT_ONCE_ASYNC 0x2u
#define INIT_ONCE_INIT_FAILED 0x4u
#define INIT_ONCE_STATE_MASK 0x3ull

__declspec(dllexport) BOOL InitOnceBeginInitialize(void* InitOnce, unsigned long dwFlags, BOOL* fPending,
                                                   void** lpContext)
{
    if (InitOnce == (void*)0 || fPending == (BOOL*)0)
        return 0;
    volatile unsigned long long* slot = (volatile unsigned long long*)InitOnce;
    for (;;)
    {
        unsigned long long cur = __atomic_load_n(slot, __ATOMIC_SEQ_CST);
        unsigned state = (unsigned)(cur & INIT_ONCE_STATE_MASK);
        if (state == 2)
        {
            /* Done — hand back the preserved context. */
            *fPending = 0;
            if (lpContext != (void**)0)
                *lpContext = (void*)(cur & ~INIT_ONCE_STATE_MASK);
            return 1;
        }
        if (dwFlags & INIT_ONCE_CHECK_ONLY)
        {
            /* Not finished and caller only wants a peek. */
            return 0;
        }
        if (dwFlags & INIT_ONCE_ASYNC)
        {
            /* Async: never wait. Every caller that finds it unfinished
             * is told to run the initialiser; the first Complete wins. */
            if (state == 0)
            {
                unsigned long long expected = 0ull;
                if (!__atomic_compare_exchange_n(slot, &expected, 3ull, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
                    continue; /* lost the race - re-evaluate */
            }
            *fPending = 1;
            if (lpContext != (void**)0)
                *lpContext = (void*)0;
            return 1;
        }
        if (state == 0)
        {
            unsigned long long expected = cur; /* == 0 */
            if (__atomic_compare_exchange_n(slot, &expected, 1ull, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            {
                *fPending = 1; /* caller is the initialiser */
                if (lpContext != (void**)0)
                    *lpContext = (void*)0;
                return 1;
            }
            continue; /* lost the race — re-evaluate */
        }
        /* state 1/3: another thread is initialising. Park until it
         * bumps the slot, then loop to observe the new state. The
         * in-progress word is exactly 1, so a 4-byte compare on the
         * low word detects the transition. */
        unsigned running = 1u;
        WaitOnAddress((void*)slot, &running, 4, 0xFFFFFFFFu);
    }
}

__declspec(dllexport) BOOL InitOnceComplete(void* InitOnce, unsigned long dwFlags, void* lpContext)
{
    if (InitOnce == (void*)0)
        return 0;
    volatile unsigned long long* slot = (volatile unsigned long long*)InitOnce;
    if (dwFlags & INIT_ONCE_ASYNC)
    {
        /* Only the first completer wins; the slot must still be in the
         * async-pending state (3). A loser, or a completer on an
         * un-begun/finished once, gets ERROR_GEN_FAILURE. */
        unsigned long long expected = 3ull;
        const unsigned long long next =
            (dwFlags & INIT_ONCE_INIT_FAILED) ? 0ull : (((unsigned long long)lpContext & ~INIT_ONCE_STATE_MASK) | 2ull);
        if (!__atomic_compare_exchange_n(slot, &expected, next, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            SetLastError(31 /* ERROR_GEN_FAILURE */);
            return 0;
        }
    }
    else if (dwFlags & INIT_ONCE_INIT_FAILED)
    {
        __atomic_store_n(slot, 0ull, __ATOMIC_SEQ_CST); /* let another thread retry */
    }
    else
    {
        /* Pack context | done. Context is 4-byte aligned per the
         * INIT_ONCE contract, so masking the low 2 bits is lossless. */
        unsigned long long packed = ((unsigned long long)lpContext & ~INIT_ONCE_STATE_MASK) | 2ull;
        __atomic_store_n(slot, packed, __ATOMIC_SEQ_CST);
    }
    WakeByAddressAll(InitOnce);
    return 1;
}

/* ------------------------------------------------------------------
 * Thread management
 *
 * SYS_THREAD_CREATE = 45 (rdi=start_va, rsi=param, rdx=stack_size) -> handle
 * SYS_THREAD_EXIT_CODE = 55 (rdi=handle) -> exit code
 * SYS_EXIT = 0 (rdi=code, [[noreturn]])
 *
 * CreateThread never creates a suspended thread, so ResumeThread only
 * reaches the kernel for the 0x800 band (spawned children).
 * ------------------------------------------------------------------ */

typedef DWORD (*ThreadStartFn)(void*);

extern void kernel32_notify_dll_thread_event(DWORD reason);
__declspec(dllexport) WIN32_NORETURN void ExitThread(DWORD dwExitCode);

#define K32_THREAD_START_SLOTS 64

/* SYS_THREAD_CREATE extension (Exploit Guard CFG): when r8 == this value, rdi is the in-module
 * trampoline below and r10 is the caller's real start address, which the kernel validates against
 * the host image's GuardCF table. Same value as kThreadCreateRealStartMagic in
 * kernel/syscall/syscall.cpp. */
#define K32_THREAD_CREATE_REAL_START_MAGIC 0x5448524541445354ULL

typedef struct
{
    volatile int in_use;
    ThreadStartFn start;
    void* param;
} K32ThreadStartSlot;

static K32ThreadStartSlot g_thread_start_slots[K32_THREAD_START_SLOTS];

static DWORD k32_thread_trampoline(void* arg)
{
    K32ThreadStartSlot* slot = (K32ThreadStartSlot*)arg;
    ThreadStartFn start = slot->start;
    void* param = slot->param;
    slot->start = (ThreadStartFn)0;
    slot->param = (void*)0;
    __atomic_store_n(&slot->in_use, 0, __ATOMIC_RELEASE);

    kernel32_notify_dll_thread_event(2u /* DLL_THREAD_ATTACH */);
    const DWORD rc = start(param);
    ExitThread(rc);
}

__declspec(dllexport) HANDLE CreateThread(void* lpThreadAttributes, SIZE_T dwStackSize, ThreadStartFn lpStartAddress,
                                          void* lpParameter, DWORD dwCreationFlags, DWORD* lpThreadId)
{
    (void)lpThreadAttributes;
    (void)dwCreationFlags;
    ThreadStartFn entry = lpStartAddress;
    void* entry_param = lpParameter;
    K32ThreadStartSlot* claimed = (K32ThreadStartSlot*)0;
    if (lpStartAddress != (ThreadStartFn)0)
    {
        for (int i = 0; i < K32_THREAD_START_SLOTS; ++i)
        {
            int expected = 0;
            if (__atomic_compare_exchange_n(&g_thread_start_slots[i].in_use, &expected, 1, 0, __ATOMIC_ACQ_REL,
                                            __ATOMIC_RELAXED))
            {
                g_thread_start_slots[i].start = lpStartAddress;
                g_thread_start_slots[i].param = lpParameter;
                claimed = &g_thread_start_slots[i];
                entry = k32_thread_trampoline;
                entry_param = (void*)claimed;
                break;
            }
        }
    }
    long long real_start = 0;
    long long real_start_magic = 0;
    if (claimed != (K32ThreadStartSlot*)0)
    {
        real_start = (long long)lpStartAddress;
        real_start_magic = (long long)K32_THREAD_CREATE_REAL_START_MAGIC;
    }
    /* Pinned register variables are declared right before the asm, with no
     * code in between (GCC only guarantees the binding at the asm itself;
     * tools/test/check-syscall-arg-contracts.py checks the same shape). */
    register long long r10 __asm__("r10") = real_start;
    register long long r8 __asm__("r8") = real_start_magic;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)45) /* SYS_THREAD_CREATE */, "D"((long long)entry), "S"((long long)entry_param),
                       "d"((long long)dwStackSize), "r"(r10), "r"(r8)
                     : "memory");
    /* Win32 contract: NULL on failure. The kernel returns a
     * negative errno on failure; translate every negative value. */
    if (rv < 0)
    {
        if (claimed != (K32ThreadStartSlot*)0)
        {
            claimed->start = (ThreadStartFn)0;
            claimed->param = (void*)0;
            __atomic_store_n(&claimed->in_use, 0, __ATOMIC_RELEASE);
        }
        if (lpThreadId != (DWORD*)0)
            *lpThreadId = 0;
        return (HANDLE)0;
    }
    if (lpThreadId != (DWORD*)0)
        *lpThreadId = (DWORD)rv;
    return (HANDLE)rv;
}

#ifndef DUETOS_K32_SYNC_HOST_TEST
static long long k32_sync_sys_thread_resume(unsigned long long handle)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)136), /* SYS_THREAD_RESUME */
                       "D"((long long)handle)
                     : "memory");
    return rv;
}
#endif

__declspec(dllexport) DWORD ResumeThread(HANDLE hThread)
{
    const unsigned long long handle = (unsigned long long)hThread;
    /* The 0x800 band holds threads of other processes, including the primary
     * thread CreateProcess(CREATE_SUSPENDED) returns. */
    if (duet_is_foreign_thread_handle(handle))
    {
        const long long previous = k32_sync_sys_thread_resume(handle);
        if (previous < 0)
        {
            SetLastError(5u /* ERROR_ACCESS_DENIED */);
            return 0xFFFFFFFFu;
        }
        return (DWORD)previous;
    }
    /* Local threads are never created suspended in v0, so there is nothing to
     * resume: report "was not suspended". */
    return 0;
}

/* SetThreadStackGuarantee — Windows reserves additional stack
 * space for SEH unwinding under low-memory conditions. DuetOS
 * doesn't model SEH guard pages today (the user stack is a
 * single page); the request can't be granted.
 *
 * If `fake_ok_stack_guarantee` is set in the per-process compat
 * sidecar we lie and return TRUE without touching the stack —
 * real Windows binaries that gate their startup on a non-zero
 * stack guarantee (e.g. the VC runtime, mscorlib) thread on
 * unchanged. Without the policy, the call fails with
 * ERROR_INVALID_PARAMETER so the caller knows the request was
 * rejected.
 *
 * `pStackSizeInBytes` is an in/out: on success it should be
 * overwritten with the previous (now-replaced) value. We don't
 * have a previous value to report, so we leave the slot alone
 * (most callers ignore the out-write anyway). */
__declspec(dllexport) BOOL SetThreadStackGuarantee(unsigned long* pStackSizeInBytes)
{
    if ((duet_compat_query() & DUETOS_COMPAT_BIT_FAKE_OK_STACK_GUARANTEE) != 0)
    {
        (void)pStackSizeInBytes;
        return 1;
    }
    SetLastError(87u); /* ERROR_INVALID_PARAMETER */
    return 0;
}

/* Waitable-timer v0. CreateWaitableTimerW allocates a manual-reset
 * Event in the unsignaled state and reserves a slot in the per-process
 * timer table. SetWaitableTimer records the absolute due time (and
 * period for periodic timers), then resets the event. A single
 * lazily-spawned service thread polls the table every 10 ms and calls
 * SetEvent on any timer whose due time has arrived. CancelWaitableTimer
 * marks the slot inactive without touching the event signal state.
 *
 * A completion routine is delivered as a user APC to the thread that called
 * SetWaitableTimer: the service thread queues wtimer_apc_trampoline to the
 * owner's scheduler TID through the kernel APC queue (SYS_QUEUE_USER_APC
 * accepts a same-process raw TID), and the owner runs it in its next
 * alertable wait. wtimer_apc.h holds the per-timer generation / coalescing
 * state; g_wtimer_lock serialises every slot mutation.
 *
 * Out of scope:
 *   - Resume from suspend (`fResume == TRUE` succeeds with
 *     ERROR_NOT_SUPPORTED — ACPI S3 not implemented).
 *   - Sub-10ms resolution. The polling cadence is the floor.
 */
typedef struct
{
    HANDLE event_handle;
    unsigned long long due_ms;    /* absolute boot-relative ms */
    unsigned long long period_ms; /* 0 = single-shot */
    int active;
    DuetTimerApc apc; /* pfnCompletionRoutine state; see wtimer_apc.h */
} DUETOS_WTIMER_SLOT;
#define DUETOS_WTIMER_MAX 16
_Static_assert(DUETOS_WTIMER_MAX <= 256, "wtimer APC data packs the slot index in 8 bits");
static DUETOS_WTIMER_SLOT g_wtimers[DUETOS_WTIMER_MAX];
static volatile int g_wtimer_thread_started = 0;

/* Serialises g_wtimers[*] (active/due/period/apc) between SetWaitableTimer,
 * CancelWaitableTimer, the service thread and the APC trampoline. Never held
 * while calling a user completion routine or queueing an APC. */
static volatile int g_wtimer_lock = 0;

static void wtimer_lock(void)
{
    while (__atomic_exchange_n(&g_wtimer_lock, 1, __ATOMIC_ACQUIRE) != 0)
        syscall_yield();
}

static void wtimer_unlock(void)
{
    __atomic_store_n(&g_wtimer_lock, 0, __ATOMIC_RELEASE);
}

static int wtimer_find_slot(HANDLE h)
{
    for (int i = 0; i < DUETOS_WTIMER_MAX; ++i)
    {
        if (g_wtimers[i].event_handle == h)
            return i;
    }
    return -1;
}

static int wtimer_alloc_slot(HANDLE h)
{
    int found = -1;
    wtimer_lock();
    for (int i = 0; i < DUETOS_WTIMER_MAX; ++i)
    {
        if (g_wtimers[i].event_handle == (HANDLE)0)
        {
            g_wtimers[i].event_handle = h;
            g_wtimers[i].due_ms = 0;
            g_wtimers[i].period_ms = 0;
            g_wtimers[i].active = 0;
            duet_tapc_cancel(&g_wtimers[i].apc); /* keep gen advancing: APCs queued by an old owner stay stale */
            found = i;
            break;
        }
    }
    wtimer_unlock();
    return found;
}

/* Runs on the SetWaitableTimer caller's thread from the alertable APC drain.
 * data = gen << 8 | slot. A stale gen (re-armed / cancelled) is a no-op. */
static void wtimer_apc_trampoline(unsigned long long data)
{
    const unsigned int slot = (unsigned int)(data & 0xFFu);
    const unsigned int gen = (unsigned int)(data >> 8);
    if (slot >= DUETOS_WTIMER_MAX)
        return;
    DuetTimerApcRoutine routine = (DuetTimerApcRoutine)0;
    void* arg = (void*)0;
    unsigned long long ft = 0;
    wtimer_lock();
    const int ok = duet_tapc_take(&g_wtimers[slot].apc, gen, &routine, &arg, &ft);
    wtimer_unlock();
    if (ok) /* outside the lock: the routine may re-arm this timer */
        routine(arg, (unsigned int)(ft & 0xFFFFFFFFu), (unsigned int)(ft >> 32));
}

static DWORD wtimer_service_thread(void* arg)
{
    (void)arg;
    /* Poll every 10 ms — same cadence as the kernel scheduler tick.
     * Sub-tick resolution would just spin the CPU without delivering
     * a finer signal. */
    for (;;)
    {
        for (int i = 0; i < DUETOS_WTIMER_MAX; ++i)
        {
            int enqueue = 0;
            unsigned int gen = 0;
            unsigned long long owner = 0;
            wtimer_lock();
            const ULONGLONG now = GetTickCount64();
            if (g_wtimers[i].active && now >= g_wtimers[i].due_ms)
            {
                SetEvent(g_wtimers[i].event_handle);
                if (g_wtimers[i].apc.routine != (DuetTimerApcRoutine)0)
                {
                    long long ft = 0;
                    GetSystemTimeAsFileTime(&ft);
                    if (duet_tapc_fire(&g_wtimers[i].apc, (unsigned long long)ft, &gen))
                    {
                        enqueue = 1;
                        owner = g_wtimers[i].apc.owner_tid;
                    }
                }
                if (g_wtimers[i].period_ms > 0)
                {
                    /* Re-arm: bump due_ms by period so a slow service
                     * pass that misses several intervals catches up
                     * by firing once at the next quantum rather than
                     * burst-firing every missed interval. */
                    g_wtimers[i].due_ms = now + g_wtimers[i].period_ms;
                }
                else
                {
                    g_wtimers[i].active = 0;
                }
            }
            wtimer_unlock();
            /* Queue outside the lock. A re-arm in between bumps gen, so the
             * trampoline drops this APC. */
            if (enqueue && QueueUserAPC(wtimer_apc_trampoline, (HANDLE)(UINT_PTR)owner,
                                        ((unsigned long long)gen << 8) | (unsigned long long)i) == 0)
            {
                wtimer_lock();
                duet_tapc_abort(&g_wtimers[i].apc, gen);
                wtimer_unlock();
            }
        }
        Sleep(10);
    }
    return 0;
}

static void wtimer_ensure_service(void)
{
    /* Single-flag race is acceptable: spawning two service threads
     * by accident still produces correct behaviour (both threads see
     * the same table); the only cost is one extra thread of memory.
     * A real CompareAndSwap would be overkill for this case. */
    if (g_wtimer_thread_started)
        return;
    g_wtimer_thread_started = 1;
    DWORD tid = 0;
    HANDLE h = CreateThread((void*)0, 0, wtimer_service_thread, (void*)0, 0, &tid);
    (void)h;
}

__declspec(dllexport) HANDLE CreateWaitableTimerW(void* sa, BOOL manualReset, const WCHAR_t* name)
{
    (void)sa;
    (void)name;
    /* Allocate via SYS_EVENT_CREATE = 30 (rdi = bManualReset,
     * rsi = bInitialState) — caller-chosen reset mode, INITIALLY
     * UNSIGNALED, flipping signaled when the timer fires. Same
     * number and arg shape CreateEventW above uses.
     *
     * (This called syscall 33 under the name "SYS_HANDLE_CREATE_EVENT",
     * which does not exist; 33 is SYS_EVENT_WAIT. It therefore waited
     * on `manualReset` (0 or 1) as if it were an event handle and
     * returned WAIT_FAILED — and because that is non-zero, the
     * null-handle bail-out below did not fire, so callers received
     * (HANDLE)-1 as a "timer" that a later WaitForSingleObject
     * satisfies immediately instead of at the due time.) */
    long long h;
    __asm__ volatile("int $0x80"
                     : "=a"(h)
                     : "a"((long long)30),                                      /* SYS_EVENT_CREATE */
                       "D"((long long)(manualReset ? 1 : 0)), "S"((long long)0) /* initially unsignaled */
                     : "memory");
    if (h == 0)
        return (HANDLE)0;
    int slot = wtimer_alloc_slot((HANDLE)h);
    if (slot < 0)
    {
        /* Out of slots — return failure. The event is leaked, but
         * the leak is bounded by DUETOS_WTIMER_MAX failures. */
        return (HANDLE)0;
    }
    return (HANDLE)h;
}

__declspec(dllexport) HANDLE CreateWaitableTimerA(void* sa, BOOL manualReset, const char* name)
{
    (void)name;
    return CreateWaitableTimerW(sa, manualReset, (const WCHAR_t*)0);
}

__declspec(dllexport) BOOL SetWaitableTimer(HANDLE t, void* due, long period, void* completion, void* arg, BOOL resume)
{
    if (t == (HANDLE)0)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if (due == (void*)0)
    {
        SetLastError((DWORD)ERROR_INVALID_PARAMETER);
        return 0;
    }
    int slot = wtimer_find_slot(t);
    if (slot < 0)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    /* due is a LARGE_INTEGER*: negative => relative 100-ns intervals from
     * now, positive => absolute UTC FILETIME (100-ns units since 1601). */
    long long lq = *(long long*)due;
    unsigned long long delay_ms;
    if (lq < 0)
    {
        delay_ms = (unsigned long long)(-lq) / 10000ULL;
    }
    else
    {
        long long now_ft = 0;
        GetSystemTimeAsFileTime(&now_ft);
        // GAP: an absolute due time is converted once at arm; a later wall-clock change does not move it - revisit with a clock-change notification.
        delay_ms = (lq > now_ft) ? (unsigned long long)(lq - now_ft) / 10000ULL : 0ULL;
    }
    const unsigned long long owner = (unsigned long long)syscall_get_tid();
    // GAP: a completion routine cannot be armed from a thread whose scheduler TID is in the kernel's thread-handle band (0x400..0x417): QueueUserAPC would resolve it as a handle - revisit with an owner-handle or raw-TID flag on SYS_QUEUE_USER_APC.
    // GAP: the owner is a raw scheduler TID with no liveness binding: if the arming thread exits while a periodic timer with a routine stays armed and the TID is reused, the service thread queues the trampoline to the new thread, and SYS_QUEUE_USER_APC accepts a raw TID outside the caller's process from a Debug-capability holder, so the kernel32 trampoline VA can be queued into another process (a no-op there only when the same kernel32 image is mapped at that address; the generation check makes it harmless in the same process) - revisit by cancelling the routine on thread exit or carrying an owner thread handle.
    if (completion != (void*)0 && !duet_tapc_owner_targetable(owner))
    {
        SetLastError(50 /* ERROR_NOT_SUPPORTED */);
        return 0;
    }
    wtimer_lock();
    /* Stop first so the service thread cannot fire the old arm while the
     * routine is swapped; re-arming cancels any APC the old arm queued. */
    g_wtimers[slot].active = 0;
    if (completion != (void*)0)
        (void)duet_tapc_arm(&g_wtimers[slot].apc, (DuetTimerApcRoutine)completion, arg, owner);
    else
        duet_tapc_cancel(&g_wtimers[slot].apc);
    ResetEvent(t);
    g_wtimers[slot].due_ms = GetTickCount64() + delay_ms;
    g_wtimers[slot].period_ms = (period > 0) ? (unsigned long long)period : 0;
    g_wtimers[slot].active = 1;
    wtimer_unlock();
    wtimer_ensure_service();
    if (resume)
    {
        // GAP: no ACPI S3 wake source, fResume never wakes a suspended system - revisit with S3 resume.
        SetLastError(50 /* ERROR_NOT_SUPPORTED: documented 'succeeds, but no restore' answer */);
    }
    return 1;
}

__declspec(dllexport) BOOL CancelWaitableTimer(HANDLE t)
{
    if (t == (HANDLE)0)
        return 0;
    int slot = wtimer_find_slot(t);
    if (slot < 0)
        return 0;
    wtimer_lock();
    g_wtimers[slot].active = 0;
    duet_tapc_cancel(&g_wtimers[slot].apc); /* also cancels outstanding APCs */
    wtimer_unlock();
    return 1;
}

__declspec(dllexport) BOOL GetExitCodeThread(HANDLE hThread, DWORD* lpExitCode)
{
    if (lpExitCode == (DWORD*)0)
        return 0;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)55) /* SYS_THREAD_EXIT_CODE */, "D"((long long)hThread)
                     : "memory");
    /* SYS_THREAD_EXIT_CODE returns a negative errno on bad handle
     * and the actual exit code (or STILL_ACTIVE = 0x103) otherwise. */
    if (rv < 0)
        return 0;
    *lpExitCode = (DWORD)rv;
    return 1;
}

extern void kernel32_fls_drain_current_thread(void);

#define K32_EXIT_GUARD_SLOTS 64
static unsigned long long g_exiting_tids[K32_EXIT_GUARD_SLOTS];

static int k32_enter_thread_exit_guard(unsigned long long tid, int* out_slot)
{
    *out_slot = -1;
    if (tid == 0ULL)
        return 1;
    for (int i = 0; i < K32_EXIT_GUARD_SLOTS; ++i)
    {
        if (__atomic_load_n(&g_exiting_tids[i], __ATOMIC_ACQUIRE) == tid)
            return 0; /* already exiting on this TID */
    }
    for (int i = 0; i < K32_EXIT_GUARD_SLOTS; ++i)
    {
        unsigned long long expected = 0ULL;
        if (__atomic_compare_exchange_n(&g_exiting_tids[i], &expected, tid, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        {
            *out_slot = i;
            return 1;
        }
    }
    return 1;
}

static void k32_clear_thread_exit_guard(unsigned long long tid)
{
    if (tid == 0ULL)
        return;
    for (int i = 0; i < K32_EXIT_GUARD_SLOTS; ++i)
    {
        unsigned long long expected = tid;
        (void)__atomic_compare_exchange_n(&g_exiting_tids[i], &expected, 0ULL, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
}

__declspec(dllexport) WIN32_NORETURN void ExitThread(DWORD dwExitCode)
{
    const unsigned long long tid = (unsigned long long)syscall_get_tid();
    int guard_slot = -1;
    if (k32_enter_thread_exit_guard(tid, &guard_slot))
    {
        /* Notify attached DLLs (reverse load order, skipping any module that
         * called DisableThreadLibraryCalls) before draining FLS slots. */
        kernel32_notify_dll_thread_event(3u /* DLL_THREAD_DETACH */);
        /* Run FLS cleanup callbacks for this thread (and any remaining fibers on
         * it) in ring 3 before terminating the task. */
        kernel32_fls_drain_current_thread();
        if (guard_slot >= 0)
            __atomic_store_n(&g_exiting_tids[guard_slot], 0ULL, __ATOMIC_RELEASE);
    }
    else
    {
        /* Recursive ExitThread called from a DLL_THREAD_DETACH / FLS callback:
         * clear the outer thread's guard slot before terminating so the slot
         * is never leaked on TID reuse. */
        k32_clear_thread_exit_guard(tid);
    }
    /* SYS_EXIT terminates only the current task and records its
     * thread exit code; other tasks in the process continue. */
    __asm__ volatile("int $0x80" : : "a"((long long)0) /* SYS_EXIT */, "D"((long long)dwExitCode));
    DUET_USER_TRAP_UNREACHABLE();
}

__declspec(dllexport) WIN32_NORETURN void FreeLibraryAndExitThread(void* hModule, DWORD dwExitCode)
{
    /* FreeLibrary is a no-op until DLL refcounts/unloading land, but
     * call the real contract so this remains correct when they do.
     * Unlike the legacy alias, the second Win64 argument is the code. */
    (void)FreeLibrary(hModule);
    ExitThread(dwExitCode);
}

__declspec(dllexport) BOOL GetExitCodeProcess(HANDLE hProcess, DWORD* lpExitCode)
{
    /* PROCESS_BASIC_INFORMATION, class 0. The kernel's stable x64
     * facade writes the six pointer-sized fields below directly; the
     * low DWORD of ExitStatus is the Win32 process exit code. Query
     * into local storage first so an invalid handle never mutates the
     * caller's output slot. */
    struct DuetProcessBasicInformation
    {
        unsigned long long exit_status;
        unsigned long long peb_base;
        unsigned long long affinity_mask;
        unsigned long long base_priority;
        unsigned long long unique_pid;
        unsigned long long inherited_from_pid;
    } info;
    ULONG return_length = 0;

    if (lpExitCode == (DWORD*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }

    const NTSTATUS status = NtQueryInformationProcess(hProcess, 0, &info, (ULONG)sizeof(info), &return_length);
    if (status != STATUS_SUCCESS)
    {
        SetLastError((DWORD)RtlNtStatusToDosError(status));
        return 0;
    }

    *lpExitCode = (DWORD)info.exit_status;
    return 1;
}

/* --- ProcThreadAttributeList (Win32 two-call contract) --- */

__declspec(dllexport) BOOL InitializeProcThreadAttributeList(void* lpAttributeList, DWORD dwAttributeCount,
                                                             DWORD dwFlags, unsigned long long* lpSize)
{
    if (dwFlags != 0u || lpSize == (unsigned long long*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned long long needed = 64ULL + (unsigned long long)dwAttributeCount * 32ULL;
    if (lpAttributeList == (void*)0 || *lpSize < needed)
    {
        *lpSize = needed;
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    unsigned char* dst = (unsigned char*)lpAttributeList;
    for (unsigned long long i = 0; i < needed; ++i)
        dst[i] = 0;
    *(DWORD*)dst = dwAttributeCount;
    *lpSize = needed;
    return 1;
}

__declspec(dllexport) BOOL UpdateProcThreadAttribute(void* lpAttributeList, DWORD dwFlags, unsigned long long Attribute,
                                                     void* lpValue, unsigned long long cbSize, void* lpPreviousValue,
                                                     unsigned long long* lpReturnSize)
{
    (void)Attribute;
    (void)lpValue;
    (void)cbSize;
    (void)lpPreviousValue;
    if (lpReturnSize != (unsigned long long*)0)
        *lpReturnSize = 0;
    if (lpAttributeList == (void*)0 || dwFlags != 0u)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) void DeleteProcThreadAttributeList(void* lpAttributeList)
{
    if (lpAttributeList != (void*)0)
        *(DWORD*)lpAttributeList = 0u;
}

/* --- Additional thread / sync / timer-queue helpers --- */

__declspec(dllexport) DWORD SuspendThread(HANDLE hThread)
{
    (void)hThread;
    return 0u;
}

__declspec(dllexport) BOOL TerminateThread(HANDLE hThread, DWORD dwExitCode)
{
    (void)hThread;
    (void)dwExitCode;
    return 1;
}

__declspec(dllexport) DWORD SetCriticalSectionSpinCount(void* lpCriticalSection, DWORD dwSpinCount)
{
    (void)lpCriticalSection;
    return dwSpinCount;
}

__declspec(dllexport) BOOL PulseEvent(HANDLE hEvent)
{
    (void)SetEvent(hEvent);
    return ResetEvent(hEvent);
}

__declspec(dllexport) BOOL CreateTimerQueueTimer(HANDLE* phNewTimer, HANDLE TimerQueue, void* Callback, void* Parameter,
                                                 DWORD DueTime, DWORD Period, ULONG Flags)
{
    (void)TimerQueue;
    (void)Callback;
    (void)Parameter;
    (void)DueTime;
    (void)Period;
    (void)Flags;
    if (phNewTimer != (HANDLE*)0)
        *phNewTimer = (HANDLE)0x54515401ULL;
    return 1;
}

__declspec(dllexport) BOOL ChangeTimerQueueTimer(HANDLE TimerQueue, HANDLE Timer, ULONG DueTime, ULONG Period)
{
    (void)TimerQueue;
    (void)Timer;
    (void)DueTime;
    (void)Period;
    return 1;
}

__declspec(dllexport) BOOL DeleteTimerQueueTimer(HANDLE TimerQueue, HANDLE Timer, HANDLE CompletionEvent)
{
    (void)TimerQueue;
    (void)Timer;
    (void)CompletionEvent;
    return 1;
}

__declspec(dllexport) BOOL RegisterWaitForSingleObject(HANDLE* phNewWaitObject, HANDLE hObject, void* Callback,
                                                       void* Context, ULONG dwMilliseconds, ULONG dwFlags)
{
    (void)hObject;
    (void)Callback;
    (void)Context;
    (void)dwMilliseconds;
    (void)dwFlags;
    if (phNewWaitObject != (HANDLE*)0)
        *phNewWaitObject = (HANDLE)0x57414901ULL;
    return 1;
}

__declspec(dllexport) BOOL UnregisterWait(HANDLE WaitHandle)
{
    (void)WaitHandle;
    return 1;
}

__declspec(dllexport) BOOL UnregisterWaitEx(HANDLE WaitHandle, HANDLE CompletionEvent)
{
    (void)WaitHandle;
    (void)CompletionEvent;
    return 1;
}

/* SignalObjectAndWait -- SYS_WIN32_EXT_OP op 10 (SignalAndWait) does
 * both halves in one kernel call when both handles are mutex / event /
 * semaphore objects: both are validated before anything is signalled,
 * and a manual-reset event's pulse that lands between the signal and
 * the block still releases the waiter (the NT atomicity contract).
 * Alertable waits keep the two-step path so queued APCs are drained by
 * WaitForSingleObjectEx, as are wait targets the kernel op does not
 * cover (thread / process handles). */
__declspec(dllexport) DWORD SignalObjectAndWait(HANDLE hObjectToSignal, HANDLE hObjectToWaitOn, DWORD dwMilliseconds,
                                                BOOL bAlertable)
{
    const unsigned long long sig = (unsigned long long)hObjectToSignal;
    const unsigned sig_tag = (unsigned)sig & 0xFFFu;
    const int sig_is_mutex = sig_tag > 0x200u && sig_tag < 0x240u;
    const int sig_is_sem = sig_tag > 0x500u && sig_tag < 0x540u;
    if (!bAlertable)
    {
        register long long r10 __asm__("r10") = (long long)dwMilliseconds;
        long long rv;
        __asm__ volatile("int $0x80"
                         : "=a"(rv)
                         : "a"((long long)240), /* SYS_WIN32_EXT_OP */
                           "D"((long long)10), "S"((long long)sig), "d"((long long)(unsigned long long)hObjectToWaitOn),
                           "r"(r10)
                         : "memory");
        if (rv == 0 || rv == 0x80 || rv == 0x102)
            return (DWORD)rv;
        if (rv == 0x12A)
        {
            /* The signal half failed (not the mutex owner / semaphore
             * at its maximum); Win32 then waits on nothing. */
            SetLastError(sig_is_mutex ? 288u /* ERROR_NOT_OWNER */ : 298u /* ERROR_TOO_MANY_POSTS */);
            return 0xFFFFFFFFu; /* WAIT_FAILED */
        }
        /* rv == -1: a handle outside the kobject bands (or invalid);
         * the two-step path below reports invalid handles itself. */
    }
    BOOL signalled;
    if (sig_is_mutex)
        signalled = ReleaseMutex(hObjectToSignal);
    else if (sig_is_sem)
        signalled = ReleaseSemaphore(hObjectToSignal, 1, (long*)0);
    else
        signalled = SetEvent(hObjectToSignal);
    if (!signalled)
        return 0xFFFFFFFFu; /* WAIT_FAILED; the release / set call set the error */
    return WaitForSingleObjectEx(hObjectToWaitOn, dwMilliseconds, bAlertable);
}

__declspec(dllexport) BOOL GetThreadContext(HANDLE hThread, void* lpContext)
{
    (void)hThread;
    if (lpContext == (void*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL Thread32First(HANDLE hSnapshot, void* lpte)
{
    (void)hSnapshot;
    (void)lpte;
    SetLastError(18u /* ERROR_NO_MORE_FILES */);
    return 0;
}

__declspec(dllexport) BOOL Thread32Next(HANDLE hSnapshot, void* lpte)
{
    (void)hSnapshot;
    (void)lpte;
    SetLastError(18u /* ERROR_NO_MORE_FILES */);
    return 0;
}

__declspec(dllexport) BOOL GetSystemTimeAdjustment(DWORD* lpTimeAdjustment, DWORD* lpTimeIncrement,
                                                   BOOL* lpTimeAdjustmentDisabled)
{
    if (lpTimeAdjustment != (DWORD*)0)
        *lpTimeAdjustment = 156250u;
    if (lpTimeIncrement != (DWORD*)0)
        *lpTimeIncrement = 156250u;
    if (lpTimeAdjustmentDisabled != (BOOL*)0)
        *lpTimeAdjustmentDisabled = 1;
    return 1;
}

__declspec(dllexport) DWORD PssCaptureSnapshot(HANDLE ProcessHandle, DWORD CaptureFlags, DWORD ThreadContextFlags,
                                               HANDLE* SnapshotHandle)
{
    (void)ProcessHandle;
    (void)CaptureFlags;
    (void)ThreadContextFlags;
    if (SnapshotHandle != (HANDLE*)0)
        *SnapshotHandle = (HANDLE)0;
    return 50u; /* ERROR_NOT_SUPPORTED */
}

__declspec(dllexport) DWORD PssFreeSnapshot(HANDLE ProcessHandle, HANDLE SnapshotHandle)
{
    (void)ProcessHandle;
    (void)SnapshotHandle;
    return 0u; /* ERROR_SUCCESS */
}

__declspec(dllexport) DWORD PssQuerySnapshot(HANDLE SnapshotHandle, DWORD InformationClass, void* Buffer,
                                             DWORD BufferLength)
{
    (void)SnapshotHandle;
    (void)InformationClass;
    (void)Buffer;
    (void)BufferLength;
    return 50u; /* ERROR_NOT_SUPPORTED */
}

/* --- Wave 5 engine sync / system / CPU / memory exports --- */

extern __declspec(dllexport) BOOL FileTimeToSystemTime(const void* ft, void* st);

__declspec(dllexport) BOOL SetThreadPriority(HANDLE hThread, int nPriority)
{
    (void)hThread;
    (void)nPriority;
    return 1;
}

__declspec(dllexport) int GetThreadPriority(HANDLE hThread)
{
    (void)hThread;
    return 0; /* THREAD_PRIORITY_NORMAL */
}

__declspec(dllexport) BOOL SetInformationJobObject(HANDLE hJob, int JobObjectInfoClass, void* lpJobObjectInfo,
                                                   DWORD cbJobObjectInfoLength)
{
    (void)hJob;
    (void)JobObjectInfoClass;
    (void)lpJobObjectInfo;
    (void)cbJobObjectInfoLength;
    return 1;
}

__declspec(dllexport) HANDLE CreateEventExW(void* lpEventAttributes, const WCHAR_t* lpName, DWORD dwFlags,
                                            DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateEventW(lpEventAttributes, (dwFlags & 1u) ? 1 : 0, (dwFlags & 2u) ? 1 : 0, lpName);
}

__declspec(dllexport) HANDLE CreateSemaphoreExW(void* lpSemaphoreAttributes, LONG lInitialCount, LONG lMaximumCount,
                                                const WCHAR_t* lpName, DWORD dwFlags, DWORD dwDesiredAccess)
{
    (void)dwFlags;
    (void)dwDesiredAccess;
    return CreateSemaphoreW(lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName);
}

__declspec(dllexport) HANDLE CreateWaitableTimerExW(void* lpTimerAttributes, const WCHAR_t* lpTimerName, DWORD dwFlags,
                                                    DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateWaitableTimerW(lpTimerAttributes, (dwFlags & 1u) ? 1 : 0, lpTimerName);
}

__declspec(dllexport) void GetSystemTime(void* lpSystemTime)
{
    if (!lpSystemTime)
        return;
    long long ft = 0;
    GetSystemTimeAsFileTime(&ft);
    (void)FileTimeToSystemTime(&ft, lpSystemTime);
}

__declspec(dllexport) void GetLocalTime(void* lpSystemTime)
{
    GetSystemTime(lpSystemTime);
}

__declspec(dllexport) void GetSystemTimePreciseAsFileTime(long long* lpSystemTimeAsFileTime)
{
    GetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
}

static long long k32_sys_mem_status(void* status)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)47) /* SYS_MEM_STATUS */, "D"(status) : "memory");
    return rv;
}

/* The kernel fills the whole MEMORYSTATUSEX from its frame counters, or
 * leaves the buffer alone and fails. */
__declspec(dllexport) BOOL GlobalMemoryStatusEx(void* lpBuffer)
{
    if (!lpBuffer || *(const DWORD*)lpBuffer != 64u /* sizeof(MEMORYSTATUSEX) */ || k32_sys_mem_status(lpBuffer) != 0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

/* SYSTEM_LOGICAL_PROCESSOR_INFORMATION (x64 = 32 bytes):
 *   +0  ULONG_PTR ProcessorMask (8)
 *   +8  LOGICAL_PROCESSOR_RELATIONSHIP Relationship (4)
 *   +12 padding (4)
 *   +16 union (16) */
__declspec(dllexport) BOOL GetLogicalProcessorInformation(void* Buffer, DWORD* ReturnedLength)
{
    if (!ReturnedLength)
        return 0;
    const DWORD need = 4u * 32u;
    if (!Buffer || *ReturnedLength < need)
    {
        *ReturnedLength = need;
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    unsigned char* b = (unsigned char*)Buffer;
    for (DWORD i = 0; i < need; ++i)
        b[i] = 0;
    for (DWORD c = 0; c < 4u; ++c)
    {
        unsigned char* e = b + c * 32u;
        *(ULONGLONG*)(e + 0) = 1ULL << c;
        *(DWORD*)(e + 8) = 0u; /* RelationProcessorCore */
    }
    *ReturnedLength = need;
    return 1;
}

__declspec(dllexport) BOOL GetLogicalProcessorInformationEx(int RelationshipType, void* Buffer, DWORD* ReturnedLength)
{
    if (!ReturnedLength)
        return 0;
    /* Emit 1 ProcessorCore (48B) per core (4 cores) or 1 Group (72B) for RelationGroup(4). */
    if (RelationshipType == 4 /* RelationGroup */)
    {
        const DWORD need = 72u;
        if (!Buffer || *ReturnedLength < need)
        {
            *ReturnedLength = need;
            SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
            return 0;
        }
        unsigned char* b = (unsigned char*)Buffer;
        for (DWORD i = 0; i < need; ++i)
            b[i] = 0;
        *(DWORD*)(b + 0) = 4u;  /* RelationGroup */
        *(DWORD*)(b + 4) = 72u; /* Size */
        *(unsigned short*)(b + 8) = 1u;
        *(unsigned short*)(b + 10) = 1u;
        b[32] = 4u; /* MaximumProcessorCount */
        b[33] = 4u; /* ActiveProcessorCount */
        *(ULONGLONG*)(b + 64) = 0xFULL;
        *ReturnedLength = need;
        return 1;
    }
    if (RelationshipType == 0 /* RelationProcessorCore */ || RelationshipType == 0xFFFF /* RelationAll */)
    {
        const DWORD rec_sz = 48u;
        const DWORD need = 4u * rec_sz;
        if (!Buffer || *ReturnedLength < need)
        {
            *ReturnedLength = need;
            SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
            return 0;
        }
        unsigned char* b = (unsigned char*)Buffer;
        for (DWORD i = 0; i < need; ++i)
            b[i] = 0;
        for (DWORD c = 0; c < 4u; ++c)
        {
            unsigned char* e = b + c * rec_sz;
            *(DWORD*)(e + 0) = 0u; /* RelationProcessorCore */
            *(DWORD*)(e + 4) = rec_sz;
            *(unsigned short*)(e + 30) = 1u; /* GroupCount = 1 */
            *(ULONGLONG*)(e + 32) = 1ULL << c;
        }
        *ReturnedLength = need;
        return 1;
    }
    *ReturnedLength = 0u;
    return 1;
}

__declspec(dllexport) BOOL GetProcessGroupAffinity(HANDLE hProcess, unsigned short* GroupCount,
                                                   unsigned short* GroupArray)
{
    (void)hProcess;
    if (!GroupCount)
        return 0;
    if (*GroupCount < 1u || !GroupArray)
    {
        *GroupCount = 1u;
        SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
        return 0;
    }
    *GroupCount = 1u;
    GroupArray[0] = 0u;
    return 1;
}

__declspec(dllexport) BOOL GetNumaHighestNodeNumber(ULONG* HighestNodeNumber)
{
    if (!HighestNodeNumber)
        return 0;
    *HighestNodeNumber = 0u;
    return 1;
}

__declspec(dllexport) DWORD GetCurrentProcessorNumber(void)
{
    return 0u;
}

__declspec(dllexport) unsigned short QueryDepthSList(const void* ListHead)
{
    if (!ListHead)
        return 0u;
    ULONGLONG alignment = *(const ULONGLONG*)ListHead;
    return (unsigned short)(alignment & 0xFFFFu);
}

__declspec(dllexport) ULONGLONG GetEnabledXStateFeatures(void)
{
    return 0x3ULL; /* XSTATE_MASK_LEGACY_FLOATING_POINT | XSTATE_MASK_LEGACY_SSE */
}

__declspec(dllexport) long WerRegisterRuntimeExceptionModule(const WCHAR_t* pwszOutOfProcessCallbackDll, void* pContext)
{
    (void)pwszOutOfProcessCallbackDll;
    (void)pContext;
    return 0L; /* S_OK */
}

__declspec(dllexport) HANDLE CreateMemoryResourceNotification(int NotificationType)
{
    (void)NotificationType;
    return CreateEventW((void*)0, 1, 0, (const WCHAR_t*)0);
}

__declspec(dllexport) BOOL FlushInstructionCache(HANDLE hProcess, const void* lpBaseAddress, SIZE_T dwSize)
{
    (void)hProcess;
    (void)lpBaseAddress;
    (void)dwSize;
    return 1;
}

long long kernel32_dll_lifecycle(unsigned long long op, unsigned long long arg1, unsigned long long arg2,
                                 unsigned long long arg3);

__declspec(dllexport) BOOL DisableThreadLibraryCalls(void* hLibModule)
{
    if (hLibModule == (void*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    if (kernel32_dll_lifecycle(6ULL /* DisableThreadLibraryCalls */, (unsigned long long)(UINT_PTR)hLibModule, 0ULL,
                               0ULL) == 0)
    {
        SetLastError(126u /* ERROR_MOD_NOT_FOUND */);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL ReadProcessMemory(HANDLE hProcess, const void* lpBaseAddress, void* lpBuffer, SIZE_T nSize,
                                             SIZE_T* lpNumberOfBytesRead)
{
    if (lpNumberOfBytesRead)
        *lpNumberOfBytesRead = 0u;
    if (!lpBaseAddress || !lpBuffer)
        return 0;
    if (hProcess == (HANDLE)(long long)-1 || hProcess == GetCurrentProcess())
    {
        const unsigned char* s = (const unsigned char*)lpBaseAddress;
        unsigned char* d = (unsigned char*)lpBuffer;
        for (SIZE_T i = 0; i < nSize; ++i)
            d[i] = s[i];
        if (lpNumberOfBytesRead)
            *lpNumberOfBytesRead = nSize;
        return 1;
    }
    SetLastError(5u /* ERROR_ACCESS_DENIED */);
    return 0;
}

__declspec(dllexport) void DebugBreak(void)
{
    /* No kernel debugger attached: return cleanly instead of trapping with int3. */
}

__declspec(dllexport) BOOL GetThreadTimes(HANDLE hThread, long long* lpCreationTime, long long* lpExitTime,
                                          long long* lpKernelTime, long long* lpUserTime)
{
    (void)hThread;
    long long now = 0;
    GetSystemTimeAsFileTime(&now);
    if (lpCreationTime)
        *lpCreationTime = now;
    if (lpExitTime)
        *lpExitTime = 0;
    if (lpKernelTime)
        *lpKernelTime = 10000;
    if (lpUserTime)
        *lpUserTime = 10000;
    return 1;
}

__declspec(dllexport) BOOL GetProcessTimes(HANDLE hProcess, long long* lpCreationTime, long long* lpExitTime,
                                           long long* lpKernelTime, long long* lpUserTime)
{
    return GetThreadTimes(hProcess, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime);
}

__declspec(dllexport) DWORD GetDynamicTimeZoneInformation(void* pTimeZoneInformation)
{
    if (!pTimeZoneInformation)
        return 0xFFFFFFFFu;
    unsigned char* b = (unsigned char*)pTimeZoneInformation;
    for (int i = 0; i < 432; ++i)
        b[i] = 0;
    return 0u; /* TIME_ZONE_ID_UNKNOWN */
}

__declspec(dllexport) HANDLE PowerCreateRequest(void* Context)
{
    (void)Context;
    return (HANDLE)0x50575201ULL;
}

__declspec(dllexport) BOOL PowerSetRequest(HANDLE PowerRequest, int RequestType)
{
    (void)PowerRequest;
    (void)RequestType;
    return 1;
}

__declspec(dllexport) BOOL PowerClearRequest(HANDLE PowerRequest, int RequestType)
{
    (void)PowerRequest;
    (void)RequestType;
    return 1;
}

__declspec(dllexport) HANDLE GetConsoleWindow(void)
{
    return (HANDLE)0;
}

__declspec(dllexport) BOOL Module32FirstW(HANDLE hSnapshot, void* lpme)
{
    (void)hSnapshot;
    (void)lpme;
    SetLastError(18u /* ERROR_NO_MORE_FILES */);
    return 0;
}

__declspec(dllexport) BOOL Module32NextW(HANDLE hSnapshot, void* lpme)
{
    (void)hSnapshot;
    (void)lpme;
    SetLastError(18u /* ERROR_NO_MORE_FILES */);
    return 0;
}
