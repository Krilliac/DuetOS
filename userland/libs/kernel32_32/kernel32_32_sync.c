/*
 * userland/libs/kernel32_32/kernel32_32_sync.c
 *
 * Synchronisation surface for the i386 (PE32) kernel32 companion:
 * mutexes, events, semaphores, waits, critical sections, SRW locks
 * and CreateThread. Mirrors userland/libs/kernel32/kernel32_sync.c
 * (the x86_64 sibling) in syscall usage and handle-band routing.
 *
 * THE i386 STRUCT-LAYOUT HAZARD, stated once for the whole file
 * -----------------------------------------------------------
 * Every caller-owned Win32 lock struct is HALF THE SIZE on i386,
 * because each of its fields is pointer-sized:
 *
 *     CRITICAL_SECTION   40 bytes on x86_64,  24 bytes on i386
 *     SRWLOCK             8 bytes on x86_64,   4 bytes on i386
 *     INIT_ONCE           8 bytes on x86_64,   4 bytes on i386
 *
 * The x86_64 sibling stores its private bookkeeping in `long long`
 * slots. Copying that here would write 8 bytes into a 4-byte SRWLOCK
 * and smash whatever the guest placed after it — a silent
 * memory-corruption bug that compiles clean and only shows up as a
 * wild fault somewhere else. Every slot below is therefore a 32-bit
 * `int`, and every offset is expressed in 4-byte units.
 *
 * The private layouts (both fit inside the real struct):
 *     CRITICAL_SECTION: [cs+0] owner TID (0 = unowned)
 *                       [cs+4] recursion count
 *     SRWLOCK:          [lock+0] owner TID (0 = unheld)
 */

#include "../common/duet_handle_bands.h"
#include "../common/duet_thread_create.h"
#include "kernel32_32_internal.h"
#include "../kernel32/kernel32_wpath.h"

#define WAIT_OBJECT_0 0u
#define WAIT_IO_COMPLETION 0xC0u
#define WAIT_TIMEOUT 0x102u
#define WAIT_FAILED 0xFFFFFFFFu

#define DUET32_APC_QUEUE_SLOTS 16

typedef void(__stdcall* DUET32_PAPCFUNC)(unsigned long dwParam);

typedef struct Duet32ApcSlot
{
    unsigned target_tid;
    DUET32_PAPCFUNC pfn;
    unsigned long data;
    int in_use;
} Duet32ApcSlot;

static Duet32ApcSlot g_apc32_queue[DUET32_APC_QUEUE_SLOTS];

/* Per-type handle span — the kernel's ipc::kHandleTableCapacity.
 * Mirrored here because a freestanding DLL cannot include the kernel
 * header; keep in sync with the same constant in the x86_64 sibling. */
#define WIN32_HANDLE_CAP_PER_TYPE 0x40u
#define DUET_KOBJECT_TAG_MASK 0xFFFu
#define DUET_KOBJECT_POSITIVE_MAX 0x7FFFFFFFu

static int duet32_is_kobject_handle(unsigned handle, unsigned tag_base)
{
    /* Event handles take two values per slot: bit 0 stays clear for the
     * OVERLAPPED.hEvent tag (kHandleEventTagBase in the kernel). */
    const unsigned span = WIN32_HANDLE_CAP_PER_TYPE * (tag_base == 0x300u ? 2u : 1u);
    const unsigned low_tag = handle & DUET_KOBJECT_TAG_MASK;
    const unsigned generation = handle >> 12;
    return handle != 0 && handle <= DUET_KOBJECT_POSITIVE_MAX && generation != 0 && low_tag > tag_base &&
           low_tag < tag_base + span;
}

static inline unsigned duet32_tid(void)
{
    return (unsigned)duet_syscall0(1 /* SYS_GETPID */);
}

/* ------------------------------------------------------------------
 * Named-object bookkeeping
 *
 * SYS_NAMED_KOBJ_OPEN_OR_CREATE (185) is the cross-process namespace:
 * rdi = type (0 mutex / 1 event / 2 semaphore), rsi = name, rdx =
 * name cap, r10 = type-specific init word, r8 = open_only.
 *
 * i386 ABI NOTE: type 2 packs the semaphore's initial count in the
 * low half of r10 and its maximum in the HIGH half, which a 32-bit
 * caller cannot set (esi -> r10 is zero-extended). Named semaphores
 * therefore use type 3, the split-count form: r10 = initial, r9 (ebp,
 * duet_syscall6's sixth slot) = maximum. They live in the same
 * kernel namespace as every other named object, so two processes
 * opening one name share one semaphore, exactly like mutexes and
 * events. The DLL keeps no names of its own: every Create and Open
 * gets a fresh handle, and a name the kernel refuses fails the call.
 * An unnamed object in its place would be a private lock that two
 * programs both believe they share.
 * ------------------------------------------------------------------ */

#define DUET32_NAME_LEN 64 /* kNamedKObjectMaxNameLen, including the NUL */

#define DUET32_KIND_MUTEX 0
#define DUET32_KIND_EVENT 1
#define DUET32_KIND_SEM 2

/* Narrow a UTF-16 object name whole or not at all, as the x86_64 sibling does:
 * a cut or masked name could be another program's. 0 = no name, > 0 = named,
 * -1 = refused (last error set). */
static int duet32_name_w_to_a(const wchar_t16* w, char* dst)
{
    dst[0] = 0;
    if (w == (const wchar_t16*)0 || w[0] == 0)
        return 0;
    const int n = Win32WidePathToNarrow(w, dst, DUET32_NAME_LEN);
    if (n >= 0)
        return n;
    dst[0] = 0;
    SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */ : 123u /* ERROR_INVALID_NAME */);
    return -1;
}

/* The handle for a named create or open; NULL with `error` when refused. */
static HANDLE duet32_named_result(int rv, DWORD error)
{
    if (rv > 0)
        return (HANDLE)(unsigned long)(unsigned)rv;
    SetLastError(error);
    return (HANDLE)0;
}

/* Type flag of syscall 185: bit 31 of the handle marks an object that was
 * already there. */
#define DUET32_NAMED_REPORT_EXISTING 0x100u

/* A create's handle. Success leaves ERROR_ALREADY_EXISTS or 0 as last error;
 * programs use it as "am I the first instance". The failure value -1 has bit 31
 * set as well, but no handle has all the other bits. */
static HANDLE duet32_created_handle(int rv, DWORD refused)
{
    if (rv == -1 || rv == 0)
    {
        SetLastError(refused);
        return (HANDLE)0;
    }
    SetLastError(((unsigned)rv & 0x80000000u) != 0u ? 183u /* ERROR_ALREADY_EXISTS */ : 0u);
    return (HANDLE)(unsigned long)((unsigned)rv & 0x7FFFFFFFu);
}

/* Kernel namespace call. `init` is 32 bits wide here by construction;
 * see the ABI note above. */
static int duet32_named_kobj(unsigned kind, const char* name, unsigned init, int open_only)
{
    if (!open_only)
        kind |= DUET32_NAMED_REPORT_EXISTING;
    return duet_syscall5(185 /* SYS_NAMED_KOBJ_OPEN_OR_CREATE */, kind, (unsigned)(unsigned long)name, DUET32_NAME_LEN,
                         init, (unsigned)open_only);
}

/* ------------------------------------------------------------------
 * Mutexes — SYS_MUTEX_CREATE 25 / WAIT 26 / RELEASE 27
 * ------------------------------------------------------------------ */

__declspec(dllexport) HANDLE __stdcall CreateMutexA(void* sec, BOOL bInitialOwner, const char* name)
{
    (void)sec;
    if (name != (const char*)0 && name[0] != 0)
        return duet32_created_handle(duet32_named_kobj(DUET32_KIND_MUTEX, name, (unsigned)(bInitialOwner ? 1 : 0), 0),
                                     5u /* ERROR_ACCESS_DENIED */);
    return duet32_created_handle(duet_syscall1(25 /* SYS_MUTEX_CREATE */, (unsigned)(bInitialOwner ? 1 : 0)),
                                 8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE __stdcall CreateMutexW(void* sec, BOOL bInitialOwner, const wchar_t16* name)
{
    char a_name[DUET32_NAME_LEN];
    if (duet32_name_w_to_a(name, a_name) < 0)
        return (HANDLE)0;
    return CreateMutexA(sec, bInitialOwner, a_name);
}

/* CreateMutexExW(sec, name, dwFlags, dwDesiredAccess) — the Vista+
 * spelling. CREATE_MUTEX_INITIAL_OWNER (0x1) carries what
 * bInitialOwner used to; dwDesiredAccess is not enforced (v0 tracks
 * no per-handle access masks, same as the x86_64 sibling's
 * OpenMutex*). */
__declspec(dllexport) HANDLE __stdcall CreateMutexExW(void* sec, const wchar_t16* name, DWORD dwFlags,
                                                      DWORD dwDesiredAccess)
{
    (void)dwDesiredAccess;
    return CreateMutexW(sec, (dwFlags & 0x00000001u) != 0 ? 1 : 0, name);
}

__declspec(dllexport) HANDLE __stdcall OpenMutexW(DWORD dwDesiredAccess, BOOL bInheritHandle, const wchar_t16* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    char a_name[DUET32_NAME_LEN];
    const int n = duet32_name_w_to_a(name, a_name);
    if (n <= 0)
    {
        if (n == 0)
            SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    return duet32_named_result(duet32_named_kobj(DUET32_KIND_MUTEX, a_name, 0, 1 /* open_only */),
                               2u /* ERROR_FILE_NOT_FOUND */);
}

__declspec(dllexport) BOOL __stdcall ReleaseMutex(HANDLE h)
{
    return duet_syscall1(27 /* SYS_MUTEX_RELEASE */, (unsigned)(unsigned long)h) == 0 ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Events — SYS_EVENT_CREATE 30 / SET 31 / RESET 32 / WAIT 33
 * ------------------------------------------------------------------ */

__declspec(dllexport) HANDLE __stdcall CreateEventA(void* sec, BOOL bManualReset, BOOL bInitialState, const char* name)
{
    (void)sec;
    if (name != (const char*)0 && name[0] != 0)
    {
        const unsigned init = (unsigned)((bManualReset ? 1 : 0) | (bInitialState ? 2 : 0));
        return duet32_created_handle(duet32_named_kobj(DUET32_KIND_EVENT, name, init, 0), 5u /* ERROR_ACCESS_DENIED */);
    }
    return duet32_created_handle(
        duet_syscall2(30 /* SYS_EVENT_CREATE */, (unsigned)(bManualReset ? 1 : 0), (unsigned)(bInitialState ? 1 : 0)),
        8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE __stdcall CreateEventW(void* sec, BOOL bManualReset, BOOL bInitialState,
                                                    const wchar_t16* name)
{
    char a_name[DUET32_NAME_LEN];
    if (duet32_name_w_to_a(name, a_name) < 0)
        return (HANDLE)0;
    return CreateEventA(sec, bManualReset, bInitialState, a_name);
}

__declspec(dllexport) BOOL __stdcall SetEvent(HANDLE h)
{
    return duet_syscall1(31 /* SYS_EVENT_SET */, (unsigned)(unsigned long)h) == 0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall ResetEvent(HANDLE h)
{
    return duet_syscall1(32 /* SYS_EVENT_RESET */, (unsigned)(unsigned long)h) == 0 ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Semaphores — SYS_SEM_CREATE 51 / RELEASE 52 / WAIT 53
 * ------------------------------------------------------------------ */

/* Split-count named-semaphore create / open (SYS_NAMED_KOBJ_OPEN_OR_
 * CREATE type 3; see the ABI note above). Open-only lookups use type 2
 * because the counts are ignored when nothing is created. */
static int duet32_named_sem(const char* name, unsigned initial, unsigned maximum, int open_only)
{
    if (open_only)
        return duet32_named_kobj(DUET32_KIND_SEM, name, 0u, 1);
    return duet_syscall6(185 /* SYS_NAMED_KOBJ_OPEN_OR_CREATE */,
                         3u /* split-count semaphore */ | DUET32_NAMED_REPORT_EXISTING, (unsigned)(unsigned long)name,
                         DUET32_NAME_LEN, initial, 0u, maximum);
}

__declspec(dllexport) HANDLE __stdcall CreateSemaphoreA(void* sec, long initial, long maximum, const char* name)
{
    (void)sec;
    if (initial < 0 || maximum <= 0 || initial > maximum)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    if (name != (const char*)0 && name[0] != 0)
        return duet32_created_handle(duet32_named_sem(name, (unsigned)initial, (unsigned)maximum, 0),
                                     5u /* ERROR_ACCESS_DENIED */);
    return duet32_created_handle(duet_syscall2(51 /* SYS_SEM_CREATE */, (unsigned)initial, (unsigned)maximum),
                                 8u /* ERROR_NOT_ENOUGH_MEMORY */);
}

__declspec(dllexport) HANDLE __stdcall CreateSemaphoreW(void* sec, long initial, long maximum, const wchar_t16* name)
{
    char a_name[DUET32_NAME_LEN];
    if (duet32_name_w_to_a(name, a_name) < 0)
        return (HANDLE)0;
    return CreateSemaphoreA(sec, initial, maximum, a_name);
}

/* CreateSemaphoreExW(sec, initial, maximum, name, dwFlags, access) —
 * dwFlags is documented as reserved-must-be-zero, so it is accepted
 * and ignored rather than validated. */
__declspec(dllexport) HANDLE __stdcall CreateSemaphoreExW(void* sec, long initial, long maximum, const wchar_t16* name,
                                                          DWORD dwFlags, DWORD dwDesiredAccess)
{
    (void)dwFlags;
    (void)dwDesiredAccess;
    return CreateSemaphoreW(sec, initial, maximum, name);
}

__declspec(dllexport) HANDLE __stdcall OpenSemaphoreW(DWORD dwDesiredAccess, BOOL bInheritHandle, const wchar_t16* name)
{
    (void)dwDesiredAccess;
    (void)bInheritHandle;
    char a_name[DUET32_NAME_LEN];
    const int n = duet32_name_w_to_a(name, a_name);
    if (n <= 0)
    {
        if (n == 0)
            SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return (HANDLE)0;
    }
    return duet32_named_result(duet32_named_sem(a_name, 0u, 0u, 1 /* open_only */), 2u /* ERROR_FILE_NOT_FOUND */);
}

/* ReleaseSemaphore — SYS_SEM_RELEASE returns the PREVIOUS count on
 * success and u64(-1) on failure (see DoSemRelease in
 * kernel/subsystems/win32/semaphore_syscall.cpp). A non-zero previous
 * count is therefore SUCCESS, not failure, and it is exactly what
 * lpPreviousCount wants. */
__declspec(dllexport) BOOL __stdcall ReleaseSemaphore(HANDLE h, long releaseCount, long* lpPreviousCount)
{
    const int rv = duet_syscall2(52 /* SYS_SEM_RELEASE */, (unsigned)(unsigned long)h, (unsigned)releaseCount);
    if (rv < 0)
        return 0;
    if (lpPreviousCount != (long*)0)
        *lpPreviousCount = (long)rv;
    return 1;
}

/* ------------------------------------------------------------------
 * Waits — dispatch by handle band, matching the x86_64 sibling
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD __stdcall GetTickCount(void);

#define DUET32_WAIT_FAILED 0xFFFFFFFFu
#define DUET32_WAIT_MODE_ALERTABLE 0x40000000u /* kWaitModeAlertable in kernel wait_syscall.h */

/* Process handles (0x700 band, generation-tagged), handles to threads of
 * other processes (0x800 band) and the GetCurrentProcess / GetCurrentThread
 * pseudo-handles have no single-object wait syscall. */
static int duet32_is_multi_only_handle(unsigned handle)
{
    return handle >= 0xFFFFFFFEu || duet_is_process_handle(handle) || duet_is_foreign_thread_handle(handle);
}

/* SYS_WAIT_MULTI reads a PE32 caller's array as 4-byte handles. `mode` is 0
 * (any), 1 (all) or DUET32_WAIT_MODE_ALERTABLE with bit 0 for all. */
static DWORD duet32_wait_multi(DWORD count, const HANDLE* handles, unsigned mode, DWORD timeout_ms)
{
    return (DWORD)duet_syscall4(48 /* SYS_WAIT_MULTI */, count, (unsigned)(unsigned long)handles, mode, timeout_ms);
}

__declspec(dllexport) DWORD __stdcall WaitForSingleObject(HANDLE h, DWORD timeout_ms)
{
    const unsigned handle = (unsigned)(unsigned long)h;
    int syscall_num;
    if (duet32_is_kobject_handle(handle, 0x200u))
        syscall_num = 26; /* SYS_MUTEX_WAIT */
    else if (duet32_is_kobject_handle(handle, 0x300u))
        syscall_num = 33; /* SYS_EVENT_WAIT */
    else if (duet32_is_kobject_handle(handle, 0x500u))
        syscall_num = 53; /* SYS_SEM_WAIT */
    else if (handle >= 0x400u && handle < 0x400u + WIN32_HANDLE_CAP_PER_TYPE)
        syscall_num = 54; /* SYS_THREAD_WAIT */
    else if (duet32_is_multi_only_handle(handle))
        syscall_num = 48; /* SYS_WAIT_MULTI */
    else
        return WAIT_OBJECT_0; /* Unknown handle — pseudo-signal, as on x86_64. */
    const DWORD rv = syscall_num == 48 ? duet32_wait_multi(1u, &h, 0u, timeout_ms)
                                       : (DWORD)duet_syscall2(syscall_num, handle, timeout_ms);
    if (rv == DUET32_WAIT_FAILED)
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
    return rv;
}

/* QueueUserAPC — 32-bit PE32 parity with kernel32_sync.c.
 * Routes through the kernel-resident queue (SYS_QUEUE_USER_APC = 187) first,
 * falling back to the 16-slot local overflow buffer on failure/full. */
__declspec(dllexport) DWORD __stdcall QueueUserAPC(DUET32_PAPCFUNC pfn, HANDLE hThread, unsigned long dwData)
{
    if (pfn == (DUET32_PAPCFUNC)0)
        return 0;
    const unsigned raw_h = (unsigned)(unsigned long)hThread;
    const unsigned target_tid = (raw_h == 0u || raw_h == 0xFFFFFFFFu || raw_h == 0xFFFFFFFEu) ? duet32_tid() : raw_h;
    const int rv =
        duet_syscall5(187 /* SYS_QUEUE_USER_APC */, target_tid, (unsigned)(unsigned long)pfn, (unsigned)dwData, 0u, 0u);
    if (rv == 0)
        return 1;
    for (int i = 0; i < DUET32_APC_QUEUE_SLOTS; ++i)
    {
        if (!g_apc32_queue[i].in_use)
        {
            g_apc32_queue[i].target_tid = target_tid;
            g_apc32_queue[i].pfn = pfn;
            g_apc32_queue[i].data = dwData;
            g_apc32_queue[i].in_use = 1;
            return 1;
        }
    }
    return 0;
}

/* Drain queued user-APCs for the calling thread from both the kernel queue
 * (SYS_DRAIN_USER_APC = 188) and the local 16-slot overflow buffer. The kernel
 * writes 8-byte u64 slots via CopyToUser, so the local sinks are explicitly
 * 64-bit `unsigned long long` to avoid overflowing the 32-bit stack, and the
 * callback is invoked via 1-arg `__stdcall` to preserve i386 stack balance. */
static unsigned int duet32_drain_apc_queue(void)
{
    const unsigned self_tid = duet32_tid();
    unsigned int fired = 0;
    for (;;)
    {
        unsigned long long pfn_raw = 0;
        unsigned long long data_raw = 0;
        unsigned long long arg1_raw = 0;
        unsigned long long arg2_raw = 0;
        const int rv = duet_syscall4(188 /* SYS_DRAIN_USER_APC */, (unsigned)(unsigned long)&pfn_raw,
                                     (unsigned)(unsigned long)&data_raw, (unsigned)(unsigned long)&arg1_raw,
                                     (unsigned)(unsigned long)&arg2_raw);
        if (rv != 1)
            break;
        DUET32_PAPCFUNC pfn = (DUET32_PAPCFUNC)(unsigned long)pfn_raw;
        if (pfn != (DUET32_PAPCFUNC)0)
        {
            pfn((unsigned long)data_raw);
            ++fired;
        }
    }
    for (int i = 0; i < DUET32_APC_QUEUE_SLOTS; ++i)
    {
        if (g_apc32_queue[i].in_use && g_apc32_queue[i].target_tid == self_tid)
        {
            DUET32_PAPCFUNC pfn = g_apc32_queue[i].pfn;
            const unsigned long data = g_apc32_queue[i].data;
            g_apc32_queue[i].in_use = 0;
            g_apc32_queue[i].pfn = (DUET32_PAPCFUNC)0;
            g_apc32_queue[i].data = 0;
            if (pfn != (DUET32_PAPCFUNC)0)
            {
                pfn(data);
                ++fired;
            }
        }
    }
    return fired;
}

static int duet32_apc_overflow_pending(unsigned self_tid)
{
    for (int i = 0; i < DUET32_APC_QUEUE_SLOTS; ++i)
        if (g_apc32_queue[i].in_use && g_apc32_queue[i].target_tid == self_tid)
            return 1;
    return 0;
}

/* Alertable wait on `count` objects, or an alertable sleep when count is 0.
 * Same rules as win32_wait_alertable in the x86_64 kernel32: the kernel blocks
 * once, a signaled object wins over a pending APC, and there is no slicing. */
static DWORD duet32_wait_alertable(DWORD count, const HANDLE* handles, int wait_all, DWORD timeout_ms)
{
    const unsigned mode = DUET32_WAIT_MODE_ALERTABLE | (wait_all ? 1u : 0u);
    const unsigned self_tid = duet32_tid();
    const DWORD start = GetTickCount();
    DWORD remaining = timeout_ms;
    for (;;)
    {
        /* The kernel cannot see this DLL's overflow queue: with an APC in it,
         * only test the objects. */
        const int overflow = duet32_apc_overflow_pending(self_tid);
        const DWORD rv = duet32_wait_multi(count, handles, mode, overflow ? 0u : remaining);
        if (rv == WAIT_IO_COMPLETION || (overflow && rv == WAIT_TIMEOUT))
        {
            if (duet32_drain_apc_queue() > 0)
                return WAIT_IO_COMPLETION;
        }
        else if (rv != 0x101u /* STATUS_ALERTED: NtAlertThread does not end a Win32 wait */)
        {
            return rv;
        }
        if (timeout_ms != 0xFFFFFFFFu)
        {
            const DWORD spent = GetTickCount() - start;
            remaining = spent >= timeout_ms ? 0u : timeout_ms - spent;
        }
    }
}

__declspec(dllexport) DWORD __stdcall WaitForMultipleObjectsEx(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                                                               DWORD dwMilliseconds, BOOL bAlertable)
{
    const int wait_all = bWaitAll != 0;
    DWORD rv = DUET32_WAIT_FAILED;
    if (nCount != 0u && lpHandles != (const HANDLE*)0)
        rv = bAlertable ? duet32_wait_alertable(nCount, lpHandles, wait_all, dwMilliseconds)
                        : duet32_wait_multi(nCount, lpHandles, wait_all ? 1u : 0u, dwMilliseconds);
    if (rv != DUET32_WAIT_FAILED)
        return rv;

    /* Name the reason: a bad count or a repeated handle is a bad parameter,
     * anything else is a handle the kernel would not wait on. */
    DWORD error = 6u; /* ERROR_INVALID_HANDLE */
    if (nCount == 0u || nCount > 64u || lpHandles == (const HANDLE*)0)
        error = 87u; /* ERROR_INVALID_PARAMETER */
    for (DWORD i = 1; error == 6u && wait_all && i < nCount; ++i)
        for (DWORD j = 0; j < i; ++j)
            if (lpHandles[i] == lpHandles[j])
                error = 87u;
    SetLastError(error);
    return rv;
}

__declspec(dllexport) DWORD __stdcall WaitForMultipleObjects(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll,
                                                             DWORD dwMilliseconds)
{
    return WaitForMultipleObjectsEx(nCount, lpHandles, bWaitAll, dwMilliseconds, 0);
}

__declspec(dllexport) DWORD __stdcall WaitForSingleObjectEx(HANDLE h, DWORD timeout_ms, BOOL bAlertable)
{
    const unsigned handle = (unsigned)(unsigned long)h;
    const int waitable = duet32_is_kobject_handle(handle, 0x200u) || duet32_is_kobject_handle(handle, 0x300u) ||
                         duet32_is_kobject_handle(handle, 0x500u) ||
                         (handle >= 0x400u && handle < 0x400u + WIN32_HANDLE_CAP_PER_TYPE) ||
                         duet32_is_multi_only_handle(handle);
    if (!bAlertable || !waitable)
        return WaitForSingleObject(h, timeout_ms);
    const DWORD rv = duet32_wait_alertable(1u, &h, 0, timeout_ms);
    if (rv == DUET32_WAIT_FAILED)
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
    return rv;
}

/* SleepEx - as on x86_64: an APC queued by another thread ends the sleep at
 * once; SleepEx(0, TRUE) drains, yields, and drains again. */
__declspec(dllexport) DWORD __stdcall SleepEx(DWORD dwMilliseconds, BOOL bAlertable)
{
    if (bAlertable && dwMilliseconds != 0u)
        return duet32_wait_alertable(0u, (const HANDLE*)0, 0, dwMilliseconds) == WAIT_IO_COMPLETION ? WAIT_IO_COMPLETION
                                                                                                    : 0u;
    if (bAlertable && duet32_drain_apc_queue() > 0)
        return WAIT_IO_COMPLETION;
    (void)duet_syscall1(19 /* SYS_SLEEP_MS */, dwMilliseconds);
    if (bAlertable && duet32_drain_apc_queue() > 0)
        return WAIT_IO_COMPLETION;
    return 0u;
}

/* ------------------------------------------------------------------
 * Critical sections — 24-byte i386 struct, 4-byte private slots
 * ------------------------------------------------------------------ */

__declspec(dllexport) void __stdcall InitializeCriticalSection(void* cs)
{
    if (cs == (void*)0)
        return;
    unsigned char* b = (unsigned char*)cs;
    for (int i = 0; i < 24; ++i) /* sizeof(RTL_CRITICAL_SECTION) on i386 */
        b[i] = 0;
}

__declspec(dllexport) BOOL __stdcall InitializeCriticalSectionAndSpinCount(void* cs, DWORD dwSpinCount)
{
    (void)dwSpinCount; /* Spin count is advisory; we always spin-and-yield. */
    InitializeCriticalSection(cs);
    return 1;
}

__declspec(dllexport) BOOL __stdcall InitializeCriticalSectionEx(void* cs, DWORD dwSpinCount, DWORD dwFlags)
{
    (void)dwSpinCount;
    (void)dwFlags;
    InitializeCriticalSection(cs);
    return 1;
}

__declspec(dllexport) void __stdcall DeleteCriticalSection(void* cs)
{
    (void)cs; /* Nothing was allocated; nothing to release. */
}

__declspec(dllexport) void __stdcall EnterCriticalSection(void* cs)
{
    if (cs == (void*)0)
        return;
    int volatile* owner = (int volatile*)cs;
    int volatile* recursion = owner + 1;
    const int tid = (int)duet32_tid();
    for (;;)
    {
        int expected = 0;
        if (__atomic_compare_exchange_n(owner, &expected, tid, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        {
            *recursion = 1;
            return;
        }
        if (expected == tid)
        {
            *recursion = *recursion + 1; /* Win32 critical sections are recursive. */
            return;
        }
        duet_syscall0(3 /* SYS_YIELD */);
    }
}

__declspec(dllexport) BOOL __stdcall TryEnterCriticalSection(void* cs)
{
    if (cs == (void*)0)
        return 0;
    int volatile* owner = (int volatile*)cs;
    int volatile* recursion = owner + 1;
    const int tid = (int)duet32_tid();
    int expected = 0;
    if (__atomic_compare_exchange_n(owner, &expected, tid, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
    {
        *recursion = 1;
        return 1;
    }
    if (expected == tid)
    {
        *recursion = *recursion + 1;
        return 1;
    }
    return 0; /* Contended — do NOT spin, that is the whole contract. */
}

__declspec(dllexport) void __stdcall LeaveCriticalSection(void* cs)
{
    if (cs == (void*)0)
        return;
    int volatile* owner = (int volatile*)cs;
    int volatile* recursion = owner + 1;
    const int next = *recursion - 1;
    *recursion = next;
    if (next <= 0)
        __atomic_store_n(owner, 0, __ATOMIC_RELEASE);
}

/* ------------------------------------------------------------------
 * SRW locks — 4-byte i386 struct, exclusive only
 *
 * Real Win32 SRW locks are NOT recursive: a second exclusive acquire
 * from the owning thread deadlocks. That contract is preserved (the
 * CAS below never matches its own TID as a success case), so a guest
 * that misuses one hangs here exactly as it would on Windows rather
 * than silently proceeding.
 * ------------------------------------------------------------------ */

__declspec(dllexport) void __stdcall InitializeSRWLock(void* lock)
{
    if (lock != (void*)0)
        __atomic_store_n((int volatile*)lock, 0, __ATOMIC_RELEASE);
}

__declspec(dllexport) void __stdcall AcquireSRWLockExclusive(void* lock)
{
    if (lock == (void*)0)
        return;
    int volatile* p = (int volatile*)lock;
    const int tid = (int)duet32_tid();
    for (;;)
    {
        int expected = 0;
        if (__atomic_compare_exchange_n(p, &expected, tid, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
            return;
        duet_syscall0(3 /* SYS_YIELD */);
    }
}

__declspec(dllexport) void __stdcall ReleaseSRWLockExclusive(void* lock)
{
    if (lock != (void*)0)
        __atomic_store_n((int volatile*)lock, 0, __ATOMIC_RELEASE);
}

__declspec(dllexport) BOOL __stdcall TryAcquireSRWLockExclusive(void* lock)
{
    if (lock == (void*)0)
        return 0;
    int volatile* p = (int volatile*)lock;
    int expected = 0;
    return __atomic_compare_exchange_n(p, &expected, (int)duet32_tid(), 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ? 1 : 0;
}

/* Shared acquires collapse to exclusive in v0 — correctness over
 * concurrency, same choice as the x86_64 sibling. */
__declspec(dllexport) void __stdcall AcquireSRWLockShared(void* lock)
{
    AcquireSRWLockExclusive(lock);
}

__declspec(dllexport) void __stdcall ReleaseSRWLockShared(void* lock)
{
    ReleaseSRWLockExclusive(lock);
}

/* ------------------------------------------------------------------
 * Threads — SYS_THREAD_CREATE 45 / SYS_THREAD_EXIT_CODE 55 / SYS_EXIT 0
 * ------------------------------------------------------------------ */

typedef DWORD(__stdcall* Duet32ThreadStartFn)(void*);

/* The identifier of the thread behind a handle, also of one that has ended;
 * 0 for anything that is not an open thread handle. */
static DWORD duet32_thread_id_of_handle(unsigned h)
{
    return (DWORD)duet_syscall2(240 /* SYS_WIN32_EXT_OP */, 22u /* kWin32ExtThreadIdOfHandle */, h);
}

__declspec(dllexport) DWORD __stdcall GetThreadId(HANDLE hThread)
{
    if ((int)(unsigned long)hThread == -2) /* GetCurrentThread() */
        return duet32_tid();
    const DWORD tid = duet32_thread_id_of_handle((unsigned)(unsigned long)hThread);
    if (tid == 0u)
        SetLastError(6u /* ERROR_INVALID_HANDLE */);
    return tid;
}

__declspec(dllexport) HANDLE __stdcall CreateThread(void* lpThreadAttributes, unsigned dwStackSize,
                                                    Duet32ThreadStartFn lpStartAddress, void* lpParameter,
                                                    DWORD dwCreationFlags, DWORD* lpThreadId)
{
    (void)lpThreadAttributes;
    const int rv = duet_syscall3(45 /* SYS_THREAD_CREATE */, (unsigned)(unsigned long)lpStartAddress,
                                 (unsigned)(unsigned long)lpParameter,
                                 DuetThreadSizeArg(dwStackSize, (dwCreationFlags & DUET_CREATE_SUSPENDED) != 0));
    if (rv < 0)
    {
        if (lpThreadId != (DWORD*)0)
            *lpThreadId = 0;
        return (HANDLE)0;
    }
    if (lpThreadId != (DWORD*)0)
        *lpThreadId = duet32_thread_id_of_handle((unsigned)rv);
    return (HANDLE)(unsigned long)(unsigned)rv;
}

__declspec(dllexport) DWORD __stdcall ResumeThread(HANDLE hThread)
{
    const unsigned h = (unsigned)(unsigned long)hThread;
    if ((int)h == -2) /* GetCurrentThread(): it runs, so it is not suspended */
        return 0u;
    const int previous = duet_syscall1(136 /* SYS_THREAD_RESUME */, h);
    if (previous >= 0)
        return (DWORD)previous;
    const int is_thread = duet32_thread_id_of_handle(h) != 0u;
    /* A thread of this process that has ended is not suspended either. */
    if (is_thread && !duet_is_foreign_thread_handle(h))
        return 0u;
    SetLastError(is_thread ? 5u /* ERROR_ACCESS_DENIED */ : 6u /* ERROR_INVALID_HANDLE */);
    return 0xFFFFFFFFu;
}

__declspec(dllexport) BOOL __stdcall GetExitCodeThread(HANDLE hThread, DWORD* lpExitCode)
{
    if (lpExitCode == (DWORD*)0)
        return 0;
    const int rv = duet_syscall1(55 /* SYS_THREAD_EXIT_CODE */, (unsigned)(unsigned long)hThread);
    if (rv == -1)
        return 0;
    *lpExitCode = (DWORD)(unsigned)rv;
    return 1;
}

/* kernel32_32_startup.c: fiber-local-storage callbacks of the exiting thread. */
extern void k32_32_fls_thread_exit(void);

__declspec(dllexport) WIN32_NORETURN void __stdcall ExitThread(DWORD dwExitCode)
{
    k32_32_fls_thread_exit();
    duet_syscall1(0 /* SYS_EXIT */, dwExitCode);
    __asm__ volatile("ud2" ::: "memory");
    __builtin_unreachable();
}
