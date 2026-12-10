/*
 * userland/libs/kernel32_32/kernel32_32_heap.c
 *
 * Growable private heaps for the i386 kernel32 (HeapCreate with
 * dwMaximumSize == 0) on top of kernel32_32_uheap.h, plus the heap
 * inspection exports HeapLock / HeapUnlock / HeapValidate / HeapWalk.
 *
 * kernel32_32.c routes HeapAlloc / HeapFree / HeapSize / HeapReAlloc /
 * HeapDestroy here first (k32_32_uheap_find); handles this TU does not
 * own (the process heap, SYS_HEAPEX_CREATE fixed arenas) keep going to
 * the kernel's HEAPEX syscalls unchanged.
 *
 * Handle registry: up to K32_32_UHEAP_CAP live growable heaps, claimed
 * and released by CAS so lookups are lock-free. A HeapCreate that finds
 * the registry full falls back to the previous behaviour (aliasing the
 * process heap) rather than failing.
 *
 * Thread affinity: any thread; each heap serializes itself (see
 * kernel32_32_uheap.h CONCURRENCY). HeapDestroy racing other calls on
 * the same heap is the caller's bug, as on Windows.
 */

#include "kernel32_32_internal.h"
#include "kernel32_32_uheap.h"

typedef char k32_32_heap_entry_is_28_bytes[(sizeof(K32HeapEntry) == 28u) ? 1 : -1];

__declspec(dllexport) void* __stdcall VirtualAlloc(void* lpAddress, DWORD dwSize, DWORD flAllocationType,
                                                   DWORD flProtect);
__declspec(dllexport) BOOL __stdcall VirtualFree(void* lpAddress, DWORD dwSize, DWORD dwFreeType);
__declspec(dllexport) DWORD __stdcall GetCurrentThreadId(void);
__declspec(dllexport) void __stdcall Sleep(DWORD dwMilliseconds);
__declspec(dllexport) void __stdcall RaiseException(DWORD dwExceptionCode, DWORD dwExceptionFlags,
                                                    DWORD nNumberOfArguments, const void* lpArguments);

#define K32_32_UHEAP_CAP 32u
#define K32_32_STATUS_NO_MEMORY 0xC0000017u
#define K32_32_ERROR_INVALID_HANDLE 6u
#define K32_32_ERROR_INVALID_PARAMETER 87u
#define K32_32_ERROR_CALL_NOT_IMPLEMENTED 120u
#define K32_32_ERROR_NO_MORE_ITEMS 259u
#define K32_32_ERROR_NOT_OWNER 288u

static K32Heap* g_uheaps[K32_32_UHEAP_CAP];

/* Marks a registry slot that k32_32_uheap_create has claimed but not
 * yet filled. Never a heap: lookups skip it, so a caller passing
 * (HANDLE)1 cannot reach the half-built slot. */
#define K32_32_UHEAP_RESERVED ((K32Heap*)1)

static void* uheap_reserve(k32h_u32 bytes, int exec)
{
    return VirtualAlloc((void*)0, bytes, 0x3000u /* MEM_COMMIT | MEM_RESERVE */,
                        exec ? 0x40u /* PAGE_EXECUTE_READWRITE */ : 0x04u /* PAGE_READWRITE */);
}

static void uheap_release(void* base, k32h_u32 bytes)
{
    (void)bytes;
    (void)VirtualFree(base, 0u, 0x8000u /* MEM_RELEASE */);
}

static k32h_u32 uheap_tid(void)
{
    const k32h_u32 t = (k32h_u32)GetCurrentThreadId();
    return t != 0u ? t : 0xFFFFFFFFu;
}

static void uheap_yield(void)
{
    Sleep(0u);
}

static const K32HeapOps g_uheap_ops = {uheap_reserve, uheap_release, uheap_tid, uheap_yield};

/* The registered growable heap behind `h`, or 0. */
K32Heap* k32_32_uheap_find(HANDLE h)
{
    if (h == (HANDLE)0)
        return (K32Heap*)0;
    for (unsigned i = 0u; i < K32_32_UHEAP_CAP; ++i)
    {
        K32Heap* p = __atomic_load_n(&g_uheaps[i], __ATOMIC_ACQUIRE);
        if (p != (K32Heap*)0 && p != K32_32_UHEAP_RESERVED && (HANDLE)p == h)
            return p;
    }
    return (K32Heap*)0;
}

static void uheap_lock(K32Heap* h, DWORD flags)
{
    if (k32h_serialized(h, flags))
        k32h_lock(h, &g_uheap_ops);
}

static void uheap_unlock(K32Heap* h, DWORD flags)
{
    if (k32h_serialized(h, flags))
        (void)k32h_unlock(h, &g_uheap_ops);
}

static void uheap_fail(K32Heap* h, DWORD flags, unsigned bytes)
{
    /* HEAP_GENERATE_EXCEPTIONS: STATUS_NO_MEMORY instead of NULL
     * (RtlAllocateHeap passes the request size as the one parameter). */
    if (((h->options | flags) & K32H_HEAP_GENERATE_EXCEPTIONS) != 0u)
    {
        const unsigned long arg = bytes;
        RaiseException(K32_32_STATUS_NO_MEMORY, 0u, 1u, &arg);
    }
}

/* HeapCreate(flOptions, dwInitialSize, 0). Returns 0 when the registry
 * is full or no memory could be reserved (the caller then aliases the
 * process heap / reports failure). */
HANDLE k32_32_uheap_create(DWORD options, unsigned initial)
{
    unsigned slot = K32_32_UHEAP_CAP;
    for (unsigned i = 0u; i < K32_32_UHEAP_CAP; ++i)
    {
        K32Heap* expect = (K32Heap*)0;
        /* Reserve the slot with a non-null placeholder first so a
         * concurrent create cannot take it. */
        if (__atomic_compare_exchange_n(&g_uheaps[i], &expect, K32_32_UHEAP_RESERVED, 0, __ATOMIC_ACQ_REL,
                                        __ATOMIC_RELAXED))
        {
            slot = i;
            break;
        }
    }
    if (slot == K32_32_UHEAP_CAP)
        return (HANDLE)0;
    K32Heap* h = k32h_create(&g_uheap_ops, (k32h_u32)options, (k32h_u32)initial);
    __atomic_store_n(&g_uheaps[slot], h, __ATOMIC_RELEASE); /* 0 frees the slot again */
    return (HANDLE)h;
}

void* k32_32_uheap_alloc(K32Heap* h, DWORD flags, unsigned bytes)
{
    uheap_lock(h, flags);
    void* p = k32h_alloc(h, &g_uheap_ops, bytes, flags);
    uheap_unlock(h, flags);
    if (p == (void*)0)
        uheap_fail(h, flags, bytes);
    return p;
}

BOOL k32_32_uheap_free(K32Heap* h, DWORD flags, void* p)
{
    if (p == (void*)0)
        return 1;
    uheap_lock(h, flags);
    const int ok = k32h_free(h, &g_uheap_ops, p);
    uheap_unlock(h, flags);
    if (!ok)
        SetLastError(K32_32_ERROR_INVALID_PARAMETER);
    return ok ? 1 : 0;
}

unsigned k32_32_uheap_size(K32Heap* h, DWORD flags, const void* p)
{
    uheap_lock(h, flags);
    const k32h_u32 n = k32h_size(h, p);
    uheap_unlock(h, flags);
    return n; /* (SIZE_T)-1 for a pointer this heap does not own */
}

void* k32_32_uheap_realloc(K32Heap* h, DWORD flags, void* p, unsigned bytes)
{
    if (p == (void*)0)
    {
        SetLastError(K32_32_ERROR_INVALID_PARAMETER);
        return (void*)0;
    }
    int bad = 0;
    uheap_lock(h, flags);
    void* q = k32h_realloc(h, &g_uheap_ops, p, bytes, flags, &bad);
    uheap_unlock(h, flags);
    if (bad)
    {
        SetLastError(K32_32_ERROR_INVALID_PARAMETER);
        return (void*)0;
    }
    if (q == (void*)0 && (flags & K32H_HEAP_REALLOC_IN_PLACE_ONLY) == 0u)
        uheap_fail(h, flags, bytes);
    return q;
}

BOOL k32_32_uheap_destroy(K32Heap* h)
{
    for (unsigned i = 0u; i < K32_32_UHEAP_CAP; ++i)
    {
        K32Heap* expect = h;
        if (__atomic_compare_exchange_n(&g_uheaps[i], &expect, (K32Heap*)0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        {
            k32h_destroy(h, &g_uheap_ops);
            return 1;
        }
    }
    SetLastError(K32_32_ERROR_INVALID_HANDLE);
    return 0;
}

/* ------------------------------------------------------------------
 * Inspection exports
 *
 * Kernel-backed heaps (the process heap, fixed SYS_HEAPEX_CREATE
 * arenas) are serialized and owned by the kernel: Lock / Unlock succeed
 * as no-ops, Validate trusts the kernel (a block check asks HEAPEX_SIZE
 * whether it owns the pointer), and Walk fails honestly with
 * ERROR_CALL_NOT_IMPLEMENTED because no enumeration syscall exists.
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL __stdcall HeapLock(HANDLE hHeap)
{
    K32Heap* h = k32_32_uheap_find(hHeap);
    if (h != (K32Heap*)0)
        k32h_lock(h, &g_uheap_ops);
    return 1;
}

__declspec(dllexport) BOOL __stdcall HeapUnlock(HANDLE hHeap)
{
    K32Heap* h = k32_32_uheap_find(hHeap);
    if (h == (K32Heap*)0)
        return 1;
    if (!k32h_unlock(h, &g_uheap_ops))
    {
        SetLastError(K32_32_ERROR_NOT_OWNER);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall HeapValidate(HANDLE hHeap, DWORD dwFlags, const void* lpMem)
{
    K32Heap* h = k32_32_uheap_find(hHeap);
    if (h == (K32Heap*)0)
    {
        if (lpMem == (const void*)0)
            return 1;
        /* SYS_HEAPEX_SIZE answers 0 only for a bad handle / pointer: it
         * reports a valid block's whole payload, at least
         * kWin32HeapAlignment bytes even for HeapAlloc(h, 0, 0)
         * (kernel/subsystems/win32/heap.cpp kMinBlockSize), so a
         * zero-byte block still validates. */
        return duet_syscall2(196 /* SYS_HEAPEX_SIZE */, (unsigned)(unsigned long)hHeap,
                             (unsigned)(unsigned long)lpMem) != 0
                   ? 1
                   : 0;
    }
    uheap_lock(h, dwFlags);
    const int ok = (lpMem == (const void*)0) ? k32h_validate(h) : k32h_validate_block(h, lpMem);
    uheap_unlock(h, dwFlags);
    return ok ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall HeapWalk(HANDLE hHeap, void* lpEntry)
{
    K32HeapEntry* e = (K32HeapEntry*)lpEntry;
    if (e == (K32HeapEntry*)0)
    {
        SetLastError(K32_32_ERROR_INVALID_PARAMETER);
        return 0;
    }
    K32Heap* h = k32_32_uheap_find(hHeap);
    if (h == (K32Heap*)0)
    {
        SetLastError(K32_32_ERROR_CALL_NOT_IMPLEMENTED);
        return 0;
    }
    int bad = 0;
    uheap_lock(h, 0u);
    const int more = k32h_walk(h, e, &bad);
    uheap_unlock(h, 0u);
    if (!more)
    {
        SetLastError(bad ? K32_32_ERROR_INVALID_PARAMETER : K32_32_ERROR_NO_MORE_ITEMS);
        return 0;
    }
    return 1;
}
