#ifndef DUETOS_COMMON_DUET_GL_THREAD_H
#define DUETOS_COMMON_DUET_GL_THREAD_H

/*
 * userland/libs/common/duet_gl_thread.h
 *
 * What the two OpenGL DLLs (opengl32, opengl32_32) need to tell threads apart.
 * Freestanding, one implementation per ABI; the host tests bring their own
 * (tests/host/gl_host_threads.h) and define DUETOS_GL_THREAD_HOST.
 *
 *  - The current context of a thread is a pointer in its thread environment
 *    block, in a field that Windows gives to OpenGL as well. A new thread's
 *    block starts as a copy of the main thread's, so the pointer alone proves
 *    nothing: the context must also name the block as its owner
 *    (DuetGlTeb() == owner). A stale or copied pointer never does.
 *  - A context is held by a kernel mutex while it is current. The kernel gives
 *    the mutex up when its thread ends, so that a context is never lost with a
 *    thread that did not release it.
 *  - One reader-writer lock guards the table of contexts, their frame buffers
 *    as seen from other threads, and the objects contexts share. Draws hold it
 *    shared; making, replacing and deleting hold it exclusively. It does not
 *    nest.
 */

#include "duet_srwlock.h"

#ifndef DUETOS_GL_THREAD_HOST

#if defined(__i386__)

#include "duet32_syscall.h"

/* TEB.NtTib.Self and TEB.glContext of a 32-bit thread. */
static inline uint64_t DuetGlTeb(void)
{
    unsigned teb;
    __asm__("movl %%fs:0x18, %0" : "=r"(teb));
    return teb;
}

static inline void** DuetGlSlot(void)
{
    return (void**)((unsigned)DuetGlTeb() + 0xBF0u);
}

static inline long long DuetGlSyscall(int nr, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4)
{
    return duet_syscall4(nr, a1, a2, a3, a4);
}

#else

/* TEB.NtTib.Self, and the first entry of TEB.glDispatchTable: the kernel maps
 * one page of the block, and glContext (0x1248) lies past it. */
static inline uint64_t DuetGlTeb(void)
{
    uint64_t teb;
    __asm__("movq %%gs:0x30, %0" : "=r"(teb));
    return teb;
}

static inline void** DuetGlSlot(void)
{
    return (void**)(DuetGlTeb() + 0x9F0u);
}

static inline long long DuetGlSyscall(int nr, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4)
{
    long long rv;
    register uintptr_t r10 __asm__("r10") = a4;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "memory");
    return rv;
}

#endif

static inline void DuetGlSetLastError(unsigned int code)
{
    (void)DuetGlSyscall(10 /* SYS_SETLASTERROR */, code, 0, 0, 0);
}

/* A mutex nobody holds, or 0. */
static inline uint32_t DuetGlMutexCreate(void)
{
    const long long handle = DuetGlSyscall(25 /* SYS_MUTEX_CREATE */, 0, 0, 0, 0);
    return handle > 0 ? (uint32_t)handle : 0u;
}

/* 1 when the calling thread holds the mutex now. Does not wait. */
static inline int DuetGlMutexTry(uint32_t mutex)
{
    const uint32_t got = (uint32_t)DuetGlSyscall(26 /* SYS_MUTEX_WAIT */, mutex, 0, 0, 0);
    return got == 0u || got == 0x80u /* WAIT_ABANDONED: its owner ended */;
}

static inline void DuetGlMutexRelease(uint32_t mutex)
{
    (void)DuetGlSyscall(27 /* SYS_MUTEX_RELEASE */, mutex, 0, 0, 0);
}

static inline void DuetGlMutexClose(uint32_t mutex)
{
    (void)DuetGlSyscall(22 /* SYS_FILE_CLOSE: any handle */, mutex, 0, 0, 0);
}

/* Sleep while the lock word still reads `expected`. The syscall takes the value
 * in one register, so a 32-bit thread compares the low half: it holds the
 * writer bit and the reader count, and every release changes one of them. */
static inline int DuetGlWait(volatile void* address, const void* expected, size_t size, uint32_t timeout_ms, void* ctx)
{
    (void)ctx;
    if (size > sizeof(uintptr_t))
        size = sizeof(uintptr_t);
    return (int)DuetGlSyscall(208 /* SYS_WAIT_ON_ADDRESS */, (uintptr_t)address,
                              (uintptr_t) * (const uint64_t*)expected, size, timeout_ms);
}

static inline void DuetGlWake(void* address, void* ctx)
{
    (void)ctx;
    (void)DuetGlSyscall(209 /* SYS_WAKE_BY_ADDRESS */, (uintptr_t)address, 1 /* all */, 0, 0);
}

#endif /* DUETOS_GL_THREAD_HOST */

static DuetSrwLock g_duet_gl_lock;
static const DuetSrwOps g_duet_gl_lock_ops = {DuetGlWait, DuetGlWake, DuetGlWake, 0};

static inline void DuetGlLockShared(void)
{
    duet_srw_acquire_shared(&g_duet_gl_lock, &g_duet_gl_lock_ops);
}

static inline void DuetGlUnlockShared(void)
{
    duet_srw_release_shared(&g_duet_gl_lock, &g_duet_gl_lock_ops);
}

static inline void DuetGlLock(void)
{
    duet_srw_acquire_exclusive(&g_duet_gl_lock, &g_duet_gl_lock_ops);
}

static inline void DuetGlUnlock(void)
{
    duet_srw_release_exclusive(&g_duet_gl_lock, &g_duet_gl_lock_ops);
}

/* Who may use a context. Zeroed: nobody has it, and it does not exist. */
typedef struct
{
    uint32_t state; /* DUET_GL_CTX_*; changes only under the lock */
    uint32_t mutex; /* held by the thread it is current on */
    uint64_t owner; /* that thread's DuetGlTeb(), 0 = none */
} DuetGlOwner;

enum
{
    DUET_GL_CTX_FREE = 0,
    DUET_GL_CTX_BUSY = 1, /* being made or deleted */
    DUET_GL_CTX_LIVE = 2
};

#define DUET_GL_ERROR_INVALID_HANDLE 6u
#define DUET_GL_ERROR_BUSY 170u

static inline int DuetGlCtxLive(const DuetGlOwner* o)
{
    return duet_srw_load32_seqcst_(&o->state) == DUET_GL_CTX_LIVE;
}

static inline int DuetGlCtxOwned(const DuetGlOwner* o)
{
    return duet_srw_load64_relaxed_(&o->owner) == DuetGlTeb();
}

/* Reserve a free entry of the context table. The caller fills the context in and
 * calls DuetGlCtxPublish, or DuetGlCtxAbandon when it cannot. */
static inline int DuetGlCtxReserve(DuetGlOwner* o)
{
    if (duet_srw_load32_seqcst_(&o->state) != DUET_GL_CTX_FREE)
        return 0;
    DuetGlLock();
    const int got = duet_srw_load32_seqcst_(&o->state) == DUET_GL_CTX_FREE;
    if (got)
        duet_srw_store32_relaxed_(&o->state, DUET_GL_CTX_BUSY);
    DuetGlUnlock();
    return got;
}

static inline void DuetGlCtxAbandon(DuetGlOwner* o)
{
    DuetGlLock();
    duet_srw_store32_relaxed_(&o->state, DUET_GL_CTX_FREE);
    DuetGlUnlock();
}

static inline int DuetGlCtxPublish(DuetGlOwner* o)
{
    const uint32_t mutex = DuetGlMutexCreate();
    if (mutex == 0u)
        return 0;
    DuetGlLock();
    duet_srw_store64_relaxed_(&o->owner, 0u);
    duet_srw_store32_relaxed_(&o->mutex, mutex);
    duet_srw_store32_relaxed_(&o->state, DUET_GL_CTX_LIVE);
    DuetGlUnlock();
    return 1;
}

/* Take the context for the calling thread, which does not have it yet. 0 with a
 * last error when another thread has it or it is gone. */
static inline int DuetGlCtxTake(DuetGlOwner* o)
{
    const uint32_t mutex = duet_srw_load32_seqcst_(&o->mutex);
    if (mutex == 0u || !DuetGlMutexTry(mutex))
    {
        DuetGlSetLastError(DuetGlCtxLive(o) ? DUET_GL_ERROR_BUSY : DUET_GL_ERROR_INVALID_HANDLE);
        return 0;
    }
    /* It may have been deleted, and its place used again, on the way here. */
    if (!DuetGlCtxLive(o) || duet_srw_load32_seqcst_(&o->mutex) != mutex)
    {
        DuetGlMutexRelease(mutex);
        DuetGlSetLastError(DUET_GL_ERROR_INVALID_HANDLE);
        return 0;
    }
    duet_srw_store64_relaxed_(&o->owner, DuetGlTeb());
    return 1;
}

static inline void DuetGlCtxGive(DuetGlOwner* o)
{
    const uint32_t mutex = duet_srw_load32_seqcst_(&o->mutex);
    duet_srw_store64_relaxed_(&o->owner, 0u);
    DuetGlMutexRelease(mutex);
}

/* Withdraw a context that the calling thread holds: from here on nobody finds
 * it. The caller frees what is in it and calls DuetGlCtxAbandon. */
static inline void DuetGlCtxWithdraw(DuetGlOwner* o)
{
    const uint32_t mutex = duet_srw_load32_seqcst_(&o->mutex);
    DuetGlLock();
    duet_srw_store32_relaxed_(&o->state, DUET_GL_CTX_BUSY);
    duet_srw_store32_relaxed_(&o->mutex, 0u);
    duet_srw_store64_relaxed_(&o->owner, 0u);
    DuetGlUnlock();
    DuetGlMutexRelease(mutex);
    DuetGlMutexClose(mutex);
}

#endif /* DUETOS_COMMON_DUET_GL_THREAD_H */
