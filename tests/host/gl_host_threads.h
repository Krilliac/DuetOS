/* tests/host/gl_host_threads.h -- what the OpenGL DLLs get from the kernel and
 * the thread environment block (userland/libs/common/duet_gl_thread.h), for the
 * host tests that compile a DLL source directly. Include it before that source
 * and outside any namespace.
 *
 * It keeps two habits of the kernel that the DLLs must cope with: a new thread's
 * block is a copy of the main thread's, and the block of a thread that ended is
 * used again. A mutex whose owner ended is free for the next one who asks.
 * A test thread calls gl_host_thread_enter(block) first and
 * gl_host_thread_leave() last; a thread that calls neither is the main one. */
#ifndef DUETOS_GL_HOST_THREADS_H
#define DUETOS_GL_HOST_THREADS_H

#define DUETOS_GL_THREAD_HOST 1 /* duet_gl_thread.h leaves these functions to us */

#include "../../userland/libs/common/duet_srwlock.h"

#if !defined(_WIN32)
#include <sched.h>
#endif

#if defined(__cplusplus)
#define GL_HOST_TLS thread_local
#else
#define GL_HOST_TLS _Thread_local
#endif

enum
{
    kGlHostBlocks = 16,
    kGlHostMutexes = 64,
};

static void* g_gl_host_slots[kGlHostBlocks];          /* the GL slot of each thread block; [0] is the main thread's */
static uint64_t g_gl_host_mutex_used[kGlHostMutexes]; /* 1: created */
static uint64_t g_gl_host_mutex_owner[kGlHostMutexes];
static uint64_t g_gl_host_last_tid = 1;
static int g_gl_host_fail_mutex = 0; /* 1: no mutex can be created */
static GL_HOST_TLS int t_gl_host_block = 0;
static GL_HOST_TLS uint64_t t_gl_host_tid = 1;
static GL_HOST_TLS unsigned int t_gl_host_last_error = 0;

/* The kernel copies the main thread's block at any time, also while that thread
 * changes its slot: a race that the DLLs must survive, not one to report. */
#if defined(__clang__) || defined(__GNUC__)
__attribute__((no_sanitize_thread))
#endif
static void
gl_host_copy_main_slot(int block)
{
    g_gl_host_slots[block] = *(void* volatile*)&g_gl_host_slots[0];
}

static inline void gl_host_thread_enter(int block)
{
    uint64_t last = duet_srw_load64_relaxed_(&g_gl_host_last_tid);
    while (!duet_srw_cas64_acqrel_(&g_gl_host_last_tid, &last, last + 1u))
    {
    }
    t_gl_host_tid = last + 1u;
    t_gl_host_block = block;
    gl_host_copy_main_slot(block);
}

static inline void gl_host_thread_leave(void)
{
    for (int i = 0; i < kGlHostMutexes; ++i)
    {
        uint64_t mine = t_gl_host_tid;
        (void)duet_srw_cas64_acqrel_(&g_gl_host_mutex_owner[i], &mine, 0u);
    }
}

static inline int gl_host_mutexes_used(void)
{
    int n = 0;
    for (int i = 0; i < kGlHostMutexes; ++i)
        n += duet_srw_load64_relaxed_(&g_gl_host_mutex_used[i]) != 0u;
    return n;
}

/* --- The functions of duet_gl_thread.h --- */

static inline uint64_t DuetGlTeb(void)
{
    return 0x10000u + (uint64_t)t_gl_host_block * 0x1000u;
}

static inline void** DuetGlSlot(void)
{
    return &g_gl_host_slots[t_gl_host_block];
}

static inline void DuetGlSetLastError(unsigned int code)
{
    t_gl_host_last_error = code;
}

static inline uint32_t DuetGlMutexCreate(void)
{
    if (g_gl_host_fail_mutex)
        return 0u;
    for (int i = 0; i < kGlHostMutexes; ++i)
    {
        uint64_t unused = 0u;
        if (duet_srw_cas64_acqrel_(&g_gl_host_mutex_used[i], &unused, 1u))
            return (uint32_t)i + 1u;
    }
    return 0u;
}

static inline int DuetGlMutexTry(uint32_t mutex)
{
    if (mutex == 0u || mutex > kGlHostMutexes || duet_srw_load64_relaxed_(&g_gl_host_mutex_used[mutex - 1u]) == 0u)
        return 0;
    uint64_t owner = 0u;
    return duet_srw_cas64_acqrel_(&g_gl_host_mutex_owner[mutex - 1u], &owner, t_gl_host_tid) || owner == t_gl_host_tid;
}

static inline void DuetGlMutexRelease(uint32_t mutex)
{
    uint64_t mine = t_gl_host_tid;
    (void)duet_srw_cas64_acqrel_(&g_gl_host_mutex_owner[mutex - 1u], &mine, 0u);
}

static inline void DuetGlMutexClose(uint32_t mutex)
{
    uint64_t used = 1u;
    (void)duet_srw_cas64_acqrel_(&g_gl_host_mutex_used[mutex - 1u], &used, 0u);
}

static inline int DuetGlWait(volatile void* address, const void* expected, size_t size, uint32_t timeout_ms, void* ctx)
{
    (void)address;
    (void)expected;
    (void)size;
    (void)timeout_ms;
    (void)ctx;
#if !defined(_WIN32)
    (void)sched_yield();
#endif
    return 1;
}

static inline void DuetGlWake(void* address, void* ctx)
{
    (void)address;
    (void)ctx;
}

#endif /* DUETOS_GL_HOST_THREADS_H */
