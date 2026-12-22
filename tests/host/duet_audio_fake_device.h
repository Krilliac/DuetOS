/* tests/host/duet_audio_fake_device.h -- the kernel side of playback for the
 * Win32 audio DLL tests: SYS_AUDIO_WRITE / SYS_AUDIO_DEVICE_INFO on a model of
 * the 4096-frame ring (128 frames of lead, short writes, one write position
 * per stream, 48 frames played per millisecond), a fake clock, and threads
 * that run in lock step with it.
 *
 * Threads started by the DLL are real pthreads, but only one thing runs at a
 * time: the test thread, or (inside fad_advance / fad_settle) one DLL thread
 * until it sleeps. So every test is deterministic and needs no real time.
 *
 * Include it before the DLL source. It defines the duet_ae_sys_* set of
 * duet_audio_engine.h; the test adds what its DLL needs besides.
 *
 * Two DLLs in one process are two source files: both define FAD_SHARED before
 * this header, the second one FAD_CLIENT too. */
#ifndef DUETOS_TESTS_DUET_AUDIO_FAKE_DEVICE_H
#define DUETOS_TESTS_DUET_AUDIO_FAKE_DEVICE_H

#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>

#define DUETOS_AUDIO_ENGINE_HOST_TEST 1

#define FAD_RING 4096u
#define FAD_LEAD 128u
#define FAD_REC_MAX (48000u * 8u)
#define FAD_THREADS 32
#define FAD_EVENTS 4096
#define FAD_STREAMS 8u

#if defined(FAD_SHARED)
#define FAD_FN
#else
#define FAD_FN static
#endif

typedef struct FadThread
{
    pthread_t pt;
    int used, dead, joined, go, asleep;
    unsigned wake_at;
    unsigned* addr;
    unsigned expected;
    unsigned (*fn)(void*);
    void* arg;
} FadThread;

struct Fad
{
    pthread_mutex_t mu;
    pthread_cond_t cv;
    unsigned now_ms;
    unsigned level[FAD_STREAMS]; /* frames between the DMA position and the stream's write position */
    int uneven;                  /* play 47 to 49 frames per millisecond, as a real clock does */
    unsigned dma_bytes;          /* position in the ring, wraps */
    int no_device;               /* no playback backend */
    int stuck;                   /* the DMA position stands still */
    int refuse_writes;           /* an output that takes nothing: HDMI without an open stream */
    int refuse_threads;          /* SYS_THREAD_CREATE fails */
    int test_threads;            /* the test runs threads of its own: only sched_yield, no lock step */
    short* rec;                  /* every accepted frame, in order */
    unsigned rec_frames;         /* accepted since the last fad_forget */
    unsigned writes;
    FadThread th[FAD_THREADS];
    unsigned event_ms[FAD_EVENTS]; /* event sets: when, and which */
    unsigned long long event_h[FAD_EVENTS];
    unsigned events;
    unsigned long long post[FAD_EVENTS][4]; /* posted messages */
    unsigned posts;
};

#if defined(FAD_CLIENT)
extern struct Fad g_fad;
extern _Thread_local int g_fad_self;
long long fad_stream_write(const void* pcm, unsigned bytes, unsigned stream);
long long fad_stream_info(unsigned long long op, unsigned stream);
void fad_park(unsigned ms, unsigned* addr, unsigned expected);
void fad_sleep(unsigned ms);
long long fad_thread_create(unsigned (*fn)(void*), void* arg);
void fad_thread_join(long long handle);
void fad_event(unsigned long long h);
#else
FAD_FN struct Fad g_fad = {.mu = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER};
FAD_FN _Thread_local int g_fad_self = -1; /* index of a DLL thread, -1 = test thread */

FAD_FN long long fad_stream_write(const void* pcm, unsigned bytes, unsigned stream)
{
    if (stream >= FAD_STREAMS || g_fad.no_device || g_fad.refuse_writes || !pcm || bytes < 4u)
        return 0;
    ++g_fad.writes;
    unsigned* const level = &g_fad.level[stream];
    if (*level < FAD_LEAD)
        *level = FAD_LEAD; /* the cursor is anchored ahead of the DMA position */
    unsigned n = (bytes > FAD_RING * 4u ? FAD_RING * 4u : bytes) / 4u;
    if (n > FAD_RING - *level)
        n = FAD_RING - *level;
    if (!g_fad.rec)
        g_fad.rec = (short*)calloc(FAD_REC_MAX, 4u);
    if (g_fad.rec_frames + n <= FAD_REC_MAX)
        memcpy(g_fad.rec + g_fad.rec_frames * 2u, pcm, n * 4u);
    g_fad.rec_frames += n;
    *level += n;
    return n;
}
FAD_FN long long fad_stream_info(unsigned long long op, unsigned stream)
{
    if (g_fad.no_device || stream >= FAD_STREAMS)
        return 0;
    switch (op)
    {
    case 0:
        return 1;
    case 1:
        return 48000;
    case 2:
        return 2;
    case 3:
        return 16;
    case 8:
        return g_fad.dma_bytes;
    case 10:
        return 1 + (long long)g_fad.level[stream];
    default:
        return 0;
    }
}
static long long fad_write(const void* pcm, unsigned bytes)
{
    return fad_stream_write(pcm, bytes, 0u);
}
static long long fad_info(unsigned long long op)
{
    return fad_stream_info(op, 0u);
}

/* Let every DLL thread that has something to do run until all sleep. */
static void fad_settle(void)
{
    if (g_fad_self >= 0)
        return;
    for (int again = 1; again;)
    {
        again = 0;
        for (int i = 0; i < FAD_THREADS; ++i)
        {
            FadThread* t = &g_fad.th[i];
            if (!t->used || t->dead)
                continue;
            if (t->asleep && (int)(g_fad.now_ms - t->wake_at) < 0 && (!t->addr || *t->addr == t->expected))
                continue;
            pthread_mutex_lock(&g_fad.mu);
            t->go = 1;
            pthread_cond_broadcast(&g_fad.cv);
            while (t->go)
                pthread_cond_wait(&g_fad.cv, &g_fad.mu);
            pthread_mutex_unlock(&g_fad.mu);
            again = 1;
        }
    }
}
static void fad_advance(unsigned ms)
{
    fad_settle();
    for (unsigned i = 0; i < ms; ++i)
    {
        ++g_fad.now_ms;
        if (!g_fad.stuck)
        {
            const unsigned played = g_fad.uneven ? 47u + g_fad.now_ms * 7u % 3u : 48u;
            for (unsigned s = 0; s < FAD_STREAMS; ++s)
                g_fad.level[s] = g_fad.level[s] > played ? g_fad.level[s] - played : 0u;
            g_fad.dma_bytes = (g_fad.dma_bytes + played * 4u) % (FAD_RING * 4u);
        }
        fad_settle();
    }
}
/* Forget what was recorded (not what is queued). */
static void fad_forget(void)
{
    g_fad.rec_frames = 0u;
    g_fad.writes = 0u;
    g_fad.events = 0u;
    g_fad.posts = 0u;
}

/* Called on a DLL thread: give the turn back and sleep. */
FAD_FN void fad_park(unsigned ms, unsigned* addr, unsigned expected)
{
    FadThread* t = &g_fad.th[g_fad_self];
    pthread_mutex_lock(&g_fad.mu);
    t->asleep = 1;
    t->wake_at = g_fad.now_ms + (ms ? ms : 1u);
    t->addr = addr;
    t->expected = expected;
    t->go = 0;
    pthread_cond_broadcast(&g_fad.cv);
    while (!t->go)
        pthread_cond_wait(&g_fad.cv, &g_fad.mu);
    t->asleep = 0;
    pthread_mutex_unlock(&g_fad.mu);
}
FAD_FN void fad_sleep(unsigned ms)
{
    if (g_fad.test_threads)
        sched_yield();
    else if (g_fad_self >= 0)
        fad_park(ms, NULL, 0u);
    else
        fad_advance(ms ? ms : 1u);
}
static void* fad_thread_main(void* arg)
{
    g_fad_self = (int)(size_t)arg;
    FadThread* t = &g_fad.th[g_fad_self];
    pthread_mutex_lock(&g_fad.mu);
    while (!t->go)
        pthread_cond_wait(&g_fad.cv, &g_fad.mu);
    pthread_mutex_unlock(&g_fad.mu);
    (void)t->fn(t->arg);
    pthread_mutex_lock(&g_fad.mu);
    t->dead = 1;
    t->go = 0;
    pthread_cond_broadcast(&g_fad.cv);
    pthread_mutex_unlock(&g_fad.mu);
    return NULL;
}
FAD_FN long long fad_thread_create(unsigned (*fn)(void*), void* arg)
{
    if (g_fad.refuse_threads)
        return -1;
    for (int i = 0; i < FAD_THREADS; ++i)
    {
        FadThread* t = &g_fad.th[i];
        if (t->used)
            continue;
        memset(t, 0, sizeof(*t));
        t->used = 1;
        t->fn = fn;
        t->arg = arg;
        pthread_create(&t->pt, NULL, fad_thread_main, (void*)(size_t)i);
        return 0x400 + i;
    }
    return -1;
}
FAD_FN void fad_thread_join(long long handle)
{
    FadThread* t = &g_fad.th[handle - 0x400];
    for (int i = 0; i < 10000 && !t->dead; ++i)
        fad_sleep(1u);
    if (!t->dead)
    {
        printf("FAIL: a DLL thread never ends\n");
        exit(1);
    }
    pthread_join(t->pt, NULL);
    t->joined = 1;
    t->used = 0;
}
static int fad_threads_alive(void)
{
    int n = 0;
    for (int i = 0; i < FAD_THREADS; ++i)
        n += g_fad.th[i].used && !g_fad.th[i].dead;
    return n;
}
FAD_FN void fad_event(unsigned long long h)
{
    if (g_fad.events < FAD_EVENTS)
    {
        g_fad.event_ms[g_fad.events] = g_fad.now_ms;
        g_fad.event_h[g_fad.events++] = h;
    }
}

#endif /* !FAD_CLIENT */

/* The engine's system calls. */
static long long duet_ae_sys_info(unsigned op, unsigned stream)
{
    return fad_stream_info(op, stream);
}
static long long duet_ae_sys_write(const void* pcm, unsigned bytes, unsigned stream)
{
    return fad_stream_write(pcm, bytes, stream);
}
static unsigned duet_ae_sys_now_ms(void)
{
    return g_fad.now_ms / 10u * 10u; /* the kernel's tick is 10 ms */
}
static void duet_ae_sys_sleep_ms(unsigned ms)
{
    fad_sleep(ms);
}
static unsigned duet_ae_sys_tid(void)
{
    return 100u + (unsigned)(g_fad_self + 1);
}
static void duet_ae_sys_wait(unsigned* addr, unsigned expected, unsigned ms)
{
    if (__atomic_load_n(addr, __ATOMIC_ACQUIRE) == expected)
        fad_park(ms, addr, expected);
}
static void duet_ae_sys_wake(unsigned* addr)
{
    (void)addr; /* fad_settle looks at the word itself */
}
static long long duet_ae_sys_thread_create(unsigned (*fn)(void*), void* arg)
{
    return fad_thread_create(fn, arg);
}
static void duet_ae_sys_close(long long handle)
{
    (void)handle;
}
static void duet_ae_sys_thread_join(long long handle)
{
    fad_thread_join(handle);
}
static void duet_ae_sys_event_set(size_t event)
{
    fad_event(event);
}
static void duet_ae_sys_post(size_t target, unsigned msg, size_t wparam, size_t lparam)
{
    if (g_fad.posts < FAD_EVENTS)
    {
        unsigned long long* p = g_fad.post[g_fad.posts++];
        p[0] = target;
        p[1] = msg;
        p[2] = wparam;
        p[3] = lparam;
    }
}

#endif /* DUETOS_TESTS_DUET_AUDIO_FAKE_DEVICE_H */
