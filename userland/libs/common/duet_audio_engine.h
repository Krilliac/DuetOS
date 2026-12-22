/*
 * userland/libs/common/duet_audio_engine.h
 *
 * The playback engine behind winmm, winmm_32, xaudio2_8, mmdevapi and dsound:
 * one thread per DLL and process that mixes everything the DLL has started
 * into 10 ms blocks, keeps about 50 ms queued in the kernel's playback ring
 * and tells the DLL how far the sound has really been played.
 *
 * Every DLL plays as a stream of its own (DUET_AE_STREAM, defined before this
 * header is included): the kernel keeps a write position per process and
 * stream, sums them, and reports to each engine only what it queued itself.
 * So the DLLs of one process never see, wait for or hold up each other.
 *
 * Time line: "mixed" counts the output frames (48 kHz stereo) mixed so far,
 * "played" how many of them have left the ring. A DLL notes the `mixed`
 * position at which a buffer ends and reports it done once `played` gets
 * there. Both only grow; they stand still while nothing sounds.
 *
 * The DLL that includes this header provides two functions, both called on
 * the engine thread with no lock held:
 *   duet_ae_client_mix      add up to `frames` stereo frames of every started
 *                           voice to `block` (zeroed) and return the length of
 *                           the longest one, 0 when nothing sounds.
 *   duet_ae_client_service  finish what ended at or before `played`; return
 *                           non-zero to be called again in 10 ms although
 *                           nothing sounds.
 *
 * Threads: duet_ae_lock (a spin lock that sleeps when contended) guards the
 * DLL's own voice lists too. It is never held across an app callback, so a
 * callback may call back into the DLL. After taking a voice off its list a
 * DLL calls duet_ae_quiesce before it frees it.
 *
 * Without an output device (or when the device's position stands still) the
 * blocks are dropped at the speed of the clock, so a program that waits for
 * "buffer done" goes on without sound instead of hanging.
 */

#ifndef DUETOS_COMMON_DUET_AUDIO_ENGINE_H
#define DUETOS_COMMON_DUET_AUDIO_ENGINE_H

#include "duet_audio_mix.h"

/* The streams, all in one place so that no two DLLs share one. 0 is left to
 * programs that call SYS_AUDIO_WRITE themselves; the kernel knows 0..7. */
#define DUET_AE_STREAM_WINMM 1u
#define DUET_AE_STREAM_XAUDIO2 2u
#define DUET_AE_STREAM_WASAPI 3u
#define DUET_AE_STREAM_DSOUND 4u
#ifndef DUET_AE_STREAM
#error "define DUET_AE_STREAM before including duet_audio_engine.h"
#endif

typedef unsigned int DuetAeU32;
typedef unsigned long long DuetAeU64;
typedef __UINTPTR_TYPE__ DuetAePtr;

#if defined(__i386__) && defined(_WIN32)
#define DUET_AE_CALLBACK __attribute__((stdcall))
#else
#define DUET_AE_CALLBACK
#endif

#define DUET_AE_BLOCK_FRAMES 480u   /* 10 ms */
#define DUET_AE_TARGET_FRAMES 2400u /* queued ahead: rides out a few missed 10 ms ticks */
#define DUET_AE_PERIOD_MS 10u
#define DUET_AE_IDLE_MS 1000u
#define DUET_AE_STALL_MS 250u /* the ring is 85 ms long: no movement for this long means no DMA */

typedef DuetAeU32(DUET_AE_CALLBACK* DuetAeThreadFn)(void*);

static DuetAeU32 duet_ae_client_mix(short* block, DuetAeU32 frames, DuetAeU64 start);
static int duet_ae_client_service(DuetAeU64 played);

/* Host tests (tests/host/duet_audio_fake_device.h) supply the duet_ae_sys_* set. */
#ifndef DUETOS_AUDIO_ENGINE_HOST_TEST
#if defined(__i386__)
#include "duet32_syscall.h"
static long long duet_ae_syscall(int nr, DuetAePtr a1, DuetAePtr a2, DuetAePtr a3, DuetAePtr a4)
{
    return (long long)duet_syscall4(nr, a1, a2, a3, a4);
}
#else
static long long duet_ae_syscall(int nr, DuetAePtr a1, DuetAePtr a2, DuetAePtr a3, DuetAePtr a4)
{
    long long rv;
    register long long r10_a4 __asm__("r10") = (long long)a4;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)nr), "D"((long long)a1), "S"((long long)a2), "d"((long long)a3), "r"(r10_a4)
                     : "memory");
    return rv;
}
#endif

static long long duet_ae_sys_info(DuetAeU32 op, DuetAeU32 stream)
{
    return duet_ae_syscall(198 /* SYS_AUDIO_DEVICE_INFO */, op, stream, 0, 0);
}
static long long duet_ae_sys_write(const void* pcm, DuetAeU32 bytes, DuetAeU32 stream)
{
    return duet_ae_syscall(210 /* SYS_AUDIO_WRITE */, (DuetAePtr)pcm, bytes, stream, 0);
}
static DuetAeU32 duet_ae_sys_now_ms(void)
{
    return (DuetAeU32)duet_ae_syscall(13 /* SYS_PERF_COUNTER */, 0, 0, 0, 0) * 10u;
}
static void duet_ae_sys_sleep_ms(DuetAeU32 ms)
{
    (void)duet_ae_syscall(19 /* SYS_SLEEP_MS */, ms, 0, 0, 0);
}
static DuetAeU32 duet_ae_sys_tid(void)
{
    return (DuetAeU32)duet_ae_syscall(1 /* SYS_GETPID: the task id */, 0, 0, 0, 0);
}
/* Sleep until duet_ae_sys_wake(addr), *addr != expected, or `ms` have passed. */
static void duet_ae_sys_wait(DuetAeU32* addr, DuetAeU32 expected, DuetAeU32 ms)
{
    (void)duet_ae_syscall(208 /* SYS_WAIT_ON_ADDRESS */, (DuetAePtr)addr, expected, 4, ms);
}
static void duet_ae_sys_wake(DuetAeU32* addr)
{
    (void)duet_ae_syscall(209 /* SYS_WAKE_BY_ADDRESS */, (DuetAePtr)addr, 1, 0, 0);
}
/* Returns the thread handle, negative on failure. The program's callbacks run
 * on this thread, so it gets the 1 MiB of stack a Windows thread has; the
 * default here is 64 KiB. The pages are committed when they are touched. */
static long long duet_ae_sys_thread_create(DuetAeThreadFn fn, void* arg)
{
    return duet_ae_syscall(45 /* SYS_THREAD_CREATE */, (DuetAePtr)fn, (DuetAePtr)arg, 0x100000u, 0);
}
static void duet_ae_sys_close(long long handle)
{
    (void)duet_ae_syscall(22 /* SYS_FILE_CLOSE: any handle */, (DuetAePtr)handle, 0, 0, 0);
}
static void duet_ae_sys_thread_join(long long handle)
{
    while (duet_ae_syscall(55 /* SYS_THREAD_EXIT_CODE */, (DuetAePtr)handle, 0, 0, 0) == 0x103 /* STILL_ACTIVE */)
        duet_ae_sys_sleep_ms(1u);
}
/* `static inline` marks what not every DLL uses. */
static inline void duet_ae_sys_event_set(DuetAePtr event)
{
    (void)duet_ae_syscall(31 /* SYS_EVENT_SET */, event, 0, 0, 0);
}
static inline void duet_ae_sys_post(DuetAePtr target, DuetAeU32 msg, DuetAePtr wparam, DuetAePtr lparam)
{
    (void)duet_ae_syscall(64 /* SYS_WIN_POST_MSG */, target, msg, wparam, lparam);
}
#endif /* !DUETOS_AUDIO_ENGINE_HOST_TEST */

typedef struct DuetAudioEngine
{
    int lock;
    /* Guarded by lock. */
    DuetAeU32 users;
    long long thread; /* handle of the running thread, < 0 = none */
    DuetAeU64 mixed;
    DuetAeU64 played;
    /* Atomics. A thread leaves when `generation` is no longer the one it was
     * started with, so a thread nobody waited for can never outlive its turn. */
    DuetAeU32 generation;
    DuetAeU32 wake_seq;
    int in_pass;
    DuetAeU32 passes;
    DuetAeU32 pass_tid;
    /* Owner of in_pass only. */
    DuetAeU32 pending_at; /* mixed frames the ring had no room for yet */
    DuetAeU32 pending_len;
    DuetAeU32 seen_level;
    DuetAeU32 seen_ms;
    int stalled;
    int refused;  /* the last write was not accepted at all */
    int dropping; /* no device: dropped_level counts down with the clock */
    DuetAeU32 dropped_level;
    DuetAeU32 dropped_ms;
} DuetAudioEngine;

static DuetAudioEngine g_duet_ae = {.thread = -1};
static short g_duet_ae_block[DUET_AE_BLOCK_FRAMES * 2u];

static void duet_ae_lock(void)
{
    DuetAeU32 spins = 0u;
    while (__atomic_exchange_n(&g_duet_ae.lock, 1, __ATOMIC_ACQUIRE) != 0)
    {
        /* The holder may be preempted: give the CPU away instead of burning a tick. */
        if (++spins % 256u == 0u)
            duet_ae_sys_sleep_ms(1u);
    }
}
static void duet_ae_unlock(void)
{
    __atomic_store_n(&g_duet_ae.lock, 0, __ATOMIC_RELEASE);
}

/* Output frames queued and not yet heard, from the device or from the clock. */
static DuetAeU32 duet_ae_level(void)
{
    DuetAudioEngine* e = &g_duet_ae;
    const DuetAeU32 now = duet_ae_sys_now_ms();
    const long long queued = duet_ae_sys_info(10u, DUET_AE_STREAM); /* 0 = no output, else frames + 1 */
    DuetAeU32 level = 0u;
    if (queued > 0)
    {
        level = (DuetAeU32)queued - 1u;
        /* An empty queue is a stall too when the output takes nothing: HDMI can
         * be reported as active without an open stream. */
        if (level != e->seen_level || (level == 0u && !e->refused))
        {
            e->seen_level = level;
            e->seen_ms = now;
            e->stalled = 0;
        }
        else if (now - e->seen_ms >= DUET_AE_STALL_MS)
        {
            e->stalled = 1;
        }
        if (!e->stalled)
        {
            e->dropping = 0;
            return level;
        }
    }
    if (!e->dropping)
    {
        e->dropping = 1;
        e->dropped_level = level;
        e->dropped_ms = now;
    }
    const DuetAeU32 passed_ms = now - e->dropped_ms;
    e->dropped_ms = now;
    if (passed_ms >= 1000u || passed_ms * 48u >= e->dropped_level)
        e->dropped_level = 0u;
    else
        e->dropped_level -= passed_ms * 48u;
    return e->dropped_level;
}

/* Hand the pending frames over; what does not fit stays pending. */
static void duet_ae_push(void)
{
    DuetAudioEngine* e = &g_duet_ae;
    DuetAeU32 taken = e->pending_len;
    if (e->dropping && !e->refused)
    {
        e->dropped_level += taken;
    }
    else
    {
        /* After a refusal every block is still offered first: that is how the
         * engine notices that the output is back. */
        const long long got =
            duet_ae_sys_write(g_duet_ae_block + e->pending_at * 2u, e->pending_len * 4u, DUET_AE_STREAM);
        e->refused = got <= 0;
        if (got > 0 && got < (long long)taken)
            taken = (DuetAeU32)got;
        if (e->dropping)
            e->dropped_level += e->refused ? taken : 0u;
        else if (e->refused)
            taken = 0u;
        else
            e->seen_level += taken;
    }
    e->pending_at += taken;
    e->pending_len -= taken;
}

static DuetAeU64 duet_ae_update_played(DuetAeU32 level)
{
    DuetAudioEngine* e = &g_duet_ae;
    const DuetAeU64 ahead = (DuetAeU64)level + e->pending_len;
    duet_ae_lock();
    /* The ring starts a sound a little ahead of the DMA position, so the level
     * can be larger than what was mixed; time never runs backwards. */
    if (e->mixed >= ahead && e->mixed - ahead > e->played)
        e->played = e->mixed - ahead;
    const DuetAeU64 played = e->played;
    duet_ae_unlock();
    return played;
}

/* One turn of the engine: top the queue up, then report what has been played.
 * Returns non-zero while it has to run every 10 ms. */
static int duet_ae_pass(void)
{
    DuetAudioEngine* e = &g_duet_ae;
    int idle = 0;
    if (!__atomic_compare_exchange_n(&e->in_pass, &idle, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return 1; /* a thread that was told to leave is still inside a callback */
    __atomic_store_n(&e->pass_tid, duet_ae_sys_tid(), __ATOMIC_RELEASE);

    int busy = 1;
    DuetAeU64 played = 0u;
    for (;;)
    {
        DuetAeU32 level = duet_ae_level();
        if (e->pending_len != 0u)
        {
            duet_ae_push();
            level = duet_ae_level();
        }
        played = duet_ae_update_played(level);
        if (e->pending_len != 0u || level + DUET_AE_BLOCK_FRAMES > DUET_AE_TARGET_FRAMES)
            break;
        for (DuetAeU32 i = 0u; i < DUET_AE_BLOCK_FRAMES * 2u; ++i)
            g_duet_ae_block[i] = 0;
        const DuetAeU32 made = duet_ae_client_mix(g_duet_ae_block, DUET_AE_BLOCK_FRAMES, e->mixed);
        if (made == 0u)
        {
            busy = level != 0u;
            break;
        }
        e->pending_at = 0u;
        e->pending_len = made;
        duet_ae_lock();
        e->mixed += made;
        duet_ae_unlock();
    }
    if (duet_ae_client_service(played))
        busy = 1;
    __atomic_fetch_add(&e->passes, 1u, __ATOMIC_ACQ_REL);
    __atomic_store_n(&e->in_pass, 0, __ATOMIC_RELEASE);
    return busy;
}

static DuetAeU32 DUET_AE_CALLBACK duet_ae_thread(void* arg)
{
    DuetAudioEngine* e = &g_duet_ae;
    const DuetAeU32 generation = (DuetAeU32)(DuetAePtr)arg;
    for (;;)
    {
        const DuetAeU32 seq = __atomic_load_n(&e->wake_seq, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->generation, __ATOMIC_ACQUIRE) != generation)
            return 0u;
        const int busy = duet_ae_pass();
        duet_ae_sys_wait(&e->wake_seq, seq, busy ? DUET_AE_PERIOD_MS : DUET_AE_IDLE_MS);
    }
}

/* There is something new to do: run the engine now instead of at its next tick. */
static void duet_ae_kick(void)
{
    __atomic_fetch_add(&g_duet_ae.wake_seq, 1u, __ATOMIC_ACQ_REL);
    duet_ae_sys_wake(&g_duet_ae.wake_seq);
}

/* 1 inside a callback the engine is making. */
static int duet_ae_on_engine_thread(void)
{
    return __atomic_load_n(&g_duet_ae.in_pass, __ATOMIC_ACQUIRE) != 0 &&
           __atomic_load_n(&g_duet_ae.pass_tid, __ATOMIC_ACQUIRE) == duet_ae_sys_tid();
}

/* Wait until the engine no longer uses what the caller has just taken off its
 * lists: the turn that may still have seen it is over. */
static inline void duet_ae_quiesce(void)
{
    if (duet_ae_on_engine_thread())
        return;
    const DuetAeU32 passes = __atomic_load_n(&g_duet_ae.passes, __ATOMIC_ACQUIRE);
    while (__atomic_load_n(&g_duet_ae.in_pass, __ATOMIC_ACQUIRE) != 0 &&
           __atomic_load_n(&g_duet_ae.passes, __ATOMIC_ACQUIRE) == passes)
        duet_ae_sys_sleep_ms(1u);
}

/* Every open stream / started client holds the engine once. The first one
 * starts the thread. Returns 0 when there is no thread to play anything. */
static int duet_ae_acquire(void)
{
    DuetAudioEngine* e = &g_duet_ae;
    int ok = 1;
    duet_ae_lock();
    if (e->users == 0u)
    {
        const DuetAeU32 generation = __atomic_add_fetch(&e->generation, 1u, __ATOMIC_ACQ_REL);
        e->thread = duet_ae_sys_thread_create(duet_ae_thread, (void*)(DuetAePtr)generation);
        ok = e->thread >= 0;
    }
    if (ok)
        ++e->users;
    duet_ae_unlock();
    return ok;
}

/* The last release ends the thread and waits for it, so the DLL can be
 * unloaded afterwards (inside a callback it cannot wait for itself: the thread
 * leaves on its own after that callback). */
static void duet_ae_release(void)
{
    DuetAudioEngine* e = &g_duet_ae;
    long long thread = -1;
    duet_ae_lock();
    if (--e->users == 0u)
    {
        thread = e->thread;
        e->thread = -1;
        __atomic_add_fetch(&e->generation, 1u, __ATOMIC_ACQ_REL);
    }
    duet_ae_unlock();
    if (thread < 0)
        return;
    duet_ae_kick();
    if (!duet_ae_on_engine_thread())
        duet_ae_sys_thread_join(thread);
    duet_ae_sys_close(thread);
}

#endif /* DUETOS_COMMON_DUET_AUDIO_ENGINE_H */
