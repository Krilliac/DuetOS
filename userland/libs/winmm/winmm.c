/*
 * userland/libs/winmm/winmm.c — multimedia timer + sound stubs.
 * timeGetTime returns ms since boot; timeSetEvent runs callbacks
 * from a service thread that sleeps until the next one is due;
 * waveOut* plays
 * through common/duet_waveout.h; waveIn* reads the kernel's capture
 * ring; PlaySound and MCI do nothing.
 */

#include "../common/duet_ms_clock.h"
#include "../common/duet_waveout.h"

typedef unsigned int UINT;
typedef unsigned int MMRESULT;
typedef unsigned int DWORD;
typedef unsigned long long ULONGLONG;
typedef unsigned long long DWORD_PTR;
typedef unsigned long SIZE_T;
typedef unsigned short wchar_t16;
typedef int BOOL;
typedef void* HANDLE;

#define MMSYSERR_NOERROR 0U
#define MMSYSERR_INVALPARAM 11U /* MMSYSERR_BASE + 11 */
#define TIME_PERIODIC 0x0001U

typedef DWORD (*WINMM_THREAD_FN)(void*);

/* Host tests (tests/host/test_w3eg4_winmm.c) supply these. */
#ifndef DUETOS_WINMM_HOST_TEST
static long long winmm_syscall0(long long nr)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr) : "memory");
    return rv;
}

static unsigned winmm_ticks(void)
{
    return (unsigned)winmm_syscall0(13 /* SYS_PERF_COUNTER */);
}
static unsigned winmm_now_ns(void)
{
    return (unsigned)winmm_syscall0(18 /* SYS_NOW_NS */);
}

/* Milliseconds since boot, for timeGetTime and the timers. */
static ULONGLONG winmm_now_ms(void)
{
    static ULONGLONG point;
    /* The clock counts in 32 bits; the ticks, never far from it, have the rest. */
    const ULONGLONG tick_ms = (ULONGLONG)winmm_syscall0(13 /* SYS_PERF_COUNTER */) * 10u;
    const unsigned ms = duet_ms_clock_read(&point, winmm_ticks, winmm_now_ns);
    return tick_ms + (ULONGLONG)(long long)(int)(ms - (unsigned)tick_ms);
}

/* The build pipeline links each stub DLL standalone (no
 * kernel32.dll import library), so reach the kernel directly via
 * the same int-0x80 surface kernel32 uses internally:
 *   SYS_THREAD_CREATE = 45 (rdi = start VA, rsi = arg, rdx = stack_size)
 *   SYS_SLEEP_MS      = 19 (rdi = ms)
 *   SYS_EVENT_SET     = 31 (rdi = event handle)
 *   SYS_EVENT_RESET   = 32 (rdi = event handle) */
static long long winmm_thread_create(WINMM_THREAD_FN fn, void* arg)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)45) /* SYS_THREAD_CREATE */, "D"((long long)fn), "S"((long long)arg),
                       "d"((long long)0)
                     : "memory");
    return rv;
}
static void winmm_sleep_ms(DWORD ms)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)19) /* SYS_SLEEP_MS */, "D"((long long)ms) : "memory");
    (void)rv;
}
/* Sleep until winmm_wake(addr), *addr != expected, or `ms` have passed. */
static void winmm_wait(UINT* addr, UINT expected, DWORD ms)
{
    duet_ae_sys_wait(addr, expected, ms);
}
static void winmm_wake(UINT* addr)
{
    duet_ae_sys_wake(addr);
}
static void winmm_event_set(void* handle)
{
    if (handle == (void*)0)
        return;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)31) /* SYS_EVENT_SET */, "D"((long long)handle)
                     : "memory");
    (void)rv;
}
static void winmm_event_reset(void* handle)
{
    if (handle == (void*)0)
        return;
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)32) /* SYS_EVENT_RESET */, "D"((long long)handle)
                     : "memory");
    (void)rv;
}
/* SYS_GETPID = 1: the scheduler task id, i.e. the Win32 thread id. */
static DWORD winmm_current_tid(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)1) /* SYS_GETPID */ : "memory");
    return (DWORD)rv;
}
#endif /* !DUETOS_WINMM_HOST_TEST */

/* In 1 ms steps, whatever timeBeginPeriod was given. */
__declspec(dllexport) DWORD timeGetTime(void)
{
    return (DWORD)winmm_now_ms();
}

__declspec(dllexport) MMRESULT timeBeginPeriod(UINT period)
{
    (void)period;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT timeEndPeriod(UINT period)
{
    (void)period;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT timeGetDevCaps(void* caps, UINT size)
{
    (void)size;
    if (caps)
    {
        UINT* c = (UINT*)caps;
        c[0] = 1;       /* wPeriodMin = 1 ms */
        c[1] = 1000000; /* wPeriodMax */
    }
    return MMSYSERR_NOERROR;
}

/* timeSetEvent v0. A service thread sleeps until the next timer is
 * due (for good while none is armed), fires what has come due and
 * re-arms periodic timers from their due time, so they keep their
 * rate; periods that were missed are skipped. Single-shot timers self-deactivate on fire. timeKillEvent
 * deactivates a slot by id.
 *
 * Callback shapes honoured (low nibble of `flags`):
 *   TIME_CALLBACK_FUNCTION  (0x00) — call `cb` as TIMECALLBACK.
 *   TIME_CALLBACK_EVENT_SET (0x10) — treat `cb` as HANDLE,
 *                                    SetEvent it (signaled).
 *   TIME_CALLBACK_EVENT_PULSE (0x20) — treat `cb` as HANDLE,
 *                                    SetEvent then ResetEvent (a
 *                                    close-enough PulseEvent — wakes
 *                                    any waiter that was already in
 *                                    the wait, then drops the
 *                                    signal). Real Win32 PulseEvent
 *                                    is deprecated and famously
 *                                    racy; the SetEvent+ResetEvent
 *                                    pair is the documented
 *                                    workaround.
 *
 * Out of scope:
 *   - Sub-10 ms resolution (a sleep ends on a kernel tick).
 */
typedef void(__stdcall* TIMECALLBACK)(UINT uTimerID, UINT uMsg, DWORD_PTR dwUser, DWORD_PTR dw1, DWORD_PTR dw2);

#define TIME_CALLBACK_FUNCTION 0x0000U
#define TIME_CALLBACK_EVENT_SET 0x0010U
#define TIME_CALLBACK_EVENT_PULSE 0x0020U
#define TIME_CALLBACK_TYPE_MASK 0x0030U
#define TIME_KILL_SYNCHRONOUS 0x0100U

typedef struct
{
    TIMECALLBACK callback;
    DWORD_PTR user;
    UINT delay_ms;
    UINT flags;
    ULONGLONG due_ms;
    int active;    /* armed: the service thread may fire it */
    int in_flight; /* the service thread is inside its callback right now */
    UINT generation;
} WINMM_MMTIMER_SLOT;

/* Timer ids carry the slot and a per-slot generation (id = gen * 16 +
 * slot + 1), so a killed id that is reused for a new timer is refused by
 * timeKillEvent instead of killing the newcomer.
 *
 * Locking: g_mmtimer_lock (a test-and-set spinlock, never held across a
 * callback or a syscall) guards every slot field. The service thread copies
 * a due slot under the lock, marks it in_flight, drops the lock, fires, and
 * re-takes it to rearm. A slot is never handed to a new timer while
 * in_flight, so TIME_KILL_SYNCHRONOUS can wait on that one flag. */
#define WINMM_MMTIMER_MAX 16
#define WINMM_MMTIMER_GEN_MASK 0x07FFFFFFU /* keeps every id below 2^31 and non-zero */
static WINMM_MMTIMER_SLOT g_mmtimers[WINMM_MMTIMER_MAX];
static int g_mmtimer_lock = 0;
/* 0 = no service thread, 1 = being created, 2 = running. */
static int g_mmtimer_thread_state = 0;
static DWORD g_mmtimer_service_tid = 0;
static UINT g_mmtimer_armed_seq = 0; /* moves with every timeSetEvent; the service thread waits on it */

static void winmm_mmtimer_lock(void)
{
    while (__atomic_exchange_n(&g_mmtimer_lock, 1, __ATOMIC_ACQUIRE) != 0)
    {
        while (__atomic_load_n(&g_mmtimer_lock, __ATOMIC_RELAXED) != 0)
        {
        }
    }
}
static void winmm_mmtimer_unlock(void)
{
    __atomic_store_n(&g_mmtimer_lock, 0, __ATOMIC_RELEASE);
}

static UINT winmm_mmtimer_id(int slot, UINT gen)
{
    return (gen & WINMM_MMTIMER_GEN_MASK) * WINMM_MMTIMER_MAX + (UINT)slot + 1U;
}

/* One sweep of the table: fire every armed timer whose due time has come.
 * The callback runs on the service thread with no lock held (Win32: timer
 * callbacks run on a system thread, so callers must not assume the calling
 * thread's locale / TLS), and may call timeKillEvent / timeSetEvent. */
static void winmm_mmtimer_service_pass(ULONGLONG now)
{
    for (int i = 0; i < WINMM_MMTIMER_MAX; ++i)
    {
        winmm_mmtimer_lock();
        WINMM_MMTIMER_SLOT* t = &g_mmtimers[i];
        if (!t->active || now < t->due_ms)
        {
            winmm_mmtimer_unlock();
            continue;
        }
        const TIMECALLBACK cb = t->callback;
        const DWORD_PTR user = t->user;
        const UINT flags = t->flags;
        const UINT gen = t->generation;
        if ((flags & TIME_PERIODIC) == 0)
            t->active = 0; /* one-shot: consumed by this firing */
        __atomic_store_n(&t->in_flight, 1, __ATOMIC_RELEASE);
        winmm_mmtimer_unlock();

        const UINT callback_type = flags & TIME_CALLBACK_TYPE_MASK;
        if (callback_type == TIME_CALLBACK_EVENT_SET)
        {
            winmm_event_set((void*)cb);
        }
        else if (callback_type == TIME_CALLBACK_EVENT_PULSE)
        {
            /* Pulse = Set then Reset: wakes waiters already blocked and
             * drops the signal before new waiters can latch onto it. */
            winmm_event_set((void*)cb);
            winmm_event_reset((void*)cb);
        }
        else if (cb)
        {
            cb(winmm_mmtimer_id(i, gen), 0 /*MM_TIMER*/, user, 0, 0);
        }

        winmm_mmtimer_lock();
        /* Rearm only if the callback did not kill (or replace) the timer. */
        if ((flags & TIME_PERIODIC) != 0 && t->active && t->generation == gen)
        {
            t->due_ms += t->delay_ms;
            if (t->due_ms <= now)
                t->due_ms += ((now - t->due_ms) / t->delay_ms + 1U) * t->delay_ms;
        }
        __atomic_store_n(&t->in_flight, 0, __ATOMIC_RELEASE);
        winmm_mmtimer_unlock();
    }
}

#define WINMM_WAIT_FOREVER 0xFFFFFFFFU

/* How long nothing is due. */
static DWORD winmm_mmtimer_idle_ms(void)
{
    ULONGLONG next = ~0ULL;
    winmm_mmtimer_lock();
    for (int i = 0; i < WINMM_MMTIMER_MAX; ++i)
    {
        if (g_mmtimers[i].active && g_mmtimers[i].due_ms < next)
            next = g_mmtimers[i].due_ms;
    }
    winmm_mmtimer_unlock();
    if (next == ~0ULL)
        return WINMM_WAIT_FOREVER;
    const ULONGLONG now = winmm_now_ms();
    if (next <= now)
        return 0;
    return next - now < WINMM_WAIT_FOREVER ? (DWORD)(next - now) : WINMM_WAIT_FOREVER - 1U;
}

static DWORD winmm_mmtimer_service_thread(void* arg)
{
    (void)arg;
    __atomic_store_n(&g_mmtimer_service_tid, winmm_current_tid(), __ATOMIC_RELEASE);
    for (;;)
    {
        /* Read first: a timer armed from here on ends the wait at once. */
        const UINT seq = __atomic_load_n(&g_mmtimer_armed_seq, __ATOMIC_ACQUIRE);
        winmm_mmtimer_service_pass(winmm_now_ms());
        const DWORD idle_ms = winmm_mmtimer_idle_ms();
        if (idle_ms != 0)
            winmm_wait(&g_mmtimer_armed_seq, seq, idle_ms);
    }
    return 0;
}

/* Start the service thread once. Returns 1 when it is running. The state
 * only reaches 2 after SYS_THREAD_CREATE succeeded; a failed create drops
 * it back to 0 so the next timeSetEvent retries instead of arming timers
 * that nothing will ever fire. Concurrent first callers wait for the one
 * doing the create. */
static int winmm_ensure_mmtimer_service(void)
{
    for (;;)
    {
        int state = __atomic_load_n(&g_mmtimer_thread_state, __ATOMIC_ACQUIRE);
        if (state == 2)
            return 1;
        if (state == 1)
        {
            winmm_sleep_ms(1);
            continue;
        }
        int expected = 0;
        if (!__atomic_compare_exchange_n(&g_mmtimer_thread_state, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        const long long rv = winmm_thread_create(winmm_mmtimer_service_thread, (void*)0);
        __atomic_store_n(&g_mmtimer_thread_state, rv < 0 ? 0 : 2, __ATOMIC_RELEASE);
        return rv < 0 ? 0 : 1;
    }
}

__declspec(dllexport) UINT timeSetEvent(UINT delay, UINT resolution, void* cb, unsigned long long user, UINT flags)
{
    (void)resolution; /* Always the finest there is: a kernel tick. */
    if (delay == 0 || cb == (void*)0)
        return 0;
    if (!winmm_ensure_mmtimer_service())
        return 0; /* No thread to fire it: fail instead of a dead timer. */
    const ULONGLONG now = winmm_now_ms();
    winmm_mmtimer_lock();
    int slot = -1;
    for (int i = 0; i < WINMM_MMTIMER_MAX; ++i)
    {
        if (!g_mmtimers[i].active && !__atomic_load_n(&g_mmtimers[i].in_flight, __ATOMIC_ACQUIRE))
        {
            slot = i;
            break;
        }
    }
    if (slot < 0)
    {
        winmm_mmtimer_unlock();
        return 0; /* Out of slots. */
    }
    WINMM_MMTIMER_SLOT* t = &g_mmtimers[slot];
    t->generation = (t->generation + 1U) & WINMM_MMTIMER_GEN_MASK;
    t->callback = (TIMECALLBACK)cb;
    t->user = (DWORD_PTR)user;
    t->delay_ms = delay;
    t->flags = flags;
    t->due_ms = now + delay;
    t->active = 1;
    const UINT id = winmm_mmtimer_id(slot, t->generation);
    winmm_mmtimer_unlock();
    (void)__atomic_add_fetch(&g_mmtimer_armed_seq, 1U, __ATOMIC_RELEASE);
    winmm_wake(&g_mmtimer_armed_seq);
    return id;
}

/* timeKillEvent: disarm the timer. With TIME_KILL_SYNCHRONOUS (given to
 * timeSetEvent) it also waits for a callback already running on the
 * service thread, so the caller may free the callback's context as soon as
 * this returns. A callback killing its own timer does not wait (it would
 * wait on itself). */
__declspec(dllexport) MMRESULT timeKillEvent(UINT id)
{
    if (id == 0)
        return MMSYSERR_INVALPARAM;
    const int slot = (int)((id - 1U) % WINMM_MMTIMER_MAX);
    const UINT gen = ((id - 1U) / WINMM_MMTIMER_MAX) & WINMM_MMTIMER_GEN_MASK;
    winmm_mmtimer_lock();
    WINMM_MMTIMER_SLOT* t = &g_mmtimers[slot];
    /* A one-shot timer is disarmed by its own firing, but while that
     * callback is still running the id stays killable so a synchronous
     * kill can wait it out before the caller frees the context. */
    if (t->generation != gen || (!t->active && !__atomic_load_n(&t->in_flight, __ATOMIC_ACQUIRE)))
    {
        winmm_mmtimer_unlock();
        return MMSYSERR_INVALPARAM;
    }
    t->active = 0;
    const int wait = (t->flags & TIME_KILL_SYNCHRONOUS) != 0 &&
                     winmm_current_tid() != __atomic_load_n(&g_mmtimer_service_tid, __ATOMIC_ACQUIRE);
    winmm_mmtimer_unlock();
    if (wait)
    {
        while (__atomic_load_n(&t->in_flight, __ATOMIC_ACQUIRE))
            winmm_sleep_ms(1);
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) int PlaySoundW(const wchar_t16* name, HANDLE hmod, DWORD flags)
{
    (void)name;
    (void)hmod;
    (void)flags;
    return 0; /* No audio; pretend no-sound. */
}

__declspec(dllexport) MMRESULT mciSendStringW(const wchar_t16* cmd, wchar_t16* ret, UINT ret_len, HANDLE cb)
{
    (void)cmd;
    (void)cb;
    if (ret && ret_len > 0)
        ret[0] = 0;
    return 0x110; /* MCIERR_UNSUPPORTED_FUNCTION */
}

/* PlaySoundA — narrow alias of PlaySoundW (shares the no-audio
 * v0 semantic). */
__declspec(dllexport) int PlaySoundA(const char* name, HANDLE hmod, DWORD flags)
{
    (void)name;
    (void)hmod;
    (void)flags;
    return 0;
}

__declspec(dllexport) MMRESULT mciSendStringA(const char* cmd, char* ret, UINT ret_len, HANDLE cb)
{
    (void)cmd;
    (void)cb;
    if (ret && ret_len > 0)
        ret[0] = 0;
    return 0x110;
}

#define WHDR_DONE 0x00000001u
#define WHDR_PREPARED 0x00000002u

#define MM_AUDIO_HDA_CAPTURE_HANDLE_SENTINEL ((HANDLE)0xA1A0002ULL)

static UINT g_wavein_fmt = DUET_AUDIO_FMT_S16;
static UINT g_wavein_ch = 2u;
static int g_wavein_open = 0;
static int g_wavein_started = 0;

#ifndef DUETOS_WINMM_HOST_TEST
static long long winmm_audio_device_info(long long op)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)198), /* SYS_AUDIO_DEVICE_INFO */
                       "D"(op)
                     : "memory");
    return rv;
}

/* SYS_AUDIO_READ: read captured S16LE-stereo 48 kHz frames from the kernel
 * HDA capture ring. Returns frames read (0 if no capture device / empty). */
static long long winmm_audio_read(void* dst, unsigned long bytes)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)235), /* SYS_AUDIO_READ */
                       "D"(dst), "S"((long long)bytes)
                     : "memory");
    return rv;
}

#endif /* !DUETOS_WINMM_HOST_TEST */

/* waveOut*: queue, callbacks and position live in common/duet_waveout.h. */
__declspec(dllexport) UINT waveOutGetNumDevs(void)
{
    return duet_wo_device_count();
}

__declspec(dllexport) MMRESULT waveOutOpen(HANDLE* h, UINT id, const void* fmt, void* cb, unsigned long long user,
                                           DWORD flags)
{
    return duet_wo_open((DuetAePtr*)h, id, fmt, (DuetAePtr)cb, (DuetAePtr)user, flags);
}

__declspec(dllexport) MMRESULT waveOutClose(HANDLE h)
{
    return duet_wo_close((DuetAePtr)h);
}

__declspec(dllexport) MMRESULT waveOutPrepareHeader(HANDLE h, void* hdr, UINT cb)
{
    return duet_wo_prepare((DuetAePtr)h, (DuetWaveHdr*)hdr, cb);
}

__declspec(dllexport) MMRESULT waveOutUnprepareHeader(HANDLE h, void* hdr, UINT cb)
{
    return duet_wo_unprepare((DuetAePtr)h, (DuetWaveHdr*)hdr, cb);
}

__declspec(dllexport) MMRESULT waveOutWrite(HANDLE h, void* hdr, UINT cb)
{
    return duet_wo_write((DuetAePtr)h, (DuetWaveHdr*)hdr, cb);
}

__declspec(dllexport) MMRESULT waveOutReset(HANDLE h)
{
    return duet_wo_reset((DuetAePtr)h);
}

__declspec(dllexport) MMRESULT waveOutPause(HANDLE h)
{
    return duet_wo_pause((DuetAePtr)h, 1);
}

__declspec(dllexport) MMRESULT waveOutRestart(HANDLE h)
{
    return duet_wo_pause((DuetAePtr)h, 0);
}

/* One volume for the device, whichever handle or device id is given. */
__declspec(dllexport) MMRESULT waveOutSetVolume(HANDLE h, DWORD vol)
{
    (void)h;
    __atomic_store_n(&g_duet_wo_volume, vol, __ATOMIC_RELAXED);
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveOutGetVolume(HANDLE h, DWORD* vol)
{
    (void)h;
    if (vol)
        *vol = __atomic_load_n(&g_duet_wo_volume, __ATOMIC_RELAXED);
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveOutGetDevCapsA(unsigned long long uDeviceID, void* pwoc, UINT cbwoc)
{
    (void)uDeviceID;
    if (!pwoc || cbwoc == 0u)
        return 0x6; /* MMSYSERR_NODRIVER */
    unsigned char* b = (unsigned char*)pwoc;
    for (UINT i = 0; i < cbwoc; ++i)
        b[i] = 0;
    if (cbwoc >= 52u)
    {
        static const char kName[] = "DuetOS Audio";
        for (int i = 0; kName[i]; ++i)
            b[8 + i] = (unsigned char)kName[i];
        *(unsigned short*)(b + 44) = 2u; /* wChannels = stereo */
        *(DWORD*)(b + 48) = 0x0004u;     /* WAVECAPS_VOLUME */
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveOutGetDevCapsW(unsigned long long uDeviceID, void* pwoc, UINT cbwoc)
{
    (void)uDeviceID;
    if (!pwoc || cbwoc == 0u)
        return 0x6;
    unsigned char* b = (unsigned char*)pwoc;
    for (UINT i = 0; i < cbwoc; ++i)
        b[i] = 0;
    if (cbwoc >= 84u)
    {
        static const char kName[] = "DuetOS Audio";
        unsigned short* w = (unsigned short*)(b + 8);
        for (int i = 0; kName[i]; ++i)
            w[i] = (unsigned short)(unsigned char)kName[i];
        *(unsigned short*)(b + 76) = 2u; /* wChannels = stereo */
        *(DWORD*)(b + 80) = 0x0004u;     /* WAVECAPS_VOLUME */
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveOutGetPosition(HANDLE hwo, void* pmmt, UINT cbmmt)
{
    return duet_wo_position((DuetAePtr)hwo, (DuetAeU32*)pmmt, cbmmt);
}

/* waveIn* — backed by HDA capture stream (SYS_AUDIO_DEVICE_INFO(4..7) +
 * SYS_AUDIO_READ = 235); fail-closed MMSYSERR_NODRIVER when no capture device. */
__declspec(dllexport) UINT waveInGetNumDevs(void)
{
    long long n = winmm_audio_device_info(4);
    if (n <= 0)
        return 0u;
    return (UINT)n;
}

__declspec(dllexport) MMRESULT waveInGetDevCapsA(unsigned long long uDeviceID, void* pwic, UINT cbwic)
{
    UINT devs = waveInGetNumDevs();
    if (devs == 0u || (uDeviceID != 0xFFFFFFFFULL && uDeviceID >= (unsigned long long)devs))
        return 0x2; /* MMSYSERR_BADDEVICEID */
    if (!pwic || cbwic == 0u)
        return 0xB; /* MMSYSERR_INVALPARAM */
    unsigned char* b = (unsigned char*)pwic;
    for (UINT i = 0u; i < cbwic; ++i)
        b[i] = 0u;
    if (cbwic >= 48u)
    {
        static const char kName[] = "DuetOS Audio Capture";
        for (int i = 0; kName[i]; ++i)
            b[8 + i] = (unsigned char)kName[i];
        *(unsigned short*)(b + 44) = 2u; /* wChannels = stereo */
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInGetDevCapsW(unsigned long long uDeviceID, void* pwic, UINT cbwic)
{
    UINT devs = waveInGetNumDevs();
    if (devs == 0u || (uDeviceID != 0xFFFFFFFFULL && uDeviceID >= (unsigned long long)devs))
        return 0x2; /* MMSYSERR_BADDEVICEID */
    if (!pwic || cbwic == 0u)
        return 0xB; /* MMSYSERR_INVALPARAM */
    unsigned char* b = (unsigned char*)pwic;
    for (UINT i = 0u; i < cbwic; ++i)
        b[i] = 0u;
    if (cbwic >= 80u)
    {
        static const char kName[] = "DuetOS Audio Capture";
        unsigned short* w = (unsigned short*)(b + 8);
        for (int i = 0; kName[i]; ++i)
            w[i] = (unsigned short)(unsigned char)kName[i];
        *(unsigned short*)(b + 76) = 2u; /* wChannels = stereo */
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInOpen(HANDLE* phwi, UINT uDeviceID, const void* pwfx, unsigned long long dwCallback,
                                          unsigned long long dwInstance, DWORD fdwOpen)
{
    (void)uDeviceID;
    (void)dwCallback;
    (void)dwInstance;
    if (winmm_audio_device_info(4) <= 0)
    {
        if (phwi)
            *phwi = (HANDLE)0;
        return 0x6; /* MMSYSERR_NODRIVER */
    }
    if (duet_audio_parse_waveformat(pwfx, 0, 0, 0, 0, 0) == DUET_AUDIO_PARSE_UNSUPPORTED)
        return 32; /* WAVERR_BADFORMAT */
    if (fdwOpen & 0x0001u /* WAVE_FORMAT_QUERY */)
        return MMSYSERR_NOERROR;
    UINT rate = 48000u;
    UINT bits = 16u;
    duet_audio_parse_waveformat(pwfx, &g_wavein_fmt, &g_wavein_ch, &rate, &bits, (UINT*)0);
    g_wavein_open = 1;
    g_wavein_started = 0;
    if (phwi)
        *phwi = MM_AUDIO_HDA_CAPTURE_HANDLE_SENTINEL;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInClose(HANDLE hwi)
{
    (void)hwi;
    g_wavein_open = 0;
    g_wavein_started = 0;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInPrepareHeader(HANDLE hwi, void* pwh, UINT cbwh)
{
    (void)hwi;
    (void)cbwh;
    if (pwh != (void*)0)
    {
        unsigned char* p = (unsigned char*)pwh;
        DWORD f;
        __builtin_memcpy(&f, p + 24, sizeof(f));
        f |= WHDR_PREPARED;
        __builtin_memcpy(p + 24, &f, sizeof(f));
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInUnprepareHeader(HANDLE hwi, void* pwh, UINT cbwh)
{
    (void)hwi;
    (void)cbwh;
    if (pwh != (void*)0)
    {
        unsigned char* p = (unsigned char*)pwh;
        DWORD f;
        __builtin_memcpy(&f, p + 24, sizeof(f));
        f &= ~WHDR_PREPARED;
        __builtin_memcpy(p + 24, &f, sizeof(f));
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInAddBuffer(HANDLE hwi, void* pwh, UINT cbwh)
{
    (void)cbwh;
    if (hwi != MM_AUDIO_HDA_CAPTURE_HANDLE_SENTINEL || !g_wavein_open || winmm_audio_device_info(4) <= 0)
        return 0x6; /* MMSYSERR_NODRIVER */
    if (pwh != (void*)0)
    {
        unsigned char* p = (unsigned char*)pwh;
        unsigned char* lp_data;
        DWORD buf_len;
        DWORD f;
        __builtin_memcpy(&lp_data, p + 0, sizeof(lp_data));
        __builtin_memcpy(&buf_len, p + 8, sizeof(buf_len));
        DWORD recorded = 0u;
        if (lp_data != (unsigned char*)0 && buf_len >= 4u)
        {
            if (g_wavein_fmt == DUET_AUDIO_FMT_S16 && g_wavein_ch == 2u)
            {
                long long got_frames = winmm_audio_read(lp_data, (unsigned long)buf_len);
                if (got_frames > 0)
                    recorded = (DWORD)got_frames * 4u;
            }
            else
            {
                UINT ch = (g_wavein_ch >= 1u && g_wavein_ch <= DUET_AUDIO_MAX_CHANNELS) ? g_wavein_ch : 2u;
                UINT tight_align = ch * duet_audio_bytes_per_sample(g_wavein_fmt);
                UINT want = buf_len / tight_align;
                if (want > 256u)
                    want = 256u;
                if (want > 0u)
                {
                    short tmp[256u * 2u];
                    long long got_frames = winmm_audio_read(tmp, (unsigned long)(want * 4u));
                    if (got_frames > 0)
                    {
                        UINT n = (got_frames > (long long)want) ? want : (UINT)got_frames;
                        (void)duet_audio_convert_from_s16_stereo(tmp, n, lp_data, g_wavein_fmt, ch);
                        recorded = n * tight_align;
                    }
                }
            }
        }
        __builtin_memcpy(p + 12, &recorded, sizeof(recorded));
        __builtin_memcpy(&f, p + 24, sizeof(f));
        f |= WHDR_DONE;
        __builtin_memcpy(p + 24, &f, sizeof(f));
    }
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInStart(HANDLE hwi)
{
    if (hwi != MM_AUDIO_HDA_CAPTURE_HANDLE_SENTINEL || !g_wavein_open || winmm_audio_device_info(4) <= 0)
        return 0x6; /* MMSYSERR_NODRIVER */
    g_wavein_started = 1;
    return MMSYSERR_NOERROR;
}

__declspec(dllexport) MMRESULT waveInReset(HANDLE hwi)
{
    (void)hwi;
    g_wavein_started = 0;
    return MMSYSERR_NOERROR;
}
