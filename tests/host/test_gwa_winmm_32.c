/* g-win-audio: the PE32 winmm. waveOutGetNumDevs claimed one device when the
 * machine has none and waveOutOpen never asked; waveOutWrite lost everything
 * after 83 ms and nothing was ever signalled. The queue itself is the shared
 * duet_waveout.h that test_gwa_winmm covers; this checks the 32-bit exports. */
#include "w2a_c_check.h"

#include "duet_audio_fake_device.h"

/* Stand-ins for duet32_syscall.h. Its arguments are 32 bits wide, so sample
 * data cannot be followed here: writes through it only count frames. */
#define DUETOS_COMMON_DUET32_SYSCALL_H
static unsigned long long g_clock_ns; /* time since boot, 0: follow the fake device */
static unsigned g_slept_ticks;        /* S3 sleep, which only the tick counter includes */
static int g_suspend_in_clock;        /* stop the next thread inside its reading of the clock */
static unsigned g_yields;
static int duet_syscall0(int nr)
{
    if (nr == 18 && __atomic_exchange_n(&g_suspend_in_clock, 0, __ATOMIC_ACQ_REL) == 1)
    {
        __atomic_store_n(&g_suspend_in_clock, 2, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_suspend_in_clock, __ATOMIC_ACQUIRE) != 3)
            sched_yield();
        __atomic_store_n(&g_suspend_in_clock, 0, __ATOMIC_RELEASE);
    }
    if (nr == 3 /* SYS_YIELD */)
    {
        /* Waiting for the suspended thread would never end: let it go, and tell. */
        if (__atomic_add_fetch(&g_yields, 1u, __ATOMIC_ACQ_REL) == 100000u)
            __atomic_store_n(&g_suspend_in_clock, 3, __ATOMIC_RELEASE);
        sched_yield();
        return 0;
    }
    const unsigned long long clock_ns = __atomic_load_n(&g_clock_ns, __ATOMIC_ACQUIRE);
    if (clock_ns != 0 && nr == 18 /* SYS_NOW_NS; a PE32 sees the low half */)
        return (int)(unsigned)clock_ns;
    if (clock_ns != 0 && nr == 13 /* SYS_PERF_COUNTER */)
        return (int)((unsigned)(clock_ns / 10000000u) + g_slept_ticks);
    return (int)(g_fad.now_ms / 10u);
}
static int duet_syscall1(int nr, unsigned a1)
{
    return nr == 198 ? (int)fad_info(a1) : -1;
}
static int duet_syscall2(int nr, unsigned a1, unsigned a2)
{
    static const char zeros[FAD_RING * 4u];
    (void)a1;
    return nr == 210 ? (int)fad_write(zeros, a2) : -1;
}

#define __stdcall
#define __declspec(x)
#include "../../userland/libs/winmm_32/winmm_32.c"
#undef __declspec

static void* read_clock(void* arg)
{
    *(unsigned*)arg = timeGetTime();
    return NULL;
}

/* A thread that is suspended or ended while it reads the clock holds nobody up. */
static void check_suspended_reader(void)
{
    g_clock_ns = 700000000000ull;
    g_yields = 0;
    const unsigned first = timeGetTime();
    unsigned seen = 0;
    pthread_t reader;
    g_suspend_in_clock = 1;
    pthread_create(&reader, NULL, read_clock, &seen);
    while (__atomic_load_n(&g_suspend_in_clock, __ATOMIC_ACQUIRE) != 2)
        sched_yield();
    for (unsigned i = 1; i <= 7000u; ++i)
    {
        g_clock_ns += 1000000u;
        const unsigned now = timeGetTime();
        W2A_EXPECT(now == first + i);
        if (now != first + i)
            break;
    }
    W2A_EXPECT(g_yields < 100000u);
    __atomic_store_n(&g_suspend_in_clock, 3, __ATOMIC_RELEASE);
    pthread_join(reader, NULL);
    W2A_EXPECT(seen == timeGetTime()); /* resumed 7 s later: the time is that of now */
    g_clock_ns = 0;
}

static unsigned g_reader_errors;
static void* read_often(void* arg)
{
    unsigned last = 0;
    for (unsigned i = 0; i < 20000u; ++i)
    {
        const unsigned now = timeGetTime();
        if (now < last)
            __atomic_add_fetch(&g_reader_errors, 1u, __ATOMIC_RELAXED);
        last = now;
        if (arg)
            __atomic_add_fetch(&g_clock_ns, 1300000ull, __ATOMIC_ACQ_REL);
    }
    return NULL;
}

/* No thread sees time go back, over several turns of the low half. */
static void check_readers(void)
{
    g_clock_ns = 800000000000ull;
    pthread_t t[4];
    for (unsigned i = 0; i < 4u; ++i)
        pthread_create(&t[i], NULL, read_often, i == 0 ? &t : NULL);
    for (unsigned i = 0; i < 4u; ++i)
        pthread_join(t[i], NULL);
    W2A_EXPECT(g_reader_errors == 0u);
    W2A_EXPECT(timeGetTime() == (unsigned)(g_clock_ns / 1000000u));
    g_clock_ns = 0;
}

/* timeGetTime moves in 1 ms steps, on the same time as the tick counter. */
static void check_clock(void)
{
    g_clock_ns = 900000000000ull; /* after 74 s without a reading */
    unsigned last = timeGetTime();
    W2A_EXPECT(last == 900000u);
    int even = 1;
    for (unsigned i = 0; i < 9000u; ++i) /* past two turns of the low half */
    {
        g_clock_ns += 1000000u;
        const unsigned now = timeGetTime();
        even = even && now == last + 1u;
        last = now;
    }
    W2A_EXPECT(even);
    g_clock_ns += 400000u; /* less than a millisecond is kept, not lost */
    W2A_EXPECT(timeGetTime() == last);
    g_clock_ns += 600000u;
    W2A_EXPECT(timeGetTime() == last + 1u);
    /* A gap that the low half cannot measure, and time asleep. */
    g_clock_ns += 60000000000ull;
    unsigned now = timeGetTime();
    W2A_EXPECT(now - (last + 1u) >= 59990u && now - (last + 1u) <= 60000u);
    g_slept_ticks = 360000u; /* an hour */
    last = now;
    now = timeGetTime();
    W2A_EXPECT(now - last >= 3600000u - 10u && now - last <= 3600000u + 10u);
    /* The counter of milliseconds itself goes round after 49.7 days. */
    for (unsigned i = 1; i <= 4u; ++i)
    {
        g_slept_ticks = i * 100000000u;
        (void)timeGetTime();
    }
    g_slept_ticks = 0xFFFFFFFFu / 10u - 1400u - (unsigned)(g_clock_ns / 10000000u);
    last = timeGetTime();
    W2A_EXPECT(last > 0xFFFF0000u);
    for (unsigned i = 0; i < 100000u; ++i)
    {
        g_clock_ns += 1000000u;
        now = timeGetTime();
        if (now - last > 11u)
            break;
        last = now;
    }
    W2A_EXPECT(now == last && now < 0x80000000u);
    g_clock_ns = 0;
}

int main(void)
{
    check_suspended_reader();
    check_readers();
    check_clock();
    static short pcm[48000 * 2];
    for (unsigned i = 0; i < 48000; ++i)
        pcm[i * 2] = pcm[i * 2 + 1] = (short)i;
    static const unsigned char fmt[18] = {1, 0, 2, 0, 0x80, 0xBB, 0, 0, 0, 0xEE, 2, 0, 4, 0, 16, 0, 0, 0};

    HWAVEOUT h = (HWAVEOUT)1;
    g_fad.no_device = 1;
    W2A_EXPECT(waveOutGetNumDevs() == 0u);
    W2A_EXPECT(waveOutOpen(&h, 0xFFFFFFFFu, fmt, 0, 0, 0) == 6u && h == NULL);
    g_fad.no_device = 0;
    W2A_EXPECT(waveOutGetNumDevs() == 1u);

    WAVEHDR32 hdr; /* the DLL's own type: WAVEHDR with short field names */
    memset(&hdr, 0, sizeof(hdr));
    hdr.data = (char*)pcm;
    hdr.length = sizeof(pcm);
    W2A_EXPECT(waveOutOpen(&h, 0xFFFFFFFFu, fmt, 0x304, 0, 0x50000u /* CALLBACK_EVENT */) == 0u);
    fad_forget();
    W2A_EXPECT(waveOutPrepareHeader(h, &hdr, sizeof(hdr)) == 0u);
    W2A_EXPECT(waveOutWrite(h, &hdr, sizeof(hdr)) == 0u);
    W2A_EXPECT((hdr.flags & 1u) == 0u);
    fad_advance(400);
    W2A_EXPECT(waveOutPause(h) == 0u);
    fad_advance(100);
    const unsigned at_pause = g_fad.rec_frames;
    fad_advance(400);
    W2A_EXPECT(g_fad.rec_frames == at_pause && at_pause < 48000u);
    W2A_EXPECT(waveOutRestart(h) == 0u);
    fad_advance(550);
    W2A_EXPECT((hdr.flags & 1u) == 0u);
    fad_advance(150);
    W2A_EXPECT((hdr.flags & 1u) != 0u);
    W2A_EXPECT(g_fad.events == 1u && g_fad.event_h[0] == 0x304u);
    printf("%u of 48000 frames arrived\n", g_fad.rec_frames);
    W2A_EXPECT(g_fad.rec_frames == 48000u && g_fad.rec && memcmp(g_fad.rec, pcm, sizeof(pcm)) == 0);
    MMTIME32 t;
    memset(&t, 0, sizeof(t));
    t.wType = 1u; /* TIME_MS */
    W2A_EXPECT(waveOutGetPosition(h, &t, sizeof(t)) == 0u && t.cb == 1000u);
    W2A_EXPECT(waveOutClose(h) == 0u);
    W2A_EXPECT(fad_threads_alive() == 0);
    return w2a_finish("gwa_winmm_32");
}
