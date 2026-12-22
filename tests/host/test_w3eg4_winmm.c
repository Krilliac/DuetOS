/* w3e-g4 winmm multimedia-timer fixes:
 *   E-U29: the service-thread "started" flag was set before
 *          SYS_THREAD_CREATE; a failed create left every later timer armed
 *          with nothing to fire it. timeSetEvent now fails (returns 0, no
 *          slot consumed) and the next call retries the create.
 *   E-B32: timeKillEvent only cleared `active`: a callback already running
 *          on the service thread kept going after it returned, even with
 *          TIME_KILL_SYNCHRONOUS, and a killed id reused for a new timer
 *          killed the newcomer. Ids now carry a slot generation, and a
 *          synchronous kill waits for the in-flight callback (unless the
 *          callback is killing its own timer).
 * Includes the shipping winmm.c with its syscall helpers replaced by mocks
 * (DUETOS_WINMM_HOST_TEST). Build with -DW3EG4_WINMM_RED to drop the part
 * that drives the post-fix service-pass helper (for the pre-fix RED run). */
#define _DEFAULT_SOURCE 1 /* usleep under -std=c11 */
#include "w2a_c_check.h"

#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

#define __stdcall
typedef unsigned int DWORD_MOCK;
typedef DWORD_MOCK (*MOCK_THREAD_FN)(void*);

static unsigned long long g_now_ms = 0;
static int g_thread_create_calls = 0;
static int g_thread_create_fail = 0;
static _Thread_local unsigned int g_tid = 0;
static unsigned int g_next_tid = 100;
static pthread_mutex_t g_tid_mu = PTHREAD_MUTEX_INITIALIZER;

static unsigned long long winmm_now_ms(void)
{
    return __atomic_load_n(&g_now_ms, __ATOMIC_ACQUIRE);
}
static long long winmm_thread_create(MOCK_THREAD_FN fn, void* arg)
{
    (void)fn; /* the service loop is driven by hand through the pass helper */
    (void)arg;
    ++g_thread_create_calls;
    return g_thread_create_fail ? -12 : 0x44;
}
static void winmm_sleep_ms(unsigned int ms)
{
    usleep(ms * 1000u);
}
static void winmm_event_set(void* h)
{
    (void)h;
}
static void winmm_event_reset(void* h)
{
    (void)h;
}
static unsigned int winmm_current_tid(void)
{
    if (g_tid == 0)
    {
        pthread_mutex_lock(&g_tid_mu);
        g_tid = ++g_next_tid;
        pthread_mutex_unlock(&g_tid_mu);
    }
    return g_tid;
}

static long long winmm_audio_device_info(long long op)
{
    (void)op;
    return 1; /* one output device */
}

#define DUETOS_WINMM_HOST_TEST 1
#define __declspec(x)
#include "../../userland/libs/winmm/winmm.c"
#undef __declspec

static int g_fired = 0;
static UINT g_fired_id = 0;
static void __stdcall count_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR a, DWORD_PTR b)
{
    (void)msg;
    (void)user;
    (void)a;
    (void)b;
    ++g_fired;
    g_fired_id = id;
}

static void check_thread_start_failure(void)
{
    g_thread_create_fail = 1;
    W2A_EXPECT(timeSetEvent(10, 1, (void*)count_cb, 0, TIME_PERIODIC) == 0);
    W2A_EXPECT(g_thread_create_calls == 1);
    for (int i = 0; i < WINMM_MMTIMER_MAX; ++i)
        W2A_EXPECT(!g_mmtimers[i].active);
    /* The next call retries the thread and succeeds. */
    g_thread_create_fail = 0;
    UINT id = timeSetEvent(10, 1, (void*)count_cb, 0, TIME_PERIODIC);
    W2A_EXPECT(id != 0);
    W2A_EXPECT(g_thread_create_calls == 2);
    /* Once running, no further creates. */
    UINT id2 = timeSetEvent(10, 1, (void*)count_cb, 0, 0);
    W2A_EXPECT(id2 != 0 && g_thread_create_calls == 2);
    W2A_EXPECT(timeKillEvent(id) == MMSYSERR_NOERROR);
    W2A_EXPECT(timeKillEvent(id2) == MMSYSERR_NOERROR);
}

static void check_id_reuse(void)
{
    UINT a = timeSetEvent(10, 1, (void*)count_cb, 0, TIME_PERIODIC);
    W2A_EXPECT(a != 0);
    W2A_EXPECT(timeKillEvent(a) == MMSYSERR_NOERROR);
    UINT b = timeSetEvent(10, 1, (void*)count_cb, 0, TIME_PERIODIC);
    W2A_EXPECT(b != 0 && b != a);
    /* A stale id must not kill the timer that reused its slot. */
    W2A_EXPECT(timeKillEvent(a) == MMSYSERR_INVALPARAM);
    W2A_EXPECT(timeKillEvent(0) == MMSYSERR_INVALPARAM);
    W2A_EXPECT(timeKillEvent(b) == MMSYSERR_NOERROR);
    W2A_EXPECT(timeKillEvent(b) == MMSYSERR_INVALPARAM);
}

#ifndef W3EG4_WINMM_RED
static volatile int g_entered = 0;
static volatile int g_release = 0;
static volatile int g_done = 0;
static volatile int g_kill_returned = 0;
static volatile int g_done_at_kill_return = 0;
static void __stdcall blocking_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR a, DWORD_PTR b)
{
    (void)id;
    (void)msg;
    (void)user;
    (void)a;
    (void)b;
    __atomic_store_n(&g_entered, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < 5000 && !__atomic_load_n(&g_release, __ATOMIC_ACQUIRE); ++i)
        usleep(1000);
    __atomic_store_n(&g_done, 1, __ATOMIC_RELEASE);
}
static void* service_thread(void* arg)
{
    (void)arg;
    winmm_mmtimer_service_pass(1000);
    return NULL;
}
static UINT g_kill_id = 0;
static void* kill_thread(void* arg)
{
    (void)arg;
    W2A_EXPECT(timeKillEvent(g_kill_id) == MMSYSERR_NOERROR);
    g_done_at_kill_return = __atomic_load_n(&g_done, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_kill_returned, 1, __ATOMIC_RELEASE);
    return NULL;
}

static UINT g_self_id = 0;
static MMRESULT g_self_kill_rc = 0xFFFF;
static void __stdcall self_kill_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR a, DWORD_PTR b)
{
    (void)msg;
    (void)user;
    (void)a;
    (void)b;
    g_self_id = id;
    g_self_kill_rc = timeKillEvent(id);
}

static void check_service_pass(void)
{
    /* Periodic rearm, and the callback sees the timer's id. */
    g_now_ms = 0;
    g_fired = 0;
    UINT p = timeSetEvent(10, 1, (void*)count_cb, 0, TIME_PERIODIC);
    winmm_mmtimer_service_pass(5);
    W2A_EXPECT(g_fired == 0);
    winmm_mmtimer_service_pass(10);
    W2A_EXPECT(g_fired == 1 && g_fired_id == p);
    winmm_mmtimer_service_pass(15);
    W2A_EXPECT(g_fired == 1);
    winmm_mmtimer_service_pass(20);
    W2A_EXPECT(g_fired == 2);
    W2A_EXPECT(timeKillEvent(p) == MMSYSERR_NOERROR);
    winmm_mmtimer_service_pass(100);
    W2A_EXPECT(g_fired == 2);

    /* TIME_KILL_SYNCHRONOUS waits for the in-flight callback. */
    g_kill_id = timeSetEvent(10, 1, (void*)blocking_cb, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    W2A_EXPECT(g_kill_id != 0);
    pthread_t svc, killer;
    pthread_create(&svc, NULL, service_thread, NULL);
    for (int i = 0; i < 5000 && !__atomic_load_n(&g_entered, __ATOMIC_ACQUIRE); ++i)
        usleep(1000);
    W2A_EXPECT(g_entered == 1);
    pthread_create(&killer, NULL, kill_thread, NULL);
    usleep(50 * 1000);
    W2A_EXPECT(__atomic_load_n(&g_kill_returned, __ATOMIC_ACQUIRE) == 0); /* still waiting */
    __atomic_store_n(&g_release, 1, __ATOMIC_RELEASE);
    pthread_join(killer, NULL);
    pthread_join(svc, NULL);
    W2A_EXPECT(g_kill_returned == 1 && g_done_at_kill_return == 1);

    /* Same for a one-shot timer: its firing already disarmed it, but a
     * synchronous kill while the callback runs must still wait (and
     * succeed) so the caller can free the callback's context. */
    __atomic_store_n(&g_entered, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_release, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_kill_returned, 0, __ATOMIC_RELEASE);
    g_done_at_kill_return = 0;
    g_now_ms = 0;
    g_kill_id = timeSetEvent(10, 1, (void*)blocking_cb, 0, TIME_KILL_SYNCHRONOUS);
    W2A_EXPECT(g_kill_id != 0);
    pthread_create(&svc, NULL, service_thread, NULL);
    for (int i = 0; i < 5000 && !__atomic_load_n(&g_entered, __ATOMIC_ACQUIRE); ++i)
        usleep(1000);
    W2A_EXPECT(g_entered == 1);
    pthread_create(&killer, NULL, kill_thread, NULL);
    usleep(50 * 1000);
    W2A_EXPECT(__atomic_load_n(&g_kill_returned, __ATOMIC_ACQUIRE) == 0); /* still waiting */
    __atomic_store_n(&g_release, 1, __ATOMIC_RELEASE);
    pthread_join(killer, NULL);
    pthread_join(svc, NULL);
    W2A_EXPECT(g_kill_returned == 1 && g_done_at_kill_return == 1);
    W2A_EXPECT(timeKillEvent(g_kill_id) == MMSYSERR_INVALPARAM); /* fired and finished */

    /* A synchronous self-kill from the service thread does not wait on
     * itself. */
    __atomic_store_n(&g_mmtimer_service_tid, winmm_current_tid(), __ATOMIC_RELEASE);
    g_now_ms = 2000;
    UINT s = timeSetEvent(10, 1, (void*)self_kill_cb, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    winmm_mmtimer_service_pass(3000);
    W2A_EXPECT(g_self_id == s && g_self_kill_rc == MMSYSERR_NOERROR);
    winmm_mmtimer_service_pass(4000);
    W2A_EXPECT(timeKillEvent(s) == MMSYSERR_INVALPARAM);
}
#endif

/* waveOutOpen refuses a format the mixer cannot read, and a
 * WAVE_FORMAT_QUERY open leaves the playing stream's format alone. */
static void check_wave_open_formats(void)
{
    /* PCMWAVEFORMAT: tag, channels, rate, byte rate, block align, bits. */
    static const unsigned char pcm8[16] = {1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x40, 0x1F, 0, 0, 1, 0, 8, 0};
    static const unsigned char pcm16[16] = {1, 0, 2, 0, 0x44, 0xAC, 0, 0, 0x10, 0xB1, 2, 0, 4, 0, 16, 0};
    static const unsigned char adpcm[16] = {2, 0, 1, 0, 0x22, 0x56, 0, 0, 0, 0, 0, 0, 0, 1, 4, 0};
    HANDLE h = NULL;
    W2A_EXPECT(waveOutOpen(&h, 0, pcm8, NULL, 0, 0) == MMSYSERR_NOERROR);
    W2A_EXPECT(h != NULL && g_waveout_rate == 8000u && g_waveout_ch == 1u);
    W2A_EXPECT(waveOutOpen(NULL, 0, pcm16, NULL, 0, 0x0001u /* WAVE_FORMAT_QUERY */) == MMSYSERR_NOERROR);
    W2A_EXPECT(g_waveout_rate == 8000u && g_waveout_ch == 1u && g_waveout_fmt == DUET_AUDIO_FMT_U8);
    W2A_EXPECT(waveOutOpen(NULL, 0, adpcm, NULL, 0, 0x0001u) == 32u /* WAVERR_BADFORMAT */);
    W2A_EXPECT(waveOutOpen(&h, 0, adpcm, NULL, 0, 0) == 32u);
    W2A_EXPECT(g_waveout_rate == 8000u);
}

int main(void)
{
    check_wave_open_formats();
    check_thread_start_failure();
    check_id_reuse();
#ifndef W3EG4_WINMM_RED
    check_service_pass();
#endif
    return w2a_finish("w3eg4_winmm");
}
