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
#include <time.h>

#include "duet_audio_fake_device.h"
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

static int g_now_calls = 0;
static int g_run_service = 0; /* give the DLL a real service thread */
static unsigned int (*g_service_fn)(void*);

static unsigned long long winmm_now_ms(void)
{
    __atomic_add_fetch(&g_now_calls, 1, __ATOMIC_ACQ_REL);
    return __atomic_load_n(&g_now_ms, __ATOMIC_ACQUIRE);
}
static void* run_service(void* arg)
{
    g_service_fn(arg);
    return NULL;
}
static long long winmm_thread_create(MOCK_THREAD_FN fn, void* arg)
{
    /* Usually the service loop is driven by hand through the pass helper. */
    ++g_thread_create_calls;
    if (g_run_service)
    {
        pthread_t t;
        g_service_fn = fn;
        pthread_create(&t, NULL, run_service, arg);
        pthread_detach(t);
    }
    return g_thread_create_fail ? -12 : 0x44;
}
static void winmm_sleep_ms(unsigned int ms)
{
    usleep(ms * 1000u);
}
/* SYS_WAIT_ON_ADDRESS and SYS_WAKE_BY_ADDRESS, in real time. */
static pthread_mutex_t g_wait_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_wait_cv = PTHREAD_COND_INITIALIZER;
static void winmm_wait(unsigned int* addr, unsigned int expected, unsigned int ms)
{
    pthread_mutex_lock(&g_wait_mu);
    if (__atomic_load_n(addr, __ATOMIC_ACQUIRE) == expected)
    {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        if (ms > 1000000u)
            ms = 1000000u;
        until.tv_sec += ms / 1000u + (until.tv_nsec / 1000000 + ms % 1000u) / 1000;
        until.tv_nsec = (until.tv_nsec / 1000000 + ms % 1000u) % 1000 * 1000000;
        pthread_cond_timedwait(&g_wait_cv, &g_wait_mu, &until);
    }
    pthread_mutex_unlock(&g_wait_mu);
}
static void winmm_wake(unsigned int* addr)
{
    (void)addr;
    pthread_mutex_lock(&g_wait_mu);
    pthread_cond_broadcast(&g_wait_cv);
    pthread_mutex_unlock(&g_wait_mu);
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

/* The audio half of winmm.c is not used here (test_gwa_winmm covers it). */
static long long winmm_audio_device_info(long long op)
{
    (void)op;
    return 0;
}
static long long winmm_audio_read(void* dst, unsigned long bytes)
{
    (void)dst;
    (void)bytes;
    return 0;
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

static void check_time_and_period(void)
{
    g_now_ms = 1234;
    W2A_EXPECT(timeGetTime() == 1234u);

    /* A 16 ms timer that is looked at every 10 ms keeps its rate. */
    g_now_ms = 0;
    g_fired = 0;
    UINT p = timeSetEvent(16, 1, (void*)count_cb, 0, TIME_PERIODIC);
    for (unsigned now = 10; now <= 10000u; now += 10u)
        winmm_mmtimer_service_pass(now);
    W2A_EXPECT(g_fired >= 624 && g_fired <= 626);
    /* What was missed is skipped, not fired in a burst, and the beat stays. */
    g_fired = 0;
    winmm_mmtimer_service_pass(20001);
    W2A_EXPECT(g_fired == 1);
    winmm_mmtimer_service_pass(20015);
    W2A_EXPECT(g_fired == 1);
    winmm_mmtimer_service_pass(20016);
    W2A_EXPECT(g_fired == 2);
    /* Late by exactly one period: once, and the next one a period on. */
    winmm_mmtimer_service_pass(20048);
    W2A_EXPECT(g_fired == 3);
    winmm_mmtimer_service_pass(20063);
    W2A_EXPECT(g_fired == 3);
    winmm_mmtimer_service_pass(20064);
    W2A_EXPECT(g_fired == 4);
    W2A_EXPECT(timeKillEvent(p) == MMSYSERR_NOERROR);
}

static int g_live_fired = 0;
static void __stdcall live_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR a, DWORD_PTR b)
{
    (void)id;
    (void)msg;
    (void)user;
    (void)a;
    (void)b;
    __atomic_add_fetch(&g_live_fired, 1, __ATOMIC_ACQ_REL);
}
static int wait_for_fire(int count)
{
    for (int i = 0; i < 2000 && __atomic_load_n(&g_live_fired, __ATOMIC_ACQUIRE) < count; ++i)
        usleep(1000);
    return __atomic_load_n(&g_live_fired, __ATOMIC_ACQUIRE) == count;
}

/* The service thread sleeps while no timer is armed, and a timer wakes it. */
static void check_idle_thread(void)
{
    __atomic_store_n(&g_mmtimer_thread_state, 0, __ATOMIC_RELEASE);
    g_run_service = 1;
    __atomic_store_n(&g_now_ms, 1000, __ATOMIC_RELEASE);
    UINT far = timeSetEvent(500000, 1, (void*)live_cb, 0, 0);
    usleep(100 * 1000);
    W2A_EXPECT(timeKillEvent(far) == MMSYSERR_NOERROR);
    __atomic_store_n(&g_now_calls, 0, __ATOMIC_RELEASE);
    usleep(300 * 1000);
    W2A_EXPECT(__atomic_load_n(&g_now_calls, __ATOMIC_ACQUIRE) <= 3);

    /* Armed while the thread waits for the far one: it does not wait on. */
    far = timeSetEvent(500000, 1, (void*)live_cb, 0, 0);
    UINT near = timeSetEvent(5, 1, (void*)live_cb, 0, 0);
    W2A_EXPECT(near != 0);
    __atomic_store_n(&g_now_ms, 1005, __ATOMIC_RELEASE);
    W2A_EXPECT(wait_for_fire(1));
    /* And while nothing is armed. */
    W2A_EXPECT(timeKillEvent(far) == MMSYSERR_NOERROR);
    usleep(50 * 1000);
    near = timeSetEvent(5, 1, (void*)live_cb, 0, 0);
    __atomic_store_n(&g_now_ms, 1010, __ATOMIC_RELEASE);
    W2A_EXPECT(wait_for_fire(2));
}

int main(void)
{
    check_thread_start_failure();
    check_id_reuse();
#ifndef W3EG4_WINMM_RED
    check_service_pass();
#endif
    check_time_and_period();
    check_idle_thread();
    return w2a_finish("w3eg4_winmm");
}
