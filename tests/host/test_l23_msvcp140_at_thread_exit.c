/* L23: _Cnd_register_at_thread_exit / _Cnd_unregister_at_thread_exit /
 * _Cnd_do_broadcast_at_thread_exit were STUB no-ops, so
 * std::notify_all_at_thread_exit and promise::set_value_at_thread_exit left the
 * registering thread's mutex locked forever and a joiner waiting on the
 * condvar deadlocked.
 *
 * Includes the shipping msvcp140.c with DUETOS_MSVCP140_HOST_FUTEX: this file
 * supplies a single-threaded futex (wait returns at once, wake is a no-op), a
 * settable thread id and a yield counter. No heap or syscall is reached: the
 * registry is a fixed table and the mutex / condvar state machines run
 * unchanged. The thread id is flipped white-box to model "another thread". */
#define _POSIX_C_SOURCE 200809L
#include <setjmp.h>

#define DUETOS_MSVCP140_HOST_TEST 1
#define DUETOS_MSVCP140_HOST_FUTEX 1
#define size_t msvcp_size_t
#pragma push_macro("__declspec")
#undef __declspec
#define __declspec(x)
static long long msvcp_random_bytes(void* buf, unsigned long long len);
static void msvcp_random_device_failed(void) __attribute__((noreturn));
#include "../../userland/libs/msvcp140/msvcp140.c"
#pragma pop_macro("__declspec")
#undef size_t

#include "w2a_c_check.h"

static unsigned int g_tid = 1;
static unsigned int g_yields;

static long long msvcp_random_bytes(void* buf, unsigned long long len)
{
    return w2a_mock_random_bytes(buf, len);
}

static void msvcp_random_device_failed(void)
{
    for (;;)
    {
    }
}

static long long msvcp_wait_addr(volatile void* addr, const void* cmp, unsigned long long sz, unsigned long long ms)
{
    (void)addr;
    (void)cmp;
    (void)sz;
    (void)ms;
    return 1;
}

static void msvcp_wake_addr(volatile void* addr, int wake_all)
{
    (void)addr;
    (void)wake_all;
}

static void msvcp_sleep_ms(unsigned long long ms)
{
    (void)ms;
}

void msvcp_yield(void)
{
    ++g_yields;
}

static unsigned long long msvcp_perf_counter(void)
{
    return 0;
}

static unsigned int msvcp_current_tid(void)
{
    return g_tid;
}

static unsigned int live_entries(void)
{
    unsigned int n = 0;
    for (int i = 0; i < MSVCP_AT_EXIT_SLOTS; ++i)
        n += g_msvcp_at_exit[i].mtx != (DuetMtxImp*)0;
    return n;
}

static void reset_table(void)
{
    for (int i = 0; i < MSVCP_AT_EXIT_SLOTS; ++i)
        g_msvcp_at_exit[i].mtx = (DuetMtxImp*)0;
}

static void test_register_and_fire(void)
{
    DuetMtxImp m;
    DuetCndImp c;
    int ready = 0;
    reset_table();
    g_tid = 1;
    memset(&m, 0, sizeof(m));
    memset(&c, 0, sizeof(c));
    _Mtx_init_in_situ(&m, 0);
    W2A_EXPECT(_Mtx_lock(&m) == THRD_SUCCESS);

    _Cnd_register_at_thread_exit(&c, &m, &ready);
    /* Registered: nothing fires yet; the mutex is still held and the flag unset. */
    W2A_EXPECT(live_entries() == 1u);
    W2A_EXPECT(ready == 0);
    W2A_EXPECT(m.state != 0u);
    const unsigned int seq0 = c.seq;

    /* Another thread exiting must not fire this thread's entry. */
    g_tid = 2;
    _Cnd_do_broadcast_at_thread_exit();
    W2A_EXPECT(ready == 0);
    W2A_EXPECT(live_entries() == 1u);
    W2A_EXPECT(c.seq == seq0);

    /* The owner exiting sets the flag, releases the mutex and broadcasts. */
    g_tid = 1;
    _Cnd_do_broadcast_at_thread_exit();
    W2A_EXPECT(ready == 1);
    W2A_EXPECT(m.state == 0u);
    W2A_EXPECT(_Mtx_trylock(&m) == THRD_SUCCESS); /* the mutex was released */
    W2A_EXPECT(c.seq == seq0 + 1u);
    W2A_EXPECT(live_entries() == 0u);
    W2A_EXPECT(_Mtx_unlock(&m) == THRD_SUCCESS);

    /* A second broadcast is a no-op. */
    _Cnd_do_broadcast_at_thread_exit();
    W2A_EXPECT(c.seq == seq0 + 1u);
    W2A_EXPECT(m.state == 0u);
}

static void test_unregister(void)
{
    DuetMtxImp m;
    DuetCndImp c;
    int ready = 0;
    reset_table();
    g_tid = 1;
    memset(&m, 0, sizeof(m));
    memset(&c, 0, sizeof(c));
    _Mtx_init_in_situ(&m, 0);
    W2A_EXPECT(_Mtx_lock(&m) == THRD_SUCCESS);
    _Cnd_register_at_thread_exit(&c, &m, &ready);
    W2A_EXPECT(live_entries() == 1u);
    _Cnd_unregister_at_thread_exit(&m);
    W2A_EXPECT(live_entries() == 0u);
    _Cnd_do_broadcast_at_thread_exit();
    W2A_EXPECT(ready == 0);
    W2A_EXPECT(m.state != 0u); /* still held: never fired */
    W2A_EXPECT(c.seq == 0u);
    /* NULL arguments are ignored. */
    _Cnd_register_at_thread_exit((DuetCndImp*)0, &m, &ready);
    _Cnd_register_at_thread_exit(&c, (DuetMtxImp*)0, &ready);
    _Cnd_unregister_at_thread_exit((DuetMtxImp*)0);
    W2A_EXPECT(live_entries() == 0u);
}

/* A _Thrd_start thread fires registrations made inside its function. */
static DuetMtxImp g_tm;
static DuetCndImp g_tc;
static int g_tready;

static int thread_fn(void* arg)
{
    (void)arg;
    _Cnd_register_at_thread_exit(&g_tc, &g_tm, &g_tready);
    return 7;
}

static void test_thrd_trampoline_fires(void)
{
    DuetThrdState st;
    reset_table();
    g_tid = 1;
    memset(&g_tm, 0, sizeof(g_tm));
    memset(&g_tc, 0, sizeof(g_tc));
    g_tready = 0;
    _Mtx_init_in_situ(&g_tm, 0);
    W2A_EXPECT(_Mtx_lock(&g_tm) == THRD_SUCCESS);
    memset(&st, 0, sizeof(st));
    st.fn = thread_fn;
    W2A_EXPECT(msvcp_thrd_trampoline(&st) == 7u);
    W2A_EXPECT(g_tready == 1);
    W2A_EXPECT(g_tm.state == 0u);
    W2A_EXPECT(g_tc.seq == 1u);
    W2A_EXPECT(st.done == 1u);
}

static void test_all_slots(void)
{
    DuetMtxImp m[MSVCP_AT_EXIT_SLOTS];
    DuetCndImp c[MSVCP_AT_EXIT_SLOTS];
    int ready[MSVCP_AT_EXIT_SLOTS];
    reset_table();
    g_tid = 1;
    memset(m, 0, sizeof(m));
    memset(c, 0, sizeof(c));
    memset(ready, 0, sizeof(ready));
    for (int i = 0; i < MSVCP_AT_EXIT_SLOTS; ++i)
    {
        _Mtx_init_in_situ(&m[i], 0);
        W2A_EXPECT(_Mtx_lock(&m[i]) == THRD_SUCCESS);
        _Cnd_register_at_thread_exit(&c[i], &m[i], &ready[i]);
    }
    W2A_EXPECT(live_entries() == (unsigned)MSVCP_AT_EXIT_SLOTS);
    _Cnd_do_broadcast_at_thread_exit();
    for (int i = 0; i < MSVCP_AT_EXIT_SLOTS; ++i)
    {
        W2A_EXPECT(ready[i] == 1);
        W2A_EXPECT(m[i].state == 0u);
        W2A_EXPECT(c[i].seq == 1u);
    }
    W2A_EXPECT(live_entries() == 0u);
}

int main(void)
{
    test_register_and_fire();
    test_unregister();
    test_thrd_trampoline_fires();
    test_all_slots();
    return w2a_finish("l23_msvcp140_at_thread_exit");
}
