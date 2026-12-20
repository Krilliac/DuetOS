/* Waitable-timer completion APC state machine (userland/libs/kernel32/wtimer_apc.h). */
#include <stdio.h>

#include "../../userland/libs/kernel32/wtimer_apc.h"

static int g_fail;
#define EXPECT(c)                                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #c);                                                \
            ++g_fail;                                                                                                  \
        }                                                                                                              \
    } while (0)

static int g_hits;
static void cb(void* a, unsigned int lo, unsigned int hi)
{
    (void)a;
    (void)lo;
    (void)hi;
    ++g_hits;
}

int main(void)
{
    DuetTimerApc t = {0};
    unsigned int gen = 0, g2 = 0;
    DuetTimerApcRoutine r;
    void* arg;
    unsigned long long ft;

    EXPECT(duet_tapc_fire(&t, 1, &gen) == 0); /* never armed */

    const unsigned int a = duet_tapc_arm(&t, cb, (void*)0x1234, 7);
    EXPECT(duet_tapc_fire(&t, 0x0000000500000006ULL, &gen) == 1 && gen == a);
    EXPECT(duet_tapc_fire(&t, 0x0000000500000009ULL, &g2) == 0); /* coalesced */
    EXPECT(duet_tapc_take(&t, gen, &r, &arg, &ft) == 1);
    EXPECT(r == cb && arg == (void*)0x1234 && ft == 0x0000000500000009ULL);
    r(arg, (unsigned int)ft, (unsigned int)(ft >> 32));
    EXPECT(g_hits == 1);

    EXPECT(duet_tapc_fire(&t, 10, &g2) == 1 && g2 == a); /* periodic re-fire after delivery */
    duet_tapc_cancel(&t);
    EXPECT(duet_tapc_take(&t, g2, &r, &arg, &ft) == 0); /* cancel kills queued APC */
    EXPECT(duet_tapc_fire(&t, 11, &gen) == 0);          /* and no new ones */

    const unsigned int b = duet_tapc_arm(&t, cb, (void*)1, 7);
    EXPECT(duet_tapc_fire(&t, 12, &gen) == 1 && gen == b);
    const unsigned int c = duet_tapc_arm(&t, cb, (void*)2, 7);
    EXPECT(b != c);
    EXPECT(duet_tapc_take(&t, gen, &r, &arg, &ft) == 0); /* re-arm kills queued APC */
    EXPECT(duet_tapc_fire(&t, 13, &g2) == 1 && g2 == c); /* new arm not blocked by stale pending */
    EXPECT(duet_tapc_take(&t, g2, &r, &arg, &ft) == 1 && arg == (void*)2);

    EXPECT(duet_tapc_fire(&t, 14, &gen) == 1);
    duet_tapc_abort(&t, gen); /* enqueue failed */
    EXPECT(duet_tapc_fire(&t, 15, &gen) == 1);
    /* abort for an older generation must not clear a newer arm's pending flag */
    const unsigned int d = duet_tapc_arm(&t, cb, (void*)3, 7);
    EXPECT(duet_tapc_fire(&t, 16, &g2) == 1 && g2 == d);
    duet_tapc_abort(&t, gen);
    EXPECT(duet_tapc_fire(&t, 17, &gen) == 0);

    (void)duet_tapc_arm(&t, (DuetTimerApcRoutine)0, (void*)0, 7); /* armed without routine */
    EXPECT(duet_tapc_fire(&t, 18, &gen) == 0);

    /* Owner TIDs inside the kernel's thread-handle band are ambiguous. */
    EXPECT(duet_tapc_owner_targetable(0x3FFULL) == 1);
    EXPECT(duet_tapc_owner_targetable(0x400ULL) == 0);
    EXPECT(duet_tapc_owner_targetable(0x417ULL) == 0);
    EXPECT(duet_tapc_owner_targetable(0x418ULL) == 1);

    if (g_fail == 0)
        printf("test_wtimer_apc: PASS\n");
    return g_fail ? 1 : 0;
}
