// Per-task wake-up rate table behind the heartbeat's task_wakes_top line.
#include "diag/wake_rate.h"

#include <cstdio>
#include <cstring>

namespace wr = duetos::diag::wake_rate;

static int g_fail = 0;
#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::printf("FAIL: %s:%d %s\n", __FILE__, __LINE__, #c);                                                   \
            ++g_fail;                                                                                                  \
        }                                                                                                              \
    } while (0)

int main()
{
    static wr::Table t{};
    char out[192];

    // First pass has nothing to subtract from: no rate, even for a big total.
    wr::Begin(t);
    wr::Feed(t, 1, "xhci-hid-poll", 5000);
    wr::Feed(t, 2, "serial-input", 100);
    wr::Feed(t, 3, "quiet", 7);
    CHECK(wr::End(t) == 0);
    wr::FormatTop(t, out, sizeof(out));
    CHECK(out[0] == 0);

    // Second pass: deltas, busiest first, quiet tasks left out.
    wr::Begin(t);
    wr::Feed(t, 1, "xhci-hid-poll", 5500);
    wr::Feed(t, 2, "serial-input", 350);
    wr::Feed(t, 3, "quiet", 7);
    CHECK(wr::End(t) == 750);
    wr::FormatTop(t, out, sizeof(out));
    CHECK(std::strcmp(out, "xhci-hid-poll=500 serial-input=250") == 0);

    // A task that exited is forgotten; a new one under another id starts clean.
    wr::Begin(t);
    wr::Feed(t, 2, "serial-input", 351);
    wr::Feed(t, 9, "newcomer", 900);
    CHECK(wr::End(t) == 1);
    CHECK(t.count == 2);

    // A short buffer drops whole entries instead of cutting one in half.
    char small[16];
    wr::Begin(t);
    wr::Feed(t, 2, "serial-input", 361);
    wr::Feed(t, 9, "newcomer", 903);
    CHECK(wr::End(t) == 13);
    wr::FormatTop(t, small, sizeof(small));
    CHECK(std::strcmp(small, "serial-input=10") == 0);

    // Overflow is counted, never written past the table.
    static wr::Table full{};
    wr::Begin(full);
    for (unsigned i = 0; i < wr::kMaxTasks + 3; ++i)
        wr::Feed(full, i + 1, "x", 1);
    CHECK(full.count == wr::kMaxTasks);
    CHECK(full.dropped == 3);

    if (g_fail == 0)
        std::printf("test_wake_rate: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
