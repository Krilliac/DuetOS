// Covers: kernel/net/tcp_send_policy.h (RFC 9293 3.8.6.2.1 sender SWS avoidance + Nagle 3.7.4,
// RFC 1122 4.2.3.6 bounded keep-alive). Pure decisions; the TCB-level behaviour is pinned by
// test_tcp_nagle_keepalive.

#include "host_test_helper.h"
#include "net/tcp_send_policy.h"

namespace
{

using namespace duetos;
using namespace duetos::net::tcp;

SendDecisionInput In(u32 queued, u32 usable, u32 in_flight, bool push, u32 max_wnd = 65535, bool fired = false)
{
    return SendDecisionInput{queued, usable, 1460u, max_wnd, in_flight, push, fired};
}

void TestSenderPolicy()
{
    // MUST-38: tiny window, lots queued, nothing in flight -> hold.
    EXPECT_FALSE(SenderMaySend(In(10000, 7, 0, false)));
    EXPECT_FALSE(SenderMaySend(In(10000, 7, 0, true)));              // NODELAY does not bypass SWS avoidance
    EXPECT_TRUE(SenderMaySend(In(10000, 7, 0, false, 65535, true))); // override timeout releases it
    for (u32 u = 1; u < 1460; ++u)
        EXPECT_FALSE(SenderMaySend(In(100000, u, 0, true))); // no runt below min(MSS, 65535/2)
    // (1) full segment, with or without data in flight.
    EXPECT_TRUE(SenderMaySend(In(10000, 65535, 0, false)));
    EXPECT_TRUE(SenderMaySend(In(10000, 65535, 2920, false)));
    // (3) Fs = 1/2 of Max(SND.WND).
    EXPECT_TRUE(SenderMaySend(In(10000, 600, 0, false, 1000)));
    EXPECT_FALSE(SenderMaySend(In(10000, 499, 0, false, 1000)));
    // (2) + Nagle.
    EXPECT_TRUE(SenderMaySend(In(100, 65535, 0, false)));     // nothing unacknowledged
    EXPECT_FALSE(SenderMaySend(In(100, 65535, 1460, false))); // tail held behind unacked data
    EXPECT_TRUE(SenderMaySend(In(100, 65535, 1460, true)));   // TCP_NODELAY / close pushes it
    // Degenerate inputs.
    EXPECT_FALSE(SenderMaySend(In(0, 65535, 0, true)));
    EXPECT_FALSE(SenderMaySend(In(100, 0, 0, true)));
    static_assert(kSwsOverrideMs >= 100 && kSwsOverrideMs <= 1000, "RFC 9293 3.8.6.2.1 override range");
}

void TestKeepAlive()
{
    static_assert(kKeepAliveIdleMs >= 7'200'000u, "RFC 1122 4.2.3.6: idle default >= 2 h");
    EXPECT_TRUE(KeepAliveDecide(true, true, true, 100, 50, 0) == KeepAliveAction::Probe);
    EXPECT_TRUE(KeepAliveDecide(true, true, true, 100, 50, kKeepAliveMaxProbes - 1) == KeepAliveAction::Probe);
    EXPECT_TRUE(KeepAliveDecide(true, true, true, 100, 50, kKeepAliveMaxProbes) == KeepAliveAction::Drop);
    EXPECT_TRUE(KeepAliveDecide(true, true, true, 49, 50, 0) == KeepAliveAction::None);
    EXPECT_TRUE(KeepAliveDecide(false, true, true, 100, 50, 0) == KeepAliveAction::None);
    EXPECT_TRUE(KeepAliveDecide(true, false, true, 100, 50, 0) == KeepAliveAction::None);
    EXPECT_TRUE(KeepAliveDecide(true, true, false, 100, 50, 0) == KeepAliveAction::None); // retransmit timer owns it
    EXPECT_TRUE(KeepAliveDecide(true, true, true, 100, 0, 0) == KeepAliveAction::None);
}

} // namespace

int main()
{
    TestSenderPolicy();
    TestKeepAlive();
    return ::duetos_host_test::finish_main("tcp_send_policy");
}
