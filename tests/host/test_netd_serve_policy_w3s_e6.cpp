// Hosted coverage for netd's client-multiplexer decisions
// (userland/native-apps/netd/netd_serve_policy.h, included verbatim).
//
// Pins the three mechanisms that bound netd's denial-of-service surface and
// the wire-TCP half-close case the on-target probe cannot reach over
// loopback: a peer that sends data and then FINs is reported by the kernel's
// SocketPollEvents as FD_CLOSE with FD_WRITE suppressed (kernel/net/socket.cpp),
// and must still get its echo while the send provably cannot block.

#include "host_test_helper.h"
#include "netd_serve_policy.h"

#include <cstdint>

namespace
{

constexpr long kBannerLen = 18; // "DuetOS netd ready\n"

void TestHalfClosedPeerStillGetsItsEcho()
{
    // The `printf x | nc host 7777` shape: banner sent, one byte received,
    // then the peer FINs. Wire TCP now reports FD_CLOSE and hides FD_WRITE.
    EXPECT_EQ(NetdChooseStep(NETD_FD_CLOSE, 1, kBannerLen), NETD_STEP_SEND);
    // A full buffer's worth owed early in the connection is still safe.
    EXPECT_EQ(NetdChooseStep(NETD_FD_CLOSE, NETD_BUFSZ, kBannerLen), NETD_STEP_SEND);
    // Exactly at the budget edge: pushed + pending == budget can't block.
    EXPECT_EQ(NetdChooseStep(NETD_FD_CLOSE, 100, NETD_HALF_CLOSE_SEND_BUDGET - 100), NETD_STEP_SEND);
    // With kernel SocketPollEvents reporting FD_WRITE independently of FD_CLOSE
    // on wire-TCP CloseWait, a half-closed peer gets its echo even past the
    // fallback budget.
    EXPECT_EQ(NetdChooseStep(NETD_FD_CLOSE | NETD_FD_WRITE, NETD_BUFSZ, NETD_HALF_CLOSE_SEND_BUDGET * 10),
              NETD_STEP_SEND);
}

void TestHalfClosedPeerPastBudgetIsClosed()
{
    // One byte past the budget: the send buffer could be full, so a send
    // might park netd forever behind a zero-window peer. Close instead.
    EXPECT_EQ(NetdChooseStep(NETD_FD_CLOSE, 100, NETD_HALF_CLOSE_SEND_BUDGET - 99), NETD_STEP_CLOSE);
    EXPECT_EQ(NetdChooseStep(NETD_FD_CLOSE, 1, UINT64_MAX), NETD_STEP_CLOSE);
}

// The budget stays within the kernel's 32 KiB TCB send buffer
// (kernel/net/tcp.h kSndBufBytes), which is what makes the send safe, and
// covers at least a banner plus one full echo.
static_assert(NETD_HALF_CLOSE_SEND_BUDGET <= 32768ULL, "budget must not exceed the kernel TCB send buffer");
static_assert(NETD_HALF_CLOSE_SEND_BUDGET >= static_cast<unsigned long long>(NETD_BUFSZ + kBannerLen),
              "budget must cover the banner plus one echo");

void TestPendingDataWaitsForWriteReadiness()
{
    EXPECT_EQ(NetdChooseStep(NETD_FD_WRITE, 5, 1000), NETD_STEP_SEND);
    EXPECT_EQ(NetdChooseStep(NETD_FD_WRITE | NETD_FD_READ, 5, 1000), NETD_STEP_SEND);
    // Owed bytes, no write space, peer still open: never block, never read
    // ahead (that would grow the owed backlog without bound).
    EXPECT_EQ(NetdChooseStep(0, 5, 1000), NETD_STEP_WAIT);
    EXPECT_EQ(NetdChooseStep(NETD_FD_READ, 5, 1000), NETD_STEP_WAIT);
}

void TestNothingOwed()
{
    EXPECT_EQ(NetdChooseStep(NETD_FD_READ, 0, 0), NETD_STEP_RECV);
    // Peer data still buffered alongside its FIN: read it before closing.
    EXPECT_EQ(NetdChooseStep(NETD_FD_READ | NETD_FD_CLOSE, 0, 0), NETD_STEP_RECV);
    EXPECT_EQ(NetdChooseStep(NETD_FD_CLOSE, 0, 0), NETD_STEP_CLOSE);
    EXPECT_EQ(NetdChooseStep(NETD_FD_WRITE, 0, 0), NETD_STEP_WAIT);
    // A dead or foreign socket polls as 0: wait (the idle clock reaps it).
    EXPECT_EQ(NetdChooseStep(0, 0, 0), NETD_STEP_WAIT);
}

void TestIdleTimeout()
{
    const std::uint64_t t0 = 5ULL * 1000000000ULL;
    EXPECT_EQ(NetdIdleExpired(t0, t0), 0);
    EXPECT_EQ(NetdIdleExpired(t0 + NETD_IDLE_TIMEOUT_NS - 1, t0), 0);
    EXPECT_EQ(NetdIdleExpired(t0 + NETD_IDLE_TIMEOUT_NS, t0), 1);
    EXPECT_EQ(NetdIdleExpired(t0 + 10 * NETD_IDLE_TIMEOUT_NS, t0), 1);
}

void TestSlotCap()
{
    NetdClient clients[NETD_MAX_CLIENTS]{};
    for (auto& c : clients)
        c.sock = -1;
    EXPECT_EQ(NetdFindFreeSlot(clients), 0);
    for (int i = 0; i < NETD_MAX_CLIENTS; ++i)
    {
        const int slot = NetdFindFreeSlot(clients);
        EXPECT_EQ(slot, i);
        if (slot >= 0)
            clients[slot].sock = 100 + i;
    }
    // Fifth connection: no slot, so netd closes it at once.
    EXPECT_EQ(NetdFindFreeSlot(clients), -1);
    clients[2].sock = -1;
    EXPECT_EQ(NetdFindFreeSlot(clients), 2);
}

void TestAcceptPolicy()
{
    // Idle daemon (0 clients) parks in blocking accept; with >= 1 client
    // connected, accept MUST be non-blocking so a vanished peer never stalls
    // active clients.
    EXPECT_EQ(NetdAcceptShouldBlock(0), 1);
    EXPECT_EQ(NetdAcceptShouldBlock(1), 0);
    EXPECT_EQ(NetdAcceptShouldBlock(NETD_MAX_CLIENTS), 0);

    // Non-blocking -EAGAIN is a benign no-op; blocking -EAGAIN and all other
    // negative errors remain fatal so the supervisor respawns a broken listener.
    EXPECT_EQ(NetdClassifyAccept(0L, 0), NETD_ACCEPT_ADOPT);
    EXPECT_EQ(NetdClassifyAccept(7L, 1), NETD_ACCEPT_ADOPT);
    EXPECT_EQ(NetdClassifyAccept(-NETD_EAGAIN, 1), NETD_ACCEPT_NONE);
    EXPECT_EQ(NetdClassifyAccept(-NETD_EAGAIN, 0), NETD_ACCEPT_FATAL);
    EXPECT_EQ(NetdClassifyAccept(-22L, 1), NETD_ACCEPT_FATAL);
    EXPECT_EQ(NetdClassifyAccept(-9L, 1), NETD_ACCEPT_FATAL);
    EXPECT_EQ(NetdClassifyAccept(-1L, 0), NETD_ACCEPT_FATAL);
}

// netd is an unauthenticated echo server used by the boot probes over
// loopback: it must not be reachable from the network.
void TestListensOnLoopbackOnly()
{
    unsigned char addr[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    NetdListenAddr(addr);
    EXPECT_EQ(addr[0], 127);
    EXPECT_EQ(addr[1], 0);
    EXPECT_EQ(addr[2], 0);
    EXPECT_EQ(addr[3], 1);
}

} // namespace

int main()
{
    TestListensOnLoopbackOnly();
    TestHalfClosedPeerStillGetsItsEcho();
    TestHalfClosedPeerPastBudgetIsClosed();
    TestPendingDataWaitsForWriteReadiness();
    TestNothingOwed();
    TestIdleTimeout();
    TestSlotCap();
    TestAcceptPolicy();
    return duetos_host_test::finish_main("netd_serve_policy_w3s_e6");
}
