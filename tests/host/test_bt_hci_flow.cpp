// tests/host/test_bt_hci_flow.cpp
//
// kernel/net/bluetooth/hci_flow.{h,cpp}:
//   - HciCommandFlow: Num_HCI_Command_Packets credits, in-flight matching,
//     lost-Command-Complete watchdog (credit restored + waiter failed),
//     zero-credit stall release, transport failure, re-entrant enqueue
//     from the failure callback, malformed events.
//   - LeAclFlow: LE_Read_Buffer_Size / Read_Buffer_Size fallback,
//     fragmentation at the controller's packet length, credit-limited
//     sending, Number Of Completed Packets (multi-handle, bogus counts),
//     disconnect flush, all-or-nothing queueing, send-failure cleanup.

#include "host_test_helper.h"

#include "net/bluetooth/hci.h"
#include "net/bluetooth/hci_flow.h"

#include <cstring>
#include <memory>
#include <vector>

using namespace duetos;
using namespace duetos::net::bluetooth;

namespace
{

// ---- command flow fixture ----------------------------------------------------

struct CmdWorld
{
    HciCommandFlow flow;
    std::vector<u16> sent;
    std::vector<u16> failed;
    bool refuse = false;
    bool requeue_on_fail = false;
    u64 now = 0;
};

bool CmdSend(void* ctx, const u8* cmd, u32 len)
{
    auto* w = static_cast<CmdWorld*>(ctx);
    if (w->refuse || len < 3u)
        return false;
    w->sent.push_back(static_cast<u16>(cmd[0] | (cmd[1] << 8)));
    return true;
}

void BuildCmd(u8* out, u16 opcode)
{
    out[0] = static_cast<u8>(opcode & 0xFFu);
    out[1] = static_cast<u8>(opcode >> 8);
    out[2] = 0u;
}

void CmdFail(void* ctx, u16 opcode)
{
    auto* w = static_cast<CmdWorld*>(ctx);
    w->failed.push_back(opcode);
    if (w->requeue_on_fail)
    {
        w->requeue_on_fail = false;
        u8 c[3];
        BuildCmd(c, 0x0C03u); // re-entrant Enqueue from inside the callback
        EXPECT_TRUE(w->flow.Enqueue(c, 3u, w->now));
    }
}

void Cc(CmdWorld& w, u8 ncmd, u16 opcode, u64 now)
{
    const u8 evt[6] = {kEvtCommandComplete,          4u, ncmd, static_cast<u8>(opcode & 0xFFu),
                       static_cast<u8>(opcode >> 8), 0u};
    EXPECT_TRUE(w.flow.HandleEvent(evt, sizeof(evt), now));
}

void Cs(CmdWorld& w, u8 status, u8 ncmd, u16 opcode, u64 now)
{
    const u8 evt[6] = {kEvtCommandStatus,           4u, status, ncmd, static_cast<u8>(opcode & 0xFFu),
                       static_cast<u8>(opcode >> 8)};
    EXPECT_TRUE(w.flow.HandleEvent(evt, sizeof(evt), now));
}

CmdWorld* NewCmdWorld()
{
    static CmdWorld worlds[8];
    static u32 next = 0;
    CmdWorld* w = &worlds[next++ % 8u];
    w->sent.clear();
    w->failed.clear();
    w->refuse = false;
    w->requeue_on_fail = false;
    w->now = 0;
    w->flow.Init(CmdSend, CmdFail, w, 2000u);
    return w;
}

void TestCommandCredits()
{
    CmdWorld& w = *NewCmdWorld();
    u8 c[3];
    // One power-on credit: first command goes, the rest wait.
    for (u16 op = 1; op <= 3; ++op)
    {
        BuildCmd(c, op);
        EXPECT_TRUE(w.flow.Enqueue(c, 3u, 100u));
    }
    EXPECT_EQ(w.sent.size(), 1u);
    EXPECT_EQ(w.flow.Credits(), 0u);
    EXPECT_EQ(w.flow.QueuedCount(), 2u);
    EXPECT_EQ(w.flow.InflightCount(), 1u);

    // Completion with ncmd=1 releases exactly one more.
    Cc(w, 1u, 1u, 150u);
    EXPECT_EQ(w.sent.size(), 2u);
    EXPECT_EQ(w.sent[1], 2u);
    // Command Status also retires (and ncmd=0 holds the queue).
    Cs(w, 0u, 0u, 2u, 160u);
    EXPECT_EQ(w.sent.size(), 2u);
    EXPECT_EQ(w.flow.InflightCount(), 0u);
    // A NOP Command Complete (opcode 0) grants credit without matching.
    Cc(w, 1u, 0x0000u, 170u);
    EXPECT_EQ(w.sent.size(), 3u);
    EXPECT_EQ(w.flow.Stats().unmatched, 1u);
    // Allowance of 3: queued commands go out back to back.
    Cc(w, 3u, 3u, 180u);
    for (u16 op = 10; op < 13; ++op)
    {
        BuildCmd(c, op);
        EXPECT_TRUE(w.flow.Enqueue(c, 3u, 190u));
    }
    EXPECT_EQ(w.sent.size(), 6u);
    EXPECT_EQ(w.flow.Credits(), 0u);
    EXPECT_TRUE(w.failed.empty());
}

void TestCommandWatchdog()
{
    CmdWorld& w = *NewCmdWorld();
    u8 c[3];
    BuildCmd(c, 0x200Du); // LE Create Connection: its waiter needs the CS
    EXPECT_TRUE(w.flow.Enqueue(c, 3u, 1000u));
    BuildCmd(c, 0x1009u);
    EXPECT_TRUE(w.flow.Enqueue(c, 3u, 1000u));
    EXPECT_EQ(w.sent.size(), 1u);

    // Not yet overdue.
    w.flow.Tick(1000u + 1999u);
    EXPECT_TRUE(w.failed.empty());
    EXPECT_EQ(w.sent.size(), 1u);

    // Overdue: waiter failed with the opcode, credit restored, queue moves.
    w.flow.Tick(1000u + 2000u);
    EXPECT_EQ(w.failed.size(), 1u);
    if (!w.failed.empty())
        EXPECT_EQ(w.failed[0], 0x200Du);
    EXPECT_EQ(w.flow.Stats().timeouts, 1u);
    EXPECT_EQ(w.sent.size(), 2u);
    EXPECT_EQ(w.flow.InflightCount(), 1u);

    // A late completion for the abandoned command is not double-counted.
    Cc(w, 1u, 0x200Du, 3100u);
    EXPECT_EQ(w.flow.Stats().unmatched, 1u);
    EXPECT_EQ(w.flow.InflightCount(), 1u);
    Cc(w, 1u, 0x1009u, 3200u);
    EXPECT_EQ(w.flow.InflightCount(), 0u);
    EXPECT_EQ(w.flow.Credits(), 1u);

    // Zero-credit stall with nothing in flight is released after timeout.
    Cc(w, 0u, 0x0000u, 4000u);
    BuildCmd(c, 0x0C03u);
    EXPECT_TRUE(w.flow.Enqueue(c, 3u, 4000u));
    EXPECT_EQ(w.sent.size(), 2u);
    w.flow.Tick(5999u);
    EXPECT_EQ(w.sent.size(), 2u);
    w.flow.Tick(6000u);
    EXPECT_EQ(w.sent.size(), 3u);
    EXPECT_EQ(w.flow.Stats().stalls, 1u);
    EXPECT_EQ(w.failed.size(), 1u); // no waiter to fail for a stall

    // Clock going backwards never fires the watchdog.
    w.flow.Tick(10u);
    EXPECT_EQ(w.flow.Stats().timeouts, 1u);
}

void TestCommandFailures()
{
    CmdWorld& w = *NewCmdWorld();
    u8 c[3];
    // Transport refuses: credit kept, waiter failed.
    w.refuse = true;
    BuildCmd(c, 0x0405u);
    EXPECT_TRUE(w.flow.Enqueue(c, 3u, 0u));
    EXPECT_EQ(w.flow.Stats().send_failed, 1u);
    EXPECT_EQ(w.flow.Credits(), 1u);
    EXPECT_EQ(w.failed.size(), 1u);
    w.refuse = false;

    // Re-entrant enqueue from the failure callback (watchdog path).
    BuildCmd(c, 0x2002u);
    EXPECT_TRUE(w.flow.Enqueue(c, 3u, 0u));
    w.requeue_on_fail = true;
    w.now = 5000u;
    w.flow.Tick(5000u);
    EXPECT_EQ(w.failed.size(), 2u);
    EXPECT_EQ(w.sent.size(), 2u);
    if (w.sent.size() == 2u)
        EXPECT_EQ(w.sent[1], 0x0C03u);

    // Bad lengths and a full queue are refused and counted.
    EXPECT_FALSE(w.flow.Enqueue(c, 2u, 0u));
    u8 big[kHciFlowCmdMaxBytes + 1u] = {};
    EXPECT_FALSE(w.flow.Enqueue(big, sizeof(big), 0u));
    EXPECT_FALSE(w.flow.Enqueue(nullptr, 3u, 0u));
    u32 accepted = 0;
    for (u32 i = 0; i < kHciFlowCmdQueueDepth + 4u; ++i)
    {
        BuildCmd(c, static_cast<u16>(0x100u + i));
        if (w.flow.Enqueue(c, 3u, 6000u))
            ++accepted;
    }
    EXPECT_EQ(accepted, kHciFlowCmdQueueDepth);
    EXPECT_EQ(w.flow.Stats().dropped, 3u + 4u);

    // Malformed / truncated events are ignored, not trusted.
    const u8 short_cc[3] = {kEvtCommandComplete, 2u, 5u};
    EXPECT_FALSE(w.flow.HandleEvent(short_cc, sizeof(short_cc), 6000u));
    const u8 lying[4] = {kEvtCommandComplete, 200u, 5u, 0u};
    EXPECT_FALSE(w.flow.HandleEvent(lying, sizeof(lying), 6000u));
    EXPECT_EQ(w.flow.Credits(), 0u);
}

// ---- LE ACL fixture --------------------------------------------------------------

struct AclPkt
{
    u16 handle;
    u8 pb;
    std::vector<u8> payload;
};

struct AclWorld
{
    LeAclFlow flow;
    std::vector<AclPkt> sent;
    u32 refuse_count = 0; // refuse this many sends, then accept
};

bool AclSend(void* ctx, const u8* pkt, u32 len)
{
    auto* w = static_cast<AclWorld*>(ctx);
    if (w->refuse_count > 0u)
    {
        --w->refuse_count;
        return false;
    }
    EXPECT_TRUE(len >= 4u);
    const u16 hf = static_cast<u16>(pkt[0] | (pkt[1] << 8));
    const u32 dl = static_cast<u32>(pkt[2] | (pkt[3] << 8));
    EXPECT_EQ(dl + 4u, len);
    AclPkt p{};
    p.handle = static_cast<u16>(hf & 0x0FFFu);
    p.pb = static_cast<u8>((hf >> 12) & 0x3u);
    p.payload.assign(pkt + 4, pkt + len);
    w->sent.push_back(p);
    return true;
}

AclWorld* NewAclWorld()
{
    // Heap-allocated (LeAclFlow is large) and owned by this registry for the
    // life of the process, so LeakSanitizer sees every world as reachable.
    static std::vector<std::unique_ptr<AclWorld>> worlds;
    worlds.push_back(std::make_unique<AclWorld>());
    AclWorld* w = worlds.back().get();
    w->flow.Init(AclSend, w);
    return w;
}

void LeBufferSize(AclWorld& w, u8 status, u16 len, u8 count)
{
    const u8 evt[] = {kEvtCommandComplete,       7u,   1u, 0x02u, 0x20u, status, static_cast<u8>(len & 0xFFu),
                      static_cast<u8>(len >> 8), count};
    EXPECT_TRUE(w.flow.HandleEvent(evt, sizeof(evt)));
}

void BufferSize(AclWorld& w, u8 status, u16 len, u16 count)
{
    const u8 evt[] = {kEvtCommandComplete,
                      11u,
                      1u,
                      0x05u,
                      0x10u,
                      status,
                      static_cast<u8>(len & 0xFFu),
                      static_cast<u8>(len >> 8),
                      64u,
                      static_cast<u8>(count & 0xFFu),
                      static_cast<u8>(count >> 8),
                      0u,
                      0u};
    EXPECT_TRUE(w.flow.HandleEvent(evt, sizeof(evt)));
}

void Nocp(AclWorld& w, std::initializer_list<std::pair<u16, u16>> entries)
{
    std::vector<u8> evt = {kEvtNumberOfCompletedPackets, 0u, static_cast<u8>(entries.size())};
    for (const auto& e : entries)
    {
        evt.push_back(static_cast<u8>(e.first & 0xFFu));
        evt.push_back(static_cast<u8>(e.first >> 8));
        evt.push_back(static_cast<u8>(e.second & 0xFFu));
        evt.push_back(static_cast<u8>(e.second >> 8));
    }
    evt[1] = static_cast<u8>(evt.size() - 2u);
    EXPECT_TRUE(w.flow.HandleEvent(evt.data(), static_cast<u32>(evt.size())));
}

std::vector<u8> Pattern(u32 n, u8 seed)
{
    std::vector<u8> v(n);
    for (u32 i = 0; i < n; ++i)
        v[i] = static_cast<u8>(seed + i);
    return v;
}

void TestAclConfigAndFragmentation()
{
    AclWorld& w = *NewAclWorld();
    const std::vector<u8> pdu = Pattern(100u, 1u);
    // Nothing may be sent before the controller's buffers are known.
    EXPECT_FALSE(w.flow.Send(0x0040u, pdu.data(), 100u));
    EXPECT_TRUE(w.sent.empty());

    LeBufferSize(w, 0u, 64u, 2u);
    EXPECT_TRUE(w.flow.Configured());
    EXPECT_EQ(w.flow.FragmentBytes(), 64u);
    EXPECT_EQ(w.flow.TotalCredits(), 2u);

    // 100 bytes at 64 -> 2 fragments: start + continuation, payload intact.
    EXPECT_TRUE(w.flow.Send(0x0040u, pdu.data(), 100u));
    EXPECT_EQ(w.sent.size(), 2u);
    if (w.sent.size() == 2u)
    {
        EXPECT_EQ(w.sent[0].pb, 0u);
        EXPECT_EQ(w.sent[1].pb, 1u);
        EXPECT_EQ(w.sent[0].payload.size(), 64u);
        EXPECT_EQ(w.sent[1].payload.size(), 36u);
        std::vector<u8> joined = w.sent[0].payload;
        joined.insert(joined.end(), w.sent[1].payload.begin(), w.sent[1].payload.end());
        EXPECT_TRUE(joined == pdu);
        EXPECT_EQ(w.sent[0].handle, 0x0040u);
    }
    EXPECT_EQ(w.flow.FreeCredits(), 0u);
    EXPECT_EQ(w.flow.Outstanding(0x0040u), 2u);

    // Credits exhausted: the next PDU waits, then drains on completions.
    EXPECT_TRUE(w.flow.Send(0x0040u, pdu.data(), 30u));
    EXPECT_EQ(w.sent.size(), 2u);
    EXPECT_EQ(w.flow.QueuedFragments(), 1u);
    EXPECT_EQ(w.flow.Stats().packets_queued, 1u);
    Nocp(w, {{0x0040u, 1u}});
    EXPECT_EQ(w.sent.size(), 3u);
    EXPECT_EQ(w.flow.QueuedFragments(), 0u);
    EXPECT_EQ(w.flow.Outstanding(0x0040u), 2u);

    // Controller larger than our buffer: capped at 251.
    AclWorld& w2 = *NewAclWorld();
    LeBufferSize(w2, 0u, 1021u, 8u);
    EXPECT_EQ(w2.flow.FragmentBytes(), kLeAclMaxFragment);
}

void TestAclSharedBuffers()
{
    // LE length 0 => LE shares the BR/EDR ACL buffers (either order).
    AclWorld& a = *NewAclWorld();
    LeBufferSize(a, 0u, 0u, 0u);
    EXPECT_FALSE(a.flow.Configured());
    BufferSize(a, 0u, 200u, 5u);
    EXPECT_TRUE(a.flow.Configured());
    EXPECT_EQ(a.flow.FragmentBytes(), 200u);
    EXPECT_EQ(a.flow.TotalCredits(), 5u);

    AclWorld& b = *NewAclWorld();
    BufferSize(b, 0u, 300u, 4u);
    EXPECT_FALSE(b.flow.Configured());
    LeBufferSize(b, 0u, 0u, 0u);
    EXPECT_TRUE(b.flow.Configured());
    EXPECT_EQ(b.flow.FragmentBytes(), kLeAclMaxFragment);
    EXPECT_EQ(b.flow.TotalCredits(), 4u);

    // Both reads failed: conservative 27 bytes, one packet in flight.
    AclWorld& c = *NewAclWorld();
    LeBufferSize(c, 0x01u, 0u, 0u);
    BufferSize(c, 0x01u, 0u, 0u);
    EXPECT_TRUE(c.flow.Configured());
    EXPECT_EQ(c.flow.FragmentBytes(), kLeAclMinFragment);
    EXPECT_EQ(c.flow.TotalCredits(), 1u);

    // A dedicated LE buffer wins over a later shared answer.
    AclWorld& d = *NewAclWorld();
    LeBufferSize(d, 0u, 27u, 3u);
    BufferSize(d, 0u, 1021u, 10u);
    EXPECT_EQ(d.flow.FragmentBytes(), 27u);
    EXPECT_EQ(d.flow.TotalCredits(), 3u);
}

void TestAclCompletionsAndDisconnect()
{
    AclWorld& w = *NewAclWorld();
    LeBufferSize(w, 0u, 27u, 4u);
    const std::vector<u8> pdu = Pattern(27u, 7u);
    EXPECT_TRUE(w.flow.Send(0x0001u, pdu.data(), 27u));
    EXPECT_TRUE(w.flow.Send(0x0001u, pdu.data(), 27u));
    EXPECT_TRUE(w.flow.Send(0x0002u, pdu.data(), 27u));
    EXPECT_TRUE(w.flow.Send(0x0002u, pdu.data(), 27u));
    EXPECT_EQ(w.flow.FreeCredits(), 0u);
    EXPECT_TRUE(w.flow.Send(0x0002u, pdu.data(), 27u)); // queued
    EXPECT_TRUE(w.flow.Send(0x0001u, pdu.data(), 27u)); // queued
    EXPECT_EQ(w.flow.QueuedFragments(), 2u);

    // Multi-handle completion; an excess count and an unknown handle are
    // clamped / counted, never turned into credits.
    Nocp(w, {{0x0001u, 5u}, {0x0077u, 3u}});
    EXPECT_EQ(w.flow.Stats().completed, 2u);
    EXPECT_EQ(w.flow.Stats().bogus_completed, 3u + 3u);
    EXPECT_EQ(w.flow.QueuedFragments(), 0u);
    EXPECT_EQ(w.sent.size(), 6u);
    EXPECT_EQ(w.flow.FreeCredits(), 0u);
    EXPECT_TRUE(w.flow.FreeCredits() <= w.flow.TotalCredits());

    // Disconnect returns that handle's outstanding credits and its queue.
    EXPECT_TRUE(w.flow.Send(0x0002u, pdu.data(), 27u)); // queued
    EXPECT_TRUE(w.flow.Send(0x0001u, pdu.data(), 27u)); // queued
    const u32 held2 = w.flow.Outstanding(0x0002u);
    EXPECT_EQ(held2, 3u);
    w.flow.OnDisconnect(0x0002u);
    EXPECT_EQ(w.flow.Outstanding(0x0002u), 0u);
    // 3 credits back; the queued 0x0001 fragment used one of them.
    EXPECT_EQ(w.sent.size(), 7u);
    if (w.sent.size() == 7u)
        EXPECT_EQ(w.sent[6].handle, 0x0001u);
    EXPECT_EQ(w.flow.FreeCredits(), 2u);
    EXPECT_EQ(w.flow.QueuedFragments(), 0u);
    // A late completion for the dead handle is bogus, not a credit.
    Nocp(w, {{0x0002u, 3u}});
    EXPECT_EQ(w.flow.FreeCredits(), 2u);
}

void TestAclAllOrNothingAndFailures()
{
    AclWorld& w = *NewAclWorld();
    LeBufferSize(w, 0u, 27u, 1u);
    // 31 fragments fit beside the one in flight; a 33-fragment PDU never
    // half-queues.
    const std::vector<u8> huge = Pattern(27u * 33u, 3u);
    EXPECT_FALSE(w.flow.Send(0x0005u, huge.data(), static_cast<u32>(huge.size())));
    EXPECT_EQ(w.flow.QueuedFragments(), 0u);
    EXPECT_TRUE(w.sent.empty());
    EXPECT_EQ(w.flow.Stats().pdus_rejected, 1u);

    const std::vector<u8> pdu = Pattern(27u * 3u, 9u);
    EXPECT_TRUE(w.flow.Send(0x0005u, pdu.data(), static_cast<u32>(pdu.size())));
    EXPECT_EQ(w.sent.size(), 1u);
    EXPECT_EQ(w.flow.QueuedFragments(), 2u);
    EXPECT_FALSE(w.flow.Send(0x0005u, huge.data(), 27u * 31u));
    EXPECT_EQ(w.flow.QueuedFragments(), 2u);

    // Bad arguments.
    EXPECT_FALSE(w.flow.Send(0x0F00u, pdu.data(), 10u));
    EXPECT_FALSE(w.flow.Send(0x0005u, nullptr, 10u));
    EXPECT_FALSE(w.flow.Send(0x0005u, pdu.data(), 0u));

    // Transport refuses the next fragment: the rest of that PDU is dropped
    // (orphan continuations), the following PDU starts cleanly.
    EXPECT_TRUE(w.flow.Send(0x0006u, pdu.data(), 27u));
    w.refuse_count = 1u;
    Nocp(w, {{0x0005u, 1u}});
    EXPECT_EQ(w.flow.Stats().send_failed, 2u);
    EXPECT_EQ(w.refuse_count, 0u);
    // The PDU for 0x0006 was behind the failed one and goes out next.
    EXPECT_EQ(w.sent.size(), 2u);
    if (w.sent.size() == 2u)
    {
        EXPECT_EQ(w.sent[1].handle, 0x0006u);
        EXPECT_EQ(w.sent[1].pb, 0u);
    }

    // Malformed Number Of Completed Packets: count larger than the body.
    const u8 bad[] = {kEvtNumberOfCompletedPackets, 3u, 2u, 0x05u, 0x00u};
    EXPECT_TRUE(w.flow.HandleEvent(bad, sizeof(bad)));
    EXPECT_EQ(w.flow.Stats().malformed, 1u);
    const u8 lying[] = {kEvtNumberOfCompletedPackets, 9u, 1u};
    EXPECT_FALSE(w.flow.HandleEvent(lying, sizeof(lying)));
}

// One link that never drains must leave room for every other link to send a PDU
// as long as the largest one pairing needs (69 bytes, three 27-byte fragments).
void TestAclQueueIsShared()
{
    AclWorld& w = *NewAclWorld();
    LeBufferSize(w, 0u, 27u, 1u);
    const std::vector<u8> pdu = Pattern(69u, 1u);
    u32 accepted = 0u;
    while (accepted < 100u && w.flow.Send(0x0001u, pdu.data(), 27u))
        ++accepted;
    EXPECT_TRUE(accepted >= 4u);
    EXPECT_TRUE(w.flow.QueuedFragments() < kLeAclTxQueueDepth);
    for (u16 h = 2u; h <= kLeAclMaxLinks; ++h)
        EXPECT_TRUE(w.flow.Send(h, pdu.data(), 69u));
    EXPECT_FALSE(w.flow.Send(0x0001u, pdu.data(), 27u));
    // Once the stuck link is gone its share is free again.
    w.flow.OnDisconnect(0x0001u);
    EXPECT_TRUE(w.flow.Send(0x0002u, pdu.data(), 69u));
}

} // namespace

int main()
{
    TestCommandCredits();
    TestCommandWatchdog();
    TestCommandFailures();
    TestAclConfigAndFragmentation();
    TestAclSharedBuffers();
    TestAclCompletionsAndDisconnect();
    TestAclAllOrNothingAndFailures();
    TestAclQueueIsShared();
    return duetos_host_test::finish_main("bt_hci_flow");
}
