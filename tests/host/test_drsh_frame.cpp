// test_drsh_frame.cpp -- DRSH authenticated-frame integrity (lane
// LSEC-sec-crypto). The frame MAC must bind the direction and a
// per-direction sequence number, so a recorded frame cannot be replayed,
// reflected back to its sender, or have an earlier frame silently dropped.
// Zero-length frames (Ping, ChannelClose, Disconnect) carry no keystream,
// so before the fix their tag was a per-session constant.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "net/drsh/drsh.h"
#include "net/drsh/drsh_internal.h"
#include "util/random.h"

#include <cstring>
#include <vector>

namespace
{
duetos::u64 g_prng_state = 0x2545F4914F6CDD1DULL;

duetos::u64 NextRand64()
{
    g_prng_state += 0x9E3779B97F4A7C15ULL;
    duetos::u64 z = g_prng_state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}
} // namespace

namespace duetos::core
{
bool RandomIsSeeded()
{
    return true;
}
void RandomFillBytes(void* buf, u64 len)
{
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; p != nullptr && i < len; ++i)
        p[i] = static_cast<u8>(NextRand64() >> 8);
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

using namespace duetos_host_test;
using namespace duetos::net::drsh;
using namespace duetos::net::drsh::internal;
using duetos::u32;
using duetos::u8;

namespace
{

// One byte stream per direction. A transport end reads the stream the peer
// writes and writes the stream the peer reads.
struct Wire
{
    std::vector<u8> s2c;
    std::size_t s2c_off = 0;
    std::vector<u8> c2s;
    std::size_t c2s_off = 0;
};

struct End
{
    Wire* wire;
    bool is_server;
};

bool ReadExactCb(void* ctx, u8* buf, u32 len)
{
    auto* e = static_cast<End*>(ctx);
    std::vector<u8>& src = e->is_server ? e->wire->c2s : e->wire->s2c;
    std::size_t& off = e->is_server ? e->wire->c2s_off : e->wire->s2c_off;
    if (off + len > src.size())
        return false;
    if (len > 0)
        std::memcpy(buf, src.data() + off, len);
    off += len;
    return true;
}

bool WriteAllCb(void* ctx, const u8* buf, u32 len)
{
    auto* e = static_cast<End*>(ctx);
    std::vector<u8>& dst = e->is_server ? e->wire->s2c : e->wire->c2s;
    dst.insert(dst.end(), buf, buf + len);
    return true;
}

DrshTransport Make(End* e)
{
    DrshTransport t{};
    t.ctx = e;
    t.ReadExact = &ReadExactCb;
    t.WriteAll = &WriteAllCb;
    t.Close = nullptr;
    return t;
}

struct Peers
{
    DrshSession srv{};
    DrshSession cli{};
    Wire wire{};
    End srv_end{&wire, true};
    End cli_end{&wire, false};
    DrshTransport st{};
    DrshTransport ct{};
    Peers()
    {
        const u8 pmk[kDrshPmkBytes] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
        const u8 ns[kDrshNonceBytes] = {0x11, 0x22, 0x33, 0x44};
        const u8 nc[kDrshNonceBytes] = {0x55, 0x66, 0x77, 0x88};
        DeriveSessionKeys(pmk, ns, nc, DrshRole::Server, srv);
        DeriveSessionKeys(pmk, ns, nc, DrshRole::Client, cli);
        srv.authenticated = true;
        cli.authenticated = true;
        st = Make(&srv_end);
        ct = Make(&cli_end);
    }
};

bool Recv(DrshTransport& t, DrshSession& s, u8* type, u8* ch, std::vector<u8>* payload)
{
    u8 buf[kDrshMaxPayload];
    u32 len = 0;
    if (!RecvFrame(t, s, type, ch, buf, &len))
        return false;
    payload->assign(buf, buf + len);
    return true;
}

void TestRoundTripBothDirections()
{
    Peers p;
    const u8 msg[5] = {'h', 'e', 'l', 'l', 'o'};
    EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFrameChannelData, kDrshChannelShell, msg, sizeof(msg)));
    EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFramePing, kDrshChannelControl, nullptr, 0));
    EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFrameChannelData, kDrshChannelShell, msg, 3));
    u8 type = 0, ch = 0;
    std::vector<u8> got;
    EXPECT_TRUE(Recv(p.st, p.srv, &type, &ch, &got));
    EXPECT_TRUE(got.size() == 5 && std::memcmp(got.data(), msg, 5) == 0);
    EXPECT_TRUE(Recv(p.st, p.srv, &type, &ch, &got));
    EXPECT_EQ(type, static_cast<u8>(kDrshFramePing));
    EXPECT_TRUE(Recv(p.st, p.srv, &type, &ch, &got));
    EXPECT_TRUE(got.size() == 3 && std::memcmp(got.data(), msg, 3) == 0);

    EXPECT_TRUE(SendFrame(p.st, p.srv, kDrshFramePong, kDrshChannelControl, nullptr, 0));
    EXPECT_TRUE(SendFrame(p.st, p.srv, kDrshFrameChannelData, kDrshChannelShell, msg, sizeof(msg)));
    EXPECT_TRUE(Recv(p.ct, p.cli, &type, &ch, &got));
    EXPECT_EQ(type, static_cast<u8>(kDrshFramePong));
    EXPECT_TRUE(Recv(p.ct, p.cli, &type, &ch, &got));
    EXPECT_TRUE(got.size() == 5 && std::memcmp(got.data(), msg, 5) == 0);
}

void TestReplayOfZeroLengthFrameIsRejected()
{
    Peers p;
    EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFrameChannelClose, kDrshChannelShell, nullptr, 0));
    u8 type = 0, ch = 0;
    std::vector<u8> got;
    EXPECT_TRUE(Recv(p.st, p.srv, &type, &ch, &got));
    // Re-feed the same bytes (an attacker re-sending a captured ChannelClose).
    p.wire.c2s_off = 0;
    EXPECT_FALSE(Recv(p.st, p.srv, &type, &ch, &got));
}

void TestReplayOfDataFrameIsRejected()
{
    Peers p;
    const u8 msg[2] = {'l', 's'};
    EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFrameChannelData, kDrshChannelShell, msg, sizeof(msg)));
    u8 type = 0, ch = 0;
    std::vector<u8> got;
    EXPECT_TRUE(Recv(p.st, p.srv, &type, &ch, &got));
    p.wire.c2s_off = 0;
    EXPECT_FALSE(Recv(p.st, p.srv, &type, &ch, &got));
}

void TestReflectionIsRejected()
{
    Peers p;
    // The server sends a Ping; an attacker bounces those bytes back at it.
    EXPECT_TRUE(SendFrame(p.st, p.srv, kDrshFramePing, kDrshChannelControl, nullptr, 0));
    p.wire.c2s = p.wire.s2c;
    u8 type = 0, ch = 0;
    std::vector<u8> got;
    EXPECT_FALSE(Recv(p.st, p.srv, &type, &ch, &got));
}

void TestDroppedFrameIsDetected()
{
    Peers p;
    EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFramePing, kDrshChannelControl, nullptr, 0)); // A
    const std::size_t a_end = p.wire.c2s.size();
    EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFramePing, kDrshChannelControl, nullptr, 0)); // B
    // Deliver only B (A is dropped on the wire).
    p.wire.c2s.erase(p.wire.c2s.begin(), p.wire.c2s.begin() + static_cast<std::ptrdiff_t>(a_end));
    u8 type = 0, ch = 0;
    std::vector<u8> got;
    EXPECT_FALSE(Recv(p.st, p.srv, &type, &ch, &got));
}


void TestRoleDerivationInteroperates()
{
    Peers p;
    // One end's tx material is the other end's rx material, and the two
    // directions never share a MAC key or counter.
    EXPECT_TRUE(std::memcmp(p.srv.tx_mac_key, p.cli.rx_mac_key, kDrshMacKeyBytes) == 0);
    EXPECT_TRUE(std::memcmp(p.srv.rx_mac_key, p.cli.tx_mac_key, kDrshMacKeyBytes) == 0);
    EXPECT_TRUE(std::memcmp(p.srv.tx_mac_key, p.srv.rx_mac_key, kDrshMacKeyBytes) != 0);
    EXPECT_TRUE(std::memcmp(p.srv.tx_ctr, p.cli.rx_ctr, kDrshCtrBytes) == 0);
    EXPECT_TRUE(std::memcmp(p.srv.rx_ctr, p.cli.tx_ctr, kDrshCtrBytes) == 0);
    EXPECT_TRUE(std::memcmp(p.srv.tx_ctr, p.srv.rx_ctr, kDrshCtrBytes) != 0);
    EXPECT_EQ(p.srv.tx_seq, 0ull);
    EXPECT_EQ(p.cli.rx_seq, 0ull);
}

void TestSequenceAdvancesOnEveryAuthenticatedFrame()
{
    Peers p;
    for (u32 i = 0; i < 5; ++i)
        EXPECT_TRUE(SendFrame(p.ct, p.cli, kDrshFramePing, kDrshChannelControl, nullptr, 0));
    EXPECT_EQ(p.cli.tx_seq, 5ull);
    u8 type = 0, ch = 0;
    std::vector<u8> got;
    for (u32 i = 0; i < 5; ++i)
        EXPECT_TRUE(Recv(p.st, p.srv, &type, &ch, &got));
    EXPECT_EQ(p.srv.rx_seq, 5ull);
}

void TestExhaustedSequenceFailsClosed()
{
    Peers p;
    p.cli.tx_seq = ~static_cast<duetos::u64>(0);
    const std::size_t before = p.wire.c2s.size();
    EXPECT_FALSE(SendFrame(p.ct, p.cli, kDrshFramePing, kDrshChannelControl, nullptr, 0));
    EXPECT_EQ(p.wire.c2s.size(), before); // nothing written
    Peers q;
    EXPECT_TRUE(SendFrame(q.ct, q.cli, kDrshFramePing, kDrshChannelControl, nullptr, 0));
    q.srv.rx_seq = ~static_cast<duetos::u64>(0);
    u8 type = 0, ch = 0;
    std::vector<u8> got;
    EXPECT_FALSE(Recv(q.st, q.srv, &type, &ch, &got));
}
} // namespace

int main()
{
    TestRoundTripBothDirections();
    TestReplayOfZeroLengthFrameIsRejected();
    TestReplayOfDataFrameIsRejected();
    TestReflectionIsRejected();
    TestDroppedFrameIsDetected();
    TestRoleDerivationInteroperates();
    TestSequenceAdvancesOnEveryAuthenticatedFrame();
    TestExhaustedSequenceFailsClosed();
    return finish_main("drsh_frame");
}
