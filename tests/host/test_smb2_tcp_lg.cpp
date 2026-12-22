// tests/host/test_smb2_tcp_lg.cpp
//
// LG-netfs U8 (SMB2 half): SMB2 over direct TCP (kernel/net/smb2_tcp.cpp).
//   - Smb2TcpMount runs connect -> NEGOTIATE -> SESSION_SETUP -> TREE_CONNECT
//     -> register over a socket backend that splits every send and recv into
//     small pieces and answers -EAGAIN in between, and the mounted share then
//     reads and writes through the same socket.
//   - Every failed step closes the socket and leaves no mount registered.
//   - A read or write that makes no progress times out; EOF, an error or a
//     backend overrun fail it; the failure is sticky so a half-read reply is
//     never parsed; a backend whose clock never moves cannot spin forever.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "net/smb2.h"
#include "net/smb2_tcp.h"

#include <cstring>
#include <memory>

namespace
{

using namespace duetos;
using namespace duetos::net;
using namespace duetos::net::smb2;

// A fake socket backend: one TCP "connection" to an in-memory SMB2 server.
struct FakeNet
{
    Smb2LoopbackServer* srv = nullptr;
    Smb2Transport lb = {};
    u64 ticks = 0u;
    u32 opens = 0u;
    u32 connects = 0u;
    u32 closes = 0u;
    u32 sends = 0u;
    u32 recvs = 0u;
    u32 send_chunk = 5u;
    u32 recv_chunk = 7u;
    bool fail_open = false;
    bool refuse_connect = false;
    bool recv_always_blocks = false;
    bool recv_eof = false;
    bool recv_overrun = false;
    bool recv_error = false;
    bool frozen_clock = false;
    Ipv4Address last_ip = {};
    u16 last_port = 0u;
};

i32 FakeOpen(void* ctx, bool use_tcp)
{
    auto* f = static_cast<FakeNet*>(ctx);
    EXPECT_TRUE(use_tcp);
    ++f->opens;
    return f->fail_open ? -1 : 7;
}

bool FakeConnect(void* ctx, i32 handle, Ipv4Address ip, u16 port, u64)
{
    auto* f = static_cast<FakeNet*>(ctx);
    EXPECT_EQ(handle, 7);
    ++f->connects;
    f->last_ip = ip;
    f->last_port = port;
    return !f->refuse_connect;
}

i64 FakeSend(void* ctx, i32 handle, const u8* buf, u32 len)
{
    auto* f = static_cast<FakeNet*>(ctx);
    EXPECT_EQ(handle, 7);
    ++f->sends;
    if ((f->sends % 2u) == 0u)
    {
        return nfs::kNfsNetWouldBlock;
    }
    const u32 n = (len < f->send_chunk) ? len : f->send_chunk;
    return f->lb.write(f->lb.ctx, buf, n);
}

i64 FakeRecv(void* ctx, i32 handle, u8* buf, u32 cap)
{
    auto* f = static_cast<FakeNet*>(ctx);
    EXPECT_EQ(handle, 7);
    ++f->recvs;
    if (f->recv_error)
    {
        return -104; // -ECONNRESET
    }
    if (f->recv_eof)
    {
        return 0;
    }
    if (f->recv_overrun)
    {
        return static_cast<i64>(cap) + 1;
    }
    if (f->recv_always_blocks || (f->recvs % 3u) == 0u)
    {
        return nfs::kNfsNetWouldBlock;
    }
    const u32 n = (cap < f->recv_chunk) ? cap : f->recv_chunk;
    const i64 got = f->lb.read(f->lb.ctx, buf, n);
    return (got == 0) ? nfs::kNfsNetWouldBlock : got;
}

bool FakePoll(void* ctx, i32, u64 wait_ticks)
{
    auto* f = static_cast<FakeNet*>(ctx);
    if (!f->frozen_clock)
    {
        f->ticks += wait_ticks;
    }
    return false;
}

void FakeClose(void* ctx, i32 handle)
{
    auto* f = static_cast<FakeNet*>(ctx);
    EXPECT_EQ(handle, 7);
    ++f->closes;
}

u64 FakeTicks(void* ctx)
{
    return static_cast<FakeNet*>(ctx)->ticks;
}

Smb2NetOps MakeOps(FakeNet* f)
{
    Smb2NetOps ops{};
    ops.socket_open = &FakeOpen;
    ops.connect = &FakeConnect;
    ops.send = &FakeSend;
    ops.recv = &FakeRecv;
    ops.poll_readable = &FakePoll;
    ops.close = &FakeClose;
    ops.monotonic_ticks = &FakeTicks;
    ops.ctx = f;
    return ops;
}

Smb2TcpMountParams Params(const char* mount_point, bool read_only)
{
    Smb2TcpMountParams p{};
    p.name = "tcp-test";
    p.mount_point = mount_point;
    p.server_label = "10.0.2.2";
    p.share = "share";
    p.server_ip = Ipv4Address{{10u, 0u, 2u, 2u}};
    p.read_only = read_only;
    return p;
}

Smb2Credentials Creds(const char* password)
{
    Smb2Credentials c{};
    c.username = "Alice";
    c.domain = "CORP";
    c.password = password;
    return c;
}

void TestMountReadWriteOverTcp(u16 dialect)
{
    Smb2ResetMounts();
    auto srv = std::make_unique<Smb2LoopbackServer>();
    Smb2LoopbackInit(srv.get(), dialect, "Alice", "CORP", "S3cr3t!", "\\\\10.0.2.2\\share");
    static const u8 kSeed[] = "DuetOS SMB2 over TCP";
    EXPECT_TRUE(Smb2LoopbackAddFile(srv.get(), "hello.txt", kSeed, sizeof(kSeed) - 1u));

    FakeNet f{};
    f.srv = srv.get();
    f.lb = Smb2LoopbackTransport(srv.get());
    auto sess = std::make_unique<Smb2TcpSession>();
    Smb2TcpMountError err = Smb2TcpMountError::kConnect;
    Smb2Error cerr = Smb2Error::kBadSignature;
    const u32 h = Smb2TcpMount(sess.get(), MakeOps(&f), Params("/smb/tcp", false), Creds("S3cr3t!"), &err, &cerr);
    EXPECT_NE(h, kSmb2InvalidHandle);
    EXPECT_TRUE(err == Smb2TcpMountError::kNone);
    EXPECT_TRUE(cerr == Smb2Error::kNone);
    EXPECT_EQ(f.opens, 1u);
    EXPECT_EQ(f.connects, 1u);
    EXPECT_EQ(f.closes, 0u);
    EXPECT_EQ(f.last_port, kSmb2DirectTcpPort);
    EXPECT_EQ(f.last_ip.octets[0], 10u);
    EXPECT_EQ(f.last_ip.octets[3], 2u);
    EXPECT_TRUE(sess->connected);
    EXPECT_FALSE(sess->failed);

    const Smb2MountInfo* m = Smb2GetMount(h);
    EXPECT_TRUE(m != nullptr);
    if (m != nullptr)
    {
        // The registered client drives this session, and signing is on.
        EXPECT_TRUE(m->client.transport.ctx == sess.get());
        EXPECT_TRUE(m->client.signing_active);
        EXPECT_FALSE(m->read_only);
        EXPECT_STREQ(m->share, "share");
        EXPECT_STREQ(m->server, "10.0.2.2");
    }

    u8 buf[64] = {};
    const i64 n = Smb2ReadFile(h, "/hello.txt", 0u, buf, sizeof(buf));
    EXPECT_EQ(n, static_cast<i64>(sizeof(kSeed) - 1u));
    EXPECT_TRUE(std::memcmp(buf, kSeed, sizeof(kSeed) - 1u) == 0);

    static const u8 kNew[] = "written over tcp";
    EXPECT_EQ(Smb2WriteFile(h, "/new.txt", 0u, kNew, sizeof(kNew) - 1u), static_cast<i64>(sizeof(kNew) - 1u));
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Smb2ReadFile(h, "/new.txt", 0u, buf, sizeof(buf)), static_cast<i64>(sizeof(kNew) - 1u));
    EXPECT_TRUE(std::memcmp(buf, kNew, sizeof(kNew) - 1u) == 0);

    // Every byte crossed the fake socket in small, interrupted pieces.
    EXPECT_TRUE(sess->bytes_sent > 0u);
    EXPECT_TRUE(sess->bytes_received > 0u);
    EXPECT_TRUE(f.sends >= sess->bytes_sent / f.send_chunk);
    EXPECT_TRUE(f.recvs >= sess->bytes_received / f.recv_chunk);
    EXPECT_FALSE(sess->failed);

    EXPECT_TRUE(Smb2UnregisterMount(h));
    Smb2TcpClose(sess.get());
    EXPECT_EQ(f.closes, 1u);
    EXPECT_EQ(sess->sock, -1);
    Smb2TcpClose(sess.get()); // idempotent
    EXPECT_EQ(f.closes, 1u);
    EXPECT_EQ(Smb2MountCount(), 0u);
}

void TestFailedStepsCloseTheSocket()
{
    Smb2ResetMounts();
    auto srv = std::make_unique<Smb2LoopbackServer>();

    // Wrong password: SESSION_SETUP fails, socket closed, nothing registered.
    {
        Smb2LoopbackInit(srv.get(), kDialectSmb311, "Alice", "CORP", "S3cr3t!", "\\\\10.0.2.2\\share");
        FakeNet f{};
        f.lb = Smb2LoopbackTransport(srv.get());
        auto sess = std::make_unique<Smb2TcpSession>();
        Smb2TcpMountError err = Smb2TcpMountError::kNone;
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), Params("/smb/a", true), Creds("wrong"), &err),
                  kSmb2InvalidHandle);
        EXPECT_TRUE(err == Smb2TcpMountError::kAuth);
        EXPECT_EQ(f.closes, 1u);
        EXPECT_EQ(sess->sock, -1);
        EXPECT_FALSE(sess->connected);
        EXPECT_EQ(Smb2MountCount(), 0u);
    }

    // Unknown share: TREE_CONNECT fails.
    {
        Smb2LoopbackInit(srv.get(), kDialectSmb311, "Alice", "CORP", "S3cr3t!", "\\\\10.0.2.2\\other");
        FakeNet f{};
        f.lb = Smb2LoopbackTransport(srv.get());
        auto sess = std::make_unique<Smb2TcpSession>();
        Smb2TcpMountError err = Smb2TcpMountError::kNone;
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), Params("/smb/b", true), Creds("S3cr3t!"), &err),
                  kSmb2InvalidHandle);
        EXPECT_TRUE(err == Smb2TcpMountError::kTreeConnect);
        EXPECT_EQ(f.closes, 1u);
        EXPECT_EQ(Smb2MountCount(), 0u);
    }

    // Connection refused: the opened socket is released exactly once.
    {
        FakeNet f{};
        f.refuse_connect = true;
        auto sess = std::make_unique<Smb2TcpSession>();
        Smb2TcpMountError err = Smb2TcpMountError::kNone;
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), Params("/smb/c", true), Creds("x"), &err), kSmb2InvalidHandle);
        EXPECT_TRUE(err == Smb2TcpMountError::kConnect);
        EXPECT_EQ(f.opens, 1u);
        EXPECT_EQ(f.closes, 1u);
        EXPECT_EQ(sess->sock, -1);
    }

    // No socket available.
    {
        FakeNet f{};
        f.fail_open = true;
        auto sess = std::make_unique<Smb2TcpSession>();
        Smb2TcpMountError err = Smb2TcpMountError::kNone;
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), Params("/smb/d", true), Creds("x"), &err), kSmb2InvalidHandle);
        EXPECT_TRUE(err == Smb2TcpMountError::kConnect);
        EXPECT_EQ(f.closes, 0u);
    }

    // Malformed parameters never open a socket.
    {
        FakeNet f{};
        auto sess = std::make_unique<Smb2TcpSession>();
        Smb2TcpMountError err = Smb2TcpMountError::kNone;
        Smb2TcpMountParams p = Params("/smb/e", true);
        p.share = "a\\b";
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), p, Creds("x"), &err), kSmb2InvalidHandle);
        EXPECT_TRUE(err == Smb2TcpMountError::kBadParams);
        p = Params("/smb/e", true);
        p.server_label = "10.0.2.2/x";
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), p, Creds("x"), &err), kSmb2InvalidHandle);
        Smb2Credentials c = Creds("x");
        c.username = "";
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), Params("/smb/e", true), c, &err), kSmb2InvalidHandle);
        c = Creds(nullptr);
        EXPECT_EQ(Smb2TcpMount(sess.get(), MakeOps(&f), Params("/smb/e", true), c, &err), kSmb2InvalidHandle);
        EXPECT_EQ(f.opens, 0u);
    }
}

// Connect a session to a fake that never answers with data.
void Connect(FakeNet* f, Smb2TcpSession* s, u64 timeout)
{
    EXPECT_TRUE(Smb2TcpConnect(s, MakeOps(f), Ipv4Address{{10u, 0u, 2u, 2u}}, kSmb2DirectTcpPort, timeout));
}

void TestStreamFailuresAreSticky()
{
    // No progress for the timeout window: the read fails, and so does every
    // later call (the next bytes would be the middle of a reply).
    {
        FakeNet f{};
        f.recv_always_blocks = true;
        Smb2TcpSession s{};
        Connect(&f, &s, 50u);
        const Smb2Transport tr = Smb2TcpTransport(&s);
        u8 b[16] = {};
        EXPECT_EQ(tr.read(tr.ctx, b, sizeof(b)), -1);
        EXPECT_TRUE(f.ticks >= 50u);
        EXPECT_TRUE(s.failed);
        const u32 sends_before = f.sends;
        const u32 recvs_before = f.recvs;
        EXPECT_EQ(tr.write(tr.ctx, b, sizeof(b)), -1);
        EXPECT_EQ(tr.read(tr.ctx, b, sizeof(b)), -1);
        EXPECT_EQ(f.sends, sends_before);
        EXPECT_EQ(f.recvs, recvs_before);
        // Close clears the state; the session can connect again.
        Smb2TcpClose(&s);
        EXPECT_FALSE(s.failed);
        Connect(&f, &s, 50u);
        Smb2TcpClose(&s);
        EXPECT_EQ(f.closes, 2u);
    }

    // Peer closed mid-stream (recv returns 0), a socket error, and a backend
    // that claims more bytes than the buffer holds all fail the stream.
    for (int which = 0; which < 3; ++which)
    {
        FakeNet f{};
        f.recv_eof = (which == 0);
        f.recv_error = (which == 1);
        f.recv_overrun = (which == 2);
        Smb2TcpSession s{};
        Connect(&f, &s, 50u);
        const Smb2Transport tr = Smb2TcpTransport(&s);
        u8 b[16] = {};
        EXPECT_EQ(tr.read(tr.ctx, b, sizeof(b)), -1);
        EXPECT_TRUE(s.failed);
        Smb2TcpClose(&s);
    }

    // A clock that never advances cannot make the loop spin forever.
    {
        FakeNet f{};
        f.recv_always_blocks = true;
        f.frozen_clock = true;
        Smb2TcpSession s{};
        Connect(&f, &s, 50u);
        const Smb2Transport tr = Smb2TcpTransport(&s);
        u8 b[16] = {};
        EXPECT_EQ(tr.read(tr.ctx, b, sizeof(b)), -1);
        EXPECT_EQ(f.recvs, kSmb2TcpMaxPollIters);
        EXPECT_TRUE(s.failed);
        Smb2TcpClose(&s);
    }

    // An unconnected session and a second connect on a live one are refused.
    {
        FakeNet f{};
        Smb2TcpSession s{};
        const Smb2Transport tr = Smb2TcpTransport(&s);
        u8 b[4] = {};
        EXPECT_EQ(tr.read(tr.ctx, b, sizeof(b)), -1);
        EXPECT_EQ(tr.write(tr.ctx, b, sizeof(b)), -1);
        EXPECT_EQ(f.recvs + f.sends, 0u);
        Connect(&f, &s, 50u);
        EXPECT_FALSE(Smb2TcpConnect(&s, MakeOps(&f), Ipv4Address{{10u, 0u, 2u, 3u}}, kSmb2DirectTcpPort));
        EXPECT_EQ(f.opens, 1u);
        Smb2TcpClose(&s);
    }
}

} // namespace

int main()
{
    TestMountReadWriteOverTcp(kDialectSmb210);
    TestMountReadWriteOverTcp(kDialectSmb302);
    TestMountReadWriteOverTcp(kDialectSmb311);
    TestFailedStepsCloseTheSocket();
    TestStreamFailuresAreSticky();
    return duetos_host_test::finish_main("smb2_tcp_lg");
}
