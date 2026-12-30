// recv(2) flags on the real syscall_socket.cpp, socket.cpp, tcp.cpp and
// pipe_pool.cpp:
//   - MSG_PEEK leaves the data queued (datagrams, AF_UNIX and TCP streams);
//   - MSG_WAITALL fills the request, ending early only at end of stream;
//   - MSG_TRUNC returns the real datagram length;
//   - recvmsg() reports MSG_TRUNC and MSG_CTRUNC in msg_flags;
//   - flags that cannot be ignored are refused.
// And how a sleeping receive or accept() ends: by its event, a signal, a kill or
// SO_RCVTIMEO.

#include "host_test_helper.h"
#include "linux_socket_tu_rig.h"

#include "net/firewall.h"

#include <string>
#include <thread>
#include <vector>

using namespace linux_socket_rig;

namespace
{
constexpr u16 kStream = 1;
constexpr u16 kDgram = 2;

constexpr u64 kOob = 0x1;
constexpr u64 kPeek = 0x2;
constexpr u64 kCtrunc = 0x8;
constexpr u64 kTrunc = 0x20;
constexpr u64 kDontwait = 0x40;
constexpr u64 kWaitall = 0x100;
constexpr u64 kErrqueue = 0x2000;
constexpr i64 kAgain = -11;

i64 Send(i32 fd, const void* data, u64 len)
{
    return li::DoSendto(static_cast<u64>(fd), reinterpret_cast<u64>(data), len, kDontwait, 0, 0);
}

i64 Recv(i32 fd, void* out, u64 len, u64 flags)
{
    return li::DoRecvfrom(static_cast<u64>(fd), reinterpret_cast<u64>(out), len, flags, 0, 0);
}

std::vector<u8> Pattern(u32 len)
{
    std::vector<u8> v(len);
    for (u32 i = 0; i < len; ++i)
        v[i] = static_cast<u8>(i * 7 + (i >> 8));
    return v;
}

// Two peeks see the same bytes as the read that follows; then nothing is left.
void ExpectPeekKeeps(i32 fd, const char* text)
{
    const i64 len = static_cast<i64>(std::strlen(text));
    for (u64 flags : {kPeek | kDontwait, kPeek | kDontwait, kDontwait})
    {
        char buf[16]{};
        EXPECT_EQ(Recv(fd, buf, sizeof(buf), flags), len);
        EXPECT_EQ(std::string(buf), std::string(text));
    }
    char rest[16];
    EXPECT_EQ(Recv(fd, rest, sizeof(rest), kDontwait), kAgain);
    EXPECT_EQ(Recv(fd, rest, sizeof(rest), kPeek | kDontwait), kAgain);
}

void TestPeekUnix()
{
    for (u16 type : {kDgram, kStream})
    {
        i32 sv[2];
        EXPECT_TRUE(Pair(type, sv));
        EXPECT_EQ(Send(sv[0], "hello", 5), i64{5});
        ExpectPeekKeeps(sv[1], "hello");
        Close(sv[0]);
        Close(sv[1]);
    }
}

// What an EPOLLET watch compares, for both ends of a connection.
void TestPeekIsNoPollEvent()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kStream, sv));
    EXPECT_EQ(Send(sv[0], "hello", 5), i64{5});
    net::SocketPollState before[2];
    net::SocketPollState after[2];
    char buf[16];
    for (u32 end = 0; end < 2; ++end)
        EXPECT_TRUE(net::SocketPollStateRead(g_fds[sv[end]].sock, &before[end]));
    for (u32 round = 0; round < 3; ++round)
        EXPECT_EQ(Recv(sv[1], buf, sizeof(buf), kPeek), i64{5});
    for (u32 end = 0; end < 2; ++end)
    {
        EXPECT_TRUE(net::SocketPollStateRead(g_fds[sv[end]].sock, &after[end]));
        EXPECT_EQ(after[end].in, before[end].in);
        EXPECT_EQ(after[end].out, before[end].out);
    }
    EXPECT_EQ(Send(sv[0], "!", 1), i64{1});
    EXPECT_TRUE(net::SocketPollStateRead(g_fds[sv[1]].sock, &after[1]));
    EXPECT_TRUE(after[1].in != before[1].in);
    Close(sv[0]);
    Close(sv[1]);
}

// The usual protocol sniff: one byte, blocking, then the whole message.
void TestBlockingPeekOfOneByte()
{
    for (bool with_timeout : {false, true})
    {
        i32 sv[2];
        EXPECT_TRUE(Pair(kStream, sv));
        if (with_timeout)
            net::SocketSetRecvTimeout(g_fds[sv[1]].sock, 50);
        EXPECT_EQ(Send(sv[0], "\x16tls", 4), i64{4});
        char first = 0;
        EXPECT_EQ(Recv(sv[1], &first, 1, kPeek), i64{1});
        EXPECT_EQ(first, '\x16');
        char all[8]{};
        EXPECT_EQ(Recv(sv[1], all, sizeof(all), kDontwait), i64{4});
        EXPECT_EQ(std::memcmp(all, "\x16tls", 4), 0);
        Close(sv[0]);
        Close(sv[1]);
    }
}

// A peek is not limited to one kernel staging buffer.
void TestPeekSeesMoreThanOneStage()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kStream, sv));
    const std::vector<u8> sent = Pattern(3600);
    for (u32 at = 0; at < sent.size(); at += 1200)
        EXPECT_EQ(Send(sv[0], sent.data() + at, 1200), i64{1200});
    std::vector<u8> got(4000);
    EXPECT_EQ(Recv(sv[1], got.data(), got.size(), kPeek | kDontwait), i64{3600});
    EXPECT_EQ(std::memcmp(got.data(), sent.data(), sent.size()), 0);
    std::vector<u8> again(4000);
    EXPECT_EQ(Recv(sv[1], again.data(), again.size(), kWaitall | kDontwait), i64{3600});
    EXPECT_EQ(std::memcmp(again.data(), sent.data(), sent.size()), 0);
    Close(sv[0]);
    Close(sv[1]);
}

// The writer delivers in pieces while the reader waits; the ring is smaller
// than the request, so the reader must come back several times.
void TestWaitallBlocksUntilFull()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kStream, sv));
    const std::vector<u8> sent = Pattern(20000);
    const u32 writer_sock = g_fds[sv[0]].sock;
    std::thread writer(
        [&]
        {
            u32 at = 0;
            while (at < sent.size())
            {
                const u32 left = static_cast<u32>(sent.size()) - at;
                const i64 n = net::SocketSendStream(writer_sock, sent.data() + at, left < 700 ? left : 700);
                if (n <= 0)
                    break;
                at += static_cast<u32>(n);
                std::this_thread::yield();
            }
        });
    std::vector<u8> got(sent.size());
    const i64 rc = Recv(sv[1], got.data(), got.size(), kWaitall);
    EXPECT_EQ(rc, i64{20000});
    // On a short return, drain so that the writer can finish.
    for (i64 at = rc; at > 0 && at < 20000;)
    {
        u8 sink[1500];
        const i64 n = Recv(sv[1], sink, sizeof(sink), 0);
        if (n <= 0)
            break;
        at += n;
    }
    writer.join();
    if (rc == 20000)
        EXPECT_EQ(std::memcmp(got.data(), sent.data(), sent.size()), 0);
    Close(sv[0]);
    Close(sv[1]);
}

void TestWaitallEndsAtEof()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kStream, sv));
    const std::vector<u8> sent = Pattern(2000);
    EXPECT_EQ(Send(sv[0], sent.data(), 1000), i64{1000});
    EXPECT_EQ(Send(sv[0], sent.data() + 1000, 1000), i64{1000});
    Close(sv[0]);
    std::vector<u8> got(3000);
    EXPECT_EQ(Recv(sv[1], got.data(), got.size(), kWaitall), i64{2000});
    EXPECT_EQ(std::memcmp(got.data(), sent.data(), sent.size()), 0);
    EXPECT_EQ(Recv(sv[1], got.data(), got.size(), kWaitall), i64{0});
    Close(sv[1]);
}

// A caught signal ends the call with the bytes so far; the rest stay queued.
void TestSignalEndsWaitall()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kStream, sv));
    const std::vector<u8> sent = Pattern(3000);
    for (u32 at = 0; at < 3000; at += 1000)
        EXPECT_EQ(Send(sv[0], sent.data() + at, 1000), i64{1000});
    std::vector<u8> got(8000);
    g_signal_pending = true;
    const i64 first = Recv(sv[1], got.data(), got.size(), kWaitall);
    g_signal_pending = false;
    EXPECT_TRUE(first > 0 && first < 3000);
    const i64 rest = Recv(sv[1], got.data() + first, got.size() - static_cast<u64>(first), kWaitall | kDontwait);
    EXPECT_EQ(rest, 3000 - first);
    EXPECT_EQ(std::memcmp(got.data(), sent.data(), sent.size()), 0);
    Close(sv[0]);
    Close(sv[1]);
}

// The signal arrives while the reader sleeps and the peer stays silent. On a
// kernel that does not notice, the peer hangs up after two seconds, so the
// test fails instead of hanging.
i64 ReadUntilSignal(u16 type, u32 queued, i64 (*receive)(i32 fd, u8* out))
{
    i32 sv[2];
    EXPECT_TRUE(Pair(type, sv));
    const std::vector<u8> sent = Pattern(1000);
    if (queued != 0)
        EXPECT_EQ(Send(sv[0], sent.data(), queued), i64{queued});
    std::vector<u8> got(4000);
    std::atomic<bool> done{false};
    i64 result = 0;
    std::thread reader(
        [&]
        {
            result = receive(sv[1], got.data());
            done = true;
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(30)); // take what is queued, then park
    EXPECT_FALSE(done.load());
    g_signal_pending = true;
    li::LinuxPollEventWake(); // as sending a signal does
    for (u32 i = 0; i < 2000 && !done.load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    const bool in_time = done.load();
    EXPECT_TRUE(in_time);
    if (!in_time)
        (void)net::SocketShutdown(g_fds[sv[1]].sock, 2);
    Close(sv[0]);
    reader.join();
    g_signal_pending = false;
    if (queued != 0)
        EXPECT_EQ(std::memcmp(got.data(), sent.data(), queued), 0);
    Close(sv[1]);
    return in_time ? result : i64{0};
}

void TestSignalEndsASleepingReceive()
{
    constexpr i64 kIntr = -4;
    const auto waitall = [](i32 fd, u8* out) { return Recv(fd, out, 4000, kWaitall); };
    const auto plain = [](i32 fd, u8* out) { return Recv(fd, out, 4000, 0); };
    const auto peek = [](i32 fd, u8* out) { return Recv(fd, out, 4000, kPeek); };
    const auto read = [](i32 fd, u8* out)
    { return li::SocketFdRead(g_fds[fd].sock, reinterpret_cast<u64>(out), 1500); };
    EXPECT_EQ(ReadUntilSignal(kStream, 1000, waitall), i64{1000});
    EXPECT_EQ(ReadUntilSignal(kStream, 0, waitall), kIntr);
    EXPECT_EQ(ReadUntilSignal(kStream, 0, plain), kIntr);
    EXPECT_EQ(ReadUntilSignal(kStream, 0, peek), kIntr);
    EXPECT_EQ(ReadUntilSignal(kStream, 0, read), kIntr);
    EXPECT_EQ(ReadUntilSignal(kDgram, 0, plain), kIntr);
    EXPECT_EQ(ReadUntilSignal(kDgram, 0, read), kIntr);
}

// An expired SO_RCVTIMEO is -EAGAIN for every receive call.
void ExpectTimeout(i32 fd)
{
    net::SocketSetRecvTimeout(g_fds[fd].sock, 5);
    char buf[8];
    EXPECT_EQ(Recv(fd, buf, sizeof(buf), 0), kAgain);
    EXPECT_EQ(li::SocketFdRead(g_fds[fd].sock, reinterpret_cast<u64>(buf), sizeof(buf)), kAgain);
    li::LinuxIovec iov{reinterpret_cast<u64>(buf), sizeof(buf)};
    li::LinuxMsghdr mh{};
    mh.msg_iov = reinterpret_cast<u64>(&iov);
    mh.msg_iovlen = 1;
    EXPECT_EQ(li::DoRecvmsg(static_cast<u64>(fd), reinterpret_cast<u64>(&mh), 0), kAgain);
}

void TestReceiveTimeout()
{
    for (u16 type : {kDgram, kStream})
    {
        i32 sv[2];
        EXPECT_TRUE(Pair(type, sv));
        EXPECT_FALSE(li::SocketFdHasReceiveTimeout(&g_proc, static_cast<u64>(sv[1])));
        ExpectTimeout(sv[1]);
        EXPECT_TRUE(li::SocketFdHasReceiveTimeout(&g_proc, static_cast<u64>(sv[1])));
        char buf[8];
        EXPECT_EQ(Send(sv[0], "abc", 3), i64{3});
        EXPECT_EQ(Recv(sv[1], buf, sizeof(buf), 0), i64{3});
        Close(sv[0]);
        Close(sv[1]);
    }
}

void TestTruncReturnsTheRealLength()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kDgram, sv));
    EXPECT_EQ(Send(sv[0], "0123456789", 10), i64{10});
    char buf[4]{};
    EXPECT_EQ(Recv(sv[1], buf, 4, kTrunc | kPeek | kDontwait), i64{10}); // size query
    EXPECT_EQ(Recv(sv[1], buf, 4, kTrunc | kDontwait), i64{10});
    EXPECT_EQ(std::memcmp(buf, "0123", 4), 0);
    EXPECT_EQ(Send(sv[0], "0123456789", 10), i64{10});
    EXPECT_EQ(Recv(sv[1], buf, 4, kDontwait), i64{4}); // without the flag: the copied length
    Close(sv[0]);
    Close(sv[1]);
}

struct Msg
{
    li::LinuxMsghdr mh{};
    li::LinuxIovec iov[3]{};
    char data[3][8]{};
    alignas(8) u8 control[32]{};

    Msg()
    {
        for (u32 i = 0; i < 3; ++i)
            iov[i] = {reinterpret_cast<u64>(data[i]), 2};
        mh.msg_iov = reinterpret_cast<u64>(iov);
        mh.msg_iovlen = 3;
        mh.msg_flags = 0xDEAD; // what the caller left there
    }
    i64 Recv(i32 fd, u64 flags) { return li::DoRecvmsg(static_cast<u64>(fd), reinterpret_cast<u64>(&mh), flags); }
};

void TestRecvmsgReportsTruncation()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kDgram, sv));
    EXPECT_EQ(Send(sv[0], "0123456789", 10), i64{10});
    EXPECT_EQ(Send(sv[0], "abc", 3), i64{3});
    Msg peeked;
    EXPECT_EQ(peeked.Recv(sv[1], kPeek | kDontwait), i64{6});
    EXPECT_EQ(u64{peeked.mh.msg_flags}, kTrunc);
    Msg cut;
    EXPECT_EQ(cut.Recv(sv[1], kTrunc | kDontwait), i64{10});
    EXPECT_EQ(u64{cut.mh.msg_flags}, kTrunc);
    EXPECT_EQ(std::memcmp(cut.data[2], "45", 3), 0);
    Msg whole;
    EXPECT_EQ(whole.Recv(sv[1], kDontwait), i64{3});
    EXPECT_EQ(u64{whole.mh.msg_flags}, u64{0});
    Close(sv[0]);
    Close(sv[1]);
}

void TestRecvmsgDescriptors()
{
    i32 carrier[2];
    i32 cargo[2];
    EXPECT_TRUE(Pair(kStream, carrier) && Pair(kStream, cargo));
    EXPECT_EQ(SendFds(carrier[0], cargo, 2), i64{1});

    // A peek neither takes the descriptors nor loses them.
    Msg peek;
    peek.mh.msg_control = reinterpret_cast<u64>(peek.control);
    peek.mh.msg_controllen = sizeof(peek.control);
    EXPECT_EQ(peek.Recv(carrier[1], kPeek | kDontwait), i64{1});
    EXPECT_EQ(peek.mh.msg_controllen, u64{0});

    // Room for one of the two: one arrives, and MSG_CTRUNC tells about the rest.
    Msg one;
    one.mh.msg_control = reinterpret_cast<u64>(one.control);
    one.mh.msg_controllen = sizeof(li::LinuxCmsghdr) + sizeof(i32);
    EXPECT_EQ(one.Recv(carrier[1], kDontwait), i64{1});
    EXPECT_EQ(u64{one.mh.msg_flags}, kCtrunc);
    li::LinuxCmsghdr ch{};
    std::memcpy(&ch, one.control, sizeof(ch));
    EXPECT_EQ(ch.cmsg_len, sizeof(li::LinuxCmsghdr) + sizeof(i32));
    if (ch.cmsg_len == sizeof(li::LinuxCmsghdr) + sizeof(i32))
    {
        i32 fd = -1;
        std::memcpy(&fd, one.control + sizeof(ch), sizeof(fd));
        EXPECT_EQ(g_fds[fd].sock, g_fds[cargo[0]].sock);
        Close(fd);
    }

    // No control buffer at all.
    EXPECT_EQ(SendFds(carrier[0], cargo, 1), i64{1});
    Msg none;
    EXPECT_EQ(none.Recv(carrier[1], kDontwait), i64{1});
    EXPECT_EQ(u64{none.mh.msg_flags}, kCtrunc);
    for (i32 fd : {carrier[0], carrier[1], cargo[0], cargo[1]})
        Close(fd);
    EXPECT_EQ(LiveSockets(), 0u);
    EXPECT_EQ(OfdsInUse(), 0u);
}

void TestRecvmsgWaitallScatters()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kStream, sv));
    const std::vector<u8> sent = Pattern(4000);
    for (u32 at = 0; at < 4000; at += 1000)
        EXPECT_EQ(Send(sv[0], sent.data() + at, 1000), i64{1000});
    std::vector<u8> a(1700);
    std::vector<u8> b(2300);
    Msg m;
    m.iov[0] = {reinterpret_cast<u64>(a.data()), a.size()};
    m.iov[1] = {0, 0};
    m.iov[2] = {reinterpret_cast<u64>(b.data()), b.size()};
    EXPECT_EQ(m.Recv(sv[1], kWaitall), i64{4000});
    a.insert(a.end(), b.begin(), b.end());
    EXPECT_EQ(std::memcmp(a.data(), sent.data(), sent.size()), 0);
    EXPECT_EQ(u64{m.mh.msg_flags}, u64{0});
    Close(sv[0]);
    Close(sv[1]);
}

void TestFlagsThatCannotBeIgnored()
{
    i32 sv[2];
    EXPECT_TRUE(Pair(kStream, sv));
    EXPECT_EQ(Send(sv[0], "data", 4), i64{4});
    char buf[8];
    EXPECT_EQ(Recv(sv[1], buf, sizeof(buf), kErrqueue | kDontwait), kAgain); // no error is ever queued
    Msg m;
    EXPECT_EQ(m.Recv(sv[1], kErrqueue | kDontwait), kAgain);
    EXPECT_EQ(Recv(sv[1], buf, sizeof(buf), kOob | kDontwait), i64{-95});
    EXPECT_EQ(Recv(sv[1], buf, sizeof(buf), kDontwait), i64{4});
    Close(sv[0]);
    Close(sv[1]);
}

// ---- TCP on the wire: the test plays the peer ------------------------------

const net::MacAddress kHostMac{{0x02, 0x00, 0x00, 0x00, 0x00, 0x05}};
const net::MacAddress kPeerMac{{0x52, 0x54, 0x00, 0x12, 0x34, 0x20}};
const net::Ipv4Address kHostIp{{10, 0, 0, 5}};
const net::Ipv4Address kPeerIp{{10, 0, 0, 20}};
constexpr u16 kPeerPort = 51000;
constexpr u16 kPort = 46000;
constexpr u8 kFin = 0x01;
constexpr u8 kSyn = 0x02;
constexpr u8 kPsh = 0x08;
constexpr u8 kAck = 0x10;

net::NetInterfaceBinding g_binding = net::kInvalidNetInterfaceBinding;
std::vector<std::vector<u8>> g_tx;

bool RecordTx(void*, u32, const void* frame, u64 len)
{
    const auto* p = static_cast<const u8*>(frame);
    g_tx.emplace_back(p, p + len);
    return true;
}

void Put16(u8* at, u32 v)
{
    at[0] = static_cast<u8>(v >> 8);
    at[1] = static_cast<u8>(v);
}
void Put32(u8* at, u32 v)
{
    Put16(at, v >> 16);
    Put16(at + 2, v);
}

void InjectTcp(u32 seq, u32 ack, u8 flags, const u8* data, u32 len)
{
    std::vector<u8> f(54 + len, 0);
    std::memcpy(f.data(), kHostMac.octets, 6);
    std::memcpy(f.data() + 6, kPeerMac.octets, 6);
    f[12] = 0x08;
    u8* ip = f.data() + 14;
    ip[0] = 0x45;
    Put16(ip + 2, 40 + len);
    ip[8] = 64;
    ip[9] = 6;
    std::memcpy(ip + 12, kPeerIp.octets, 4);
    std::memcpy(ip + 16, kHostIp.octets, 4);
    Put16(ip + 10, net::Ipv4HeaderChecksum(ip, 20));
    u8* tcp = ip + 20;
    Put16(tcp, kPeerPort);
    Put16(tcp + 2, kPort);
    Put32(tcp + 4, seq);
    Put32(tcp + 8, ack);
    tcp[12] = 0x50;
    tcp[13] = flags;
    Put16(tcp + 14, 0xFFFF);
    if (len != 0)
        std::memcpy(tcp + 20, data, len);
    u32 sum = 6 + 20 + len;
    for (u32 i = 12; i < 20; i += 2)
        sum += (u32{ip[i]} << 8) | ip[i + 1];
    for (u32 i = 0; i < 20 + len; ++i)
        sum += (i & 1) != 0 ? u32{tcp[i]} : u32{tcp[i]} << 8;
    while ((sum >> 16) != 0)
        sum = (sum & 0xFFFF) + (sum >> 16);
    Put16(tcp + 16, ~sum);
    net::NetStackInjectRx(g_binding, f.data(), f.size());
}

// A receive on the wire sleeps on its connection: the arriving segment wakes
// it, not the next tick. A signal ends the sleep too.
void TestWireReceiveSleeps(i32 fd, u32 iss)
{
    char buf[8]{};
    i64 got = 0;
    g_wake_only = true;
    std::thread reader([&] { got = Recv(fd, buf, sizeof(buf), 0); });
    while (g_parked == 0)
        std::this_thread::yield();
    InjectTcp(0x1006, iss + 1, kAck | kPsh, reinterpret_cast<const u8*>("wake"), 4);
    reader.join();
    g_wake_only = false;
    EXPECT_EQ(got, i64{4});
    EXPECT_EQ(std::memcmp(buf, "wake", 4), 0);

    std::thread interrupted([&] { got = Recv(fd, buf, sizeof(buf), 0); });
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    g_signal_pending = true;
    li::LinuxPollEventWake();
    interrupted.join();
    g_signal_pending = false;
    EXPECT_EQ(got, i64{-4});
}

void WaitUntilParked()
{
    for (u32 i = 0; i < 2000 && g_parked == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    EXPECT_TRUE(g_parked != 0);
}

// accept() on a listener without a client. `end` ends the wait; if it does not
// within two seconds, a client connects, so the test fails instead of hanging.
template <typename End> i64 AcceptUntil(End end)
{
    constexpr net::Ipv4Address kLoop{{127, 0, 0, 1}};
    constexpr u16 kAcceptPort = 7070;
    const i64 listener = li::DoSocket(2, kStream, 0);
    const u32 sock = g_fds[listener].sock;
    EXPECT_TRUE(net::SocketBind(sock, kLoop, kAcceptPort));
    EXPECT_EQ(li::DoListen(static_cast<u64>(listener), 4), i64{0});
    std::atomic<bool> done{false};
    i64 result = 0;
    std::thread server(
        [&]
        {
            result = li::DoAccept(static_cast<u64>(listener), 0, 0);
            done = true;
        });
    WaitUntilParked();
    const i32 client = net::SocketAlloc(net::kSocketDomainInet, net::kSocketTypeStream);
    end(static_cast<u32>(client), kLoop, kAcceptPort);
    for (u32 i = 0; i < 2000 && !done.load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    const bool in_time = done.load();
    EXPECT_TRUE(in_time);
    if (!in_time)
        (void)net::SocketConnect(static_cast<u32>(client), kLoop, kAcceptPort);
    server.join();
    if (result >= 0)
        Close(static_cast<i32>(result));
    net::SocketRelease(static_cast<u32>(client));
    Close(static_cast<i32>(listener));
    return in_time ? result : i64{-1000};
}

void TestAcceptSleeps()
{
    constexpr i64 kIntr = -4;
    // A sent signal and a kill end the wait.
    EXPECT_EQ(AcceptUntil(
                  [](u32, net::Ipv4Address, u16)
                  {
                      g_signal_pending = true;
                      li::LinuxPollEventWake();
                  }),
              kIntr);
    g_signal_pending = false;
    EXPECT_EQ(AcceptUntil(
                  [](u32, net::Ipv4Address, u16)
                  {
                      g_killed = true;
                      li::LinuxPollEventWake();
                  }),
              kIntr);
    g_killed = false;
    // A client ends it by its own wake, not by the next look.
    g_wake_only = true;
    EXPECT_TRUE(AcceptUntil([](u32 client, net::Ipv4Address ip, u16 port)
                            { EXPECT_TRUE(net::SocketConnect(client, ip, port)); }) >= 0);
    g_wake_only = false;
}

// socket(7): SO_RCVTIMEO bounds accept() too.
void TestAcceptTimeout()
{
    const i64 listener = li::DoSocket(2, kStream, 0);
    const u32 sock = g_fds[listener].sock;
    EXPECT_TRUE(net::SocketBind(sock, net::Ipv4Address{{127, 0, 0, 1}}, 7071));
    EXPECT_EQ(li::DoListen(static_cast<u64>(listener), 4), i64{0});
    net::SocketSetRecvTimeout(sock, 30);
    std::atomic<i64> got{1};
    std::thread server([&] { got = li::DoAccept(static_cast<u64>(listener), 0, 0); });
    for (u32 i = 0; i < 2000 && got.load() == 1; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    EXPECT_EQ(got.load(), kAgain);
    if (got.load() == 1)
    {
        const i32 client = net::SocketAlloc(net::kSocketDomainInet, net::kSocketTypeStream);
        (void)net::SocketConnect(static_cast<u32>(client), net::Ipv4Address{{127, 0, 0, 1}}, 7071);
    }
    server.join();
    Close(static_cast<i32>(listener));
}

void TestWireTcp()
{
    net::NetStackInit("net.static=10.0.0.5/24 net.static-iface=0");
    net::firewall::FwInit();
    net::firewall::FwSetDefaultPolicy(net::firewall::Direction::Ingress, net::firewall::Action::Allow);
    net::firewall::FwSetDefaultPolicy(net::firewall::Direction::Egress, net::firewall::Action::Allow);
    EXPECT_TRUE(net::NetStackBindInterfaceOwned(0, kHostMac, net::Ipv4Address{}, RecordTx, nullptr, &g_binding));
    net::ArpInsert(0, kPeerIp, kPeerMac);

    const i64 listener = li::DoSocket(2, kStream, 0);
    li::LinuxSockaddrIn sa{};
    sa.sin_family = 2;
    Put16(reinterpret_cast<u8*>(&sa.sin_port_be), kPort);
    EXPECT_EQ(li::DoBind(static_cast<u64>(listener), reinterpret_cast<u64>(&sa), sizeof(sa)), i64{0});
    EXPECT_EQ(li::DoListen(static_cast<u64>(listener), 4), i64{0});
    InjectTcp(0x1000, 0, kSyn, nullptr, 0);
    u32 iss = 0;
    bool answered = false;
    for (const std::vector<u8>& f : g_tx)
    {
        if (f.size() >= 54 && f[23] == 6 && (f[47] & (kSyn | kAck)) == (kSyn | kAck))
        {
            iss = (u32{f[38]} << 24) | (u32{f[39]} << 16) | (u32{f[40]} << 8) | f[41];
            answered = true;
        }
    }
    EXPECT_TRUE(answered);
    if (!answered)
        return;
    // The handshake of a client on the wire wakes a sleeping accept().
    i64 accepted = -1;
    g_wake_only = true;
    std::thread server([&] { accepted = li::DoAccept(static_cast<u64>(listener), 0, 0); });
    WaitUntilParked();
    InjectTcp(0x1001, iss + 1, kAck, nullptr, 0);
    server.join();
    g_wake_only = false;
    EXPECT_TRUE(accepted >= 0);
    if (accepted < 0)
        return;
    const i32 fd = static_cast<i32>(accepted);

    InjectTcp(0x1001, iss + 1, kAck | kPsh, reinterpret_cast<const u8*>("hello"), 5);
    ExpectPeekKeeps(fd, "hello");
    ExpectTimeout(fd);
    net::SocketSetRecvTimeout(g_fds[fd].sock, 0);
    TestWireReceiveSleeps(fd, iss);

    // Four segments of 1000 bytes answer one recv(4000, MSG_WAITALL).
    const std::vector<u8> sent = Pattern(4000);
    u32 seq = 0x100A;
    for (u32 at = 0; at < 4000; at += 1000, seq += 1000)
        InjectTcp(seq, iss + 1, kAck | kPsh, sent.data() + at, 1000);
    std::vector<u8> got(4000);
    const size_t tx_before = g_tx.size();
    EXPECT_EQ(Recv(fd, got.data(), got.size(), kPeek | kDontwait), i64{4000});
    EXPECT_EQ(std::memcmp(got.data(), sent.data(), sent.size()), 0);
    EXPECT_EQ(g_tx.size(), tx_before); // a peek frees no window to announce
    std::vector<u8> all(4000);
    EXPECT_EQ(Recv(fd, all.data(), all.size(), kWaitall), i64{4000});
    EXPECT_EQ(std::memcmp(all.data(), sent.data(), sent.size()), 0);

    // tcp(7): MSG_TRUNC throws the bytes away.
    InjectTcp(seq, iss + 1, kAck | kPsh, reinterpret_cast<const u8*>("skipkeep"), 8);
    char small[8] = "unused!";
    EXPECT_EQ(Recv(fd, small, 4, kTrunc | kDontwait), i64{4});
    EXPECT_EQ(std::string(small), std::string("unused!"));
    EXPECT_EQ(Recv(fd, small, 4, kDontwait), i64{4});
    EXPECT_EQ(std::memcmp(small, "keep", 4), 0);

    // End of stream: what is there, then 0; a peek agrees.
    InjectTcp(seq + 8, iss + 1, kAck | kPsh | kFin, reinterpret_cast<const u8*>("end"), 3);
    EXPECT_EQ(Recv(fd, small, 8, kPeek), i64{3});
    EXPECT_EQ(Recv(fd, small, 8, kWaitall), i64{3});
    EXPECT_EQ(Recv(fd, small, 8, kPeek), i64{0});
    Close(fd);
    Close(static_cast<i32>(listener));
}

void TestPeekUdp()
{
    for (u16 family : {u16{2}, u16{10}})
    {
        const i32 a = static_cast<i32>(li::DoSocket(family, kDgram, 0));
        const i32 b = static_cast<i32>(li::DoSocket(family, kDgram, 0));
        EXPECT_TRUE(a >= 0 && b >= 0);
        if (family == 2)
        {
            EXPECT_TRUE(net::SocketBind(g_fds[a].sock, net::Ipv4Address{{127, 0, 0, 1}}, 40300));
            EXPECT_TRUE(net::SocketConnect(g_fds[b].sock, net::Ipv4Address{{127, 0, 0, 1}}, 40300));
        }
        else
        {
            net::Ipv6Address loop{};
            loop.octets[15] = 1;
            EXPECT_TRUE(net::SocketBindV6(g_fds[a].sock, loop, 40301));
            EXPECT_TRUE(net::SocketConnectV6(g_fds[b].sock, loop, 40301));
        }
        ExpectTimeout(a);
        EXPECT_EQ(Send(b, "hello", 5), i64{5});
        ExpectPeekKeeps(a, "hello");
        Close(a);
        Close(b);
    }
}
} // namespace

int main()
{
    g_proc.pid = 7;
    TestPeekUnix();
    TestPeekIsNoPollEvent();
    TestBlockingPeekOfOneByte();
    TestPeekSeesMoreThanOneStage();
    TestWaitallBlocksUntilFull();
    TestWaitallEndsAtEof();
    TestSignalEndsWaitall();
    TestSignalEndsASleepingReceive();
    TestReceiveTimeout();
    TestTruncReturnsTheRealLength();
    TestRecvmsgReportsTruncation();
    TestRecvmsgDescriptors();
    TestRecvmsgWaitallScatters();
    TestFlagsThatCannotBeIgnored();
    TestAcceptSleeps();
    TestAcceptTimeout();
    TestWireTcp();
    TestPeekUdp();
    return ::duetos_host_test::finish_main("linux_recv_flags");
}
