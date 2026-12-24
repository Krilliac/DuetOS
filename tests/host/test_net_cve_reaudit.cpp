// Security re-audit of the network stack (wiki/networking/Network-Stack.md, Firewall-Roadmap.md).
//
// The real stack.cpp, firewall.cpp, ipv6.cpp, ipv6_wire.cpp, socket.cpp and sock_iocp.cpp, driven through their public
// entry points:
//   - connection tracking keeps the entries of flows that this host opened,
//   - a promoted denial never allows more than the packet that was denied,
//   - IPv4-mapped IPv6 addresses are not accepted from the wire,
//   - Router Advertisements follow RFC 4862 5.5.3 and cannot take the address table for good,
//   - a received frame is judged and delivered from one private copy,
//   - socket slots that change owner while a lock is down keep the new owner's state.

#include "host_test_helper.h"

#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "ipc/kevent.h"
#include "ipc/kobject.h"
#include "ipc/kwait_multi.h"
#include "ipc/pipe_pool.h"
#include "mm/paging.h"
#include "net/firewall.h"
#include "net/ipv6.h"
#include "net/ipv6_wire.h"
#include "net/socket.h"
#include "net/stack.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/iocp_syscall.h"
#include "subsystems/win32/sock_iocp.h"
#include "sync/spinlock.h"
#include "time/tick.h"

#include <cstring>
#include <memory>

using namespace duetos;
using namespace duetos::net;

// ---------------------------------------------------------------------------
// Pipe pool with the reference counts of the real one, and a hook that runs
// inside the first PipeAlloc of a connect (g_sock_lock is not held there).
// ---------------------------------------------------------------------------
namespace
{
struct FakePipe
{
    u32 read_refs = 0;
    u32 write_refs = 0;
};
constexpr u32 kFakePipes = 16;
FakePipe g_pipes[kFakePipes];
void (*g_on_pipe_alloc)() = nullptr;

u32 PipesInUse()
{
    u32 n = 0;
    for (const FakePipe& p : g_pipes)
        n += (p.read_refs != 0 || p.write_refs != 0) ? 1u : 0u;
    return n;
}

// Completion port and event stand-ins: only the reference counts matter.
ipc::IocpPort g_port{};
ipc::KEvent g_event{};
i32 g_port_associations = 0;
u32 g_posts = 0;
u32 g_event_sets = 0;
bool g_user_memory = false; // CopyFromUser reads host memory
} // namespace

namespace duetos::ipc
{
i32 PipeAlloc()
{
    if (g_on_pipe_alloc != nullptr)
    {
        void (*hook)() = g_on_pipe_alloc;
        g_on_pipe_alloc = nullptr;
        hook();
    }
    for (u32 i = 0; i < kFakePipes; ++i)
    {
        if (g_pipes[i].read_refs == 0 && g_pipes[i].write_refs == 0)
        {
            g_pipes[i] = FakePipe{1, 1};
            return static_cast<i32>(i);
        }
    }
    return -1;
}
void PipeReleaseRead(u32 idx)
{
    EXPECT_TRUE(idx < kFakePipes && g_pipes[idx].read_refs > 0);
    if (idx < kFakePipes && g_pipes[idx].read_refs > 0)
        --g_pipes[idx].read_refs;
}
void PipeReleaseWrite(u32 idx)
{
    EXPECT_TRUE(idx < kFakePipes && g_pipes[idx].write_refs > 0);
    if (idx < kFakePipes && g_pipes[idx].write_refs > 0)
        --g_pipes[idx].write_refs;
}
i64 PipeRead(u32, u64, u64)
{
    return -1;
}
i64 PipeWrite(u32, u64, u64)
{
    return -1;
}
i64 PipeReadKernel(u32, u8*, u64)
{
    return -1;
}
i64 PipeWriteKernel(u32, const u8*, u64)
{
    return -1;
}
i64 PipeTryReadKernel(u32, u8*, u64)
{
    return kPipeErrWouldBlock;
}
i64 PipeTryPeekKernel(u32, u64, u8*, u64)
{
    return kPipeErrWouldBlock;
}
i64 PipeTryWriteKernel(u32, const u8*, u64)
{
    return kPipeErrWouldBlock;
}
bool PipeReadReady(u32)
{
    return false;
}
bool PipeWriteReady(u32)
{
    return false;
}
void PipePollTokens(u32, u64* readable, u64* writable)
{
    *readable = 0;
    *writable = 0;
}
bool PipeWritersGone(u32)
{
    return false;
}

bool KObjectAcquire(KObject* obj)
{
    ++obj->refcount;
    return true;
}
void KObjectRelease(KObject* obj)
{
    EXPECT_TRUE(obj->refcount > 0);
    --obj->refcount;
}
KObject* HandleTableLookupRef(HandleTable&, Handle, KObjectType, u64)
{
    ++g_event.base.refcount;
    return &g_event.base;
}
bool IocpTryPost(IocpPort*, const IocpCompletion&)
{
    ++g_posts;
    return true;
}
void KEventSet(KEvent*)
{
    ++g_event_sets;
}
void KWaitListSignal(KWaitList*) {}
KMultiWaitResult KMultiWait(const KMultiWaitRequest&)
{
    return KMultiWaitResult{KMultiWaitStatus::TimedOut, 0};
}
} // namespace duetos::ipc

namespace duetos::mm
{
bool CopyFromUser(void* to, const void* from, u64 bytes)
{
    if (g_user_memory)
        std::memcpy(to, from, bytes);
    return g_user_memory;
}
} // namespace duetos::mm

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return time::TickCount();
}
} // namespace duetos::sched

namespace duetos::subsystems::win32
{
ipc::IocpPort* RetainIocpPortForProcess(core::Process*, u64, u64)
{
    ++g_port.base.refcount;
    return &g_port;
}
void IocpAdjustAssociationCount(ipc::IocpPort*, i32 delta)
{
    g_port_associations += delta;
}
} // namespace duetos::subsystems::win32

namespace
{
using firewall::Action;
using firewall::Direction;
using firewall::Proto;

constexpr u8 kFin = 0x01;
constexpr u8 kSyn = 0x02;
constexpr u8 kRst = 0x04;
constexpr u8 kAck = 0x10;
constexpr u64 kSecond = ipv6::kNdpTicksPerSecond;

constexpr MacAddress kHostMac{{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}};
constexpr MacAddress kPeerMac{{0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}};
constexpr Ipv4Address kHostIp{{10, 0, 0, 1}};
constexpr Ipv4Address kPeerIp{{10, 0, 0, 5}};
constexpr Ipv4Address kServerIp{{198, 51, 100, 7}};
constexpr Ipv4Address kOtherIp{{203, 0, 113, 9}};
constexpr Ipv6Address kHost6{{0x20, 0x01, 0x0D, 0xB8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
constexpr Ipv6Address kServer6{{0x20, 0x01, 0x0D, 0xB8, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}};
constexpr Ipv6Address kOther6{{0x20, 0x01, 0x0D, 0xB8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}};

NetInterfaceBinding g_binding = kInvalidNetInterfaceBinding;

bool DropTx(void*, u32, const void*, u64)
{
    return true;
}

void Bind()
{
    EXPECT_TRUE(NetStackBindInterfaceOwned(0, kHostMac, kHostIp, DropTx, nullptr, &g_binding));
}

void Unbind()
{
    EXPECT_EQ(NetStackUnbindInterface(g_binding, 100), NetInterfaceUnbindResult::Unbound);
}

// ---------------------------------------------------------------------------
// Firewall
// ---------------------------------------------------------------------------
Action Out(Ipv4Address peer, u16 local_port, u16 peer_port, u8 flags, Proto proto = Proto::Tcp)
{
    return firewall::FwEvaluate(Direction::Egress, proto, kHostIp, peer, local_port, peer_port, flags, nullptr);
}
Action In(Ipv4Address peer, u16 peer_port, u16 local_port, u8 flags, Proto proto = Proto::Tcp)
{
    return firewall::FwEvaluate(Direction::Ingress, proto, peer, kHostIp, peer_port, local_port, flags, nullptr);
}
Action Out6(const Ipv6Address& peer, u16 local_port, u16 peer_port, u8 flags, Proto proto = Proto::Tcp)
{
    return firewall::FwEvaluateV6(Direction::Egress, proto, kHost6, peer, local_port, peer_port, flags, nullptr);
}
Action In6(const Ipv6Address& peer, u16 peer_port, u16 local_port, u8 flags, Proto proto = Proto::Tcp)
{
    return firewall::FwEvaluateV6(Direction::Ingress, proto, peer, kHost6, peer_port, local_port, flags, nullptr);
}

firewall::Rule IngressRule(Action action, Proto proto, u16 port_lo, u16 port_hi)
{
    firewall::Rule r{};
    r.active = true;
    r.dir = Direction::Ingress;
    r.action = action;
    r.proto = proto;
    r.src_port = {0, 0xFFFFu};
    r.dst_port = {port_lo, port_hi};
    return r;
}

// Default-deny ingress with one open service, the setting in which the table matters.
void DenyIngressExcept(Proto proto, u16 port)
{
    firewall::FwInit();
    firewall::ConntrackReset();
    firewall::FwSetDefaultPolicy(Direction::Egress, Action::Allow);
    firewall::FwSetDefaultPolicy(Direction::Ingress, Action::Deny);
    EXPECT_TRUE(firewall::FwAdd(IngressRule(Action::Allow, proto, port, port)) < firewall::kFwMaxRules);
}

void OpenFlow(u16 local_port)
{
    EXPECT_EQ(Out(kServerIp, local_port, 443, kSyn), Action::Allow);
    EXPECT_EQ(In(kServerIp, 443, local_port, kSyn | kAck), Action::Allow);
}
void OpenFlow6(u16 local_port)
{
    EXPECT_EQ(Out6(kServer6, local_port, 443, kSyn), Action::Allow);
    EXPECT_EQ(In6(kServer6, 443, local_port, kSyn | kAck), Action::Allow);
}

void TestAnswersToInboundTrafficTakeNoEntry()
{
    // TCP: resets, handshake answers, and data of a connection that the peer opened.
    const u8 kAnswers[] = {kRst | kAck, kRst, kSyn | kAck, kAck, kFin | kAck};
    for (const u8 flags : kAnswers)
    {
        DenyIngressExcept(Proto::Tcp, 22);
        OpenFlow(50000);
        OpenFlow6(50001);
        for (u32 i = 0; i < 2 * firewall::kConntrackCap; ++i)
        {
            time::g_w2i_test_ticks += 1;
            EXPECT_EQ(Out(kOtherIp, 22, static_cast<u16>(40000 + i), flags), Action::Allow);
            EXPECT_EQ(Out6(kOther6, 22, static_cast<u16>(40000 + i), flags), Action::Allow);
        }
        EXPECT_EQ(In(kServerIp, 443, 50000, kAck), Action::Allow);
        EXPECT_EQ(In6(kServer6, 443, 50001, kAck), Action::Allow);
        // The rule, not an entry, keeps admitting the inbound side.
        EXPECT_EQ(In(kOtherIp, 40000, 22, kAck), Action::Allow);
        EXPECT_EQ(In6(kOther6, 40000, 22, kAck), Action::Allow);
    }

    // UDP has no flags to tell an answer by.
    DenyIngressExcept(Proto::Udp, 5353);
    OpenFlow(50000);
    OpenFlow6(50001);
    for (u32 i = 0; i < 2 * firewall::kConntrackCap; ++i)
    {
        time::g_w2i_test_ticks += 1;
        EXPECT_EQ(Out(kOtherIp, 5353, static_cast<u16>(40000 + i), 0, Proto::Udp), Action::Allow);
        EXPECT_EQ(Out6(kOther6, 5353, static_cast<u16>(40000 + i), 0, Proto::Udp), Action::Allow);
    }
    EXPECT_EQ(In(kServerIp, 443, 50000, kAck), Action::Allow);
    EXPECT_EQ(In6(kServer6, 443, 50001, kAck), Action::Allow);
}

void TestFullTableKeepsEstablishedFlows()
{
    // A burst of half-open, closing and datagram flows replaces its own kind first.
    DenyIngressExcept(Proto::Tcp, 22);
    OpenFlow(50000);
    OpenFlow6(50001);
    for (u32 i = 0; i < 2 * firewall::kConntrackCap; ++i)
    {
        time::g_w2i_test_ticks += 1;
        const u16 port = static_cast<u16>(20000 + i);
        EXPECT_EQ(Out(kOtherIp, port, 80, kSyn), Action::Allow);
        EXPECT_EQ(Out6(kOther6, port, 80, kSyn), Action::Allow);
        EXPECT_EQ(Out(kOtherIp, port, 53, 0, Proto::Udp), Action::Allow);
    }
    EXPECT_EQ(In(kServerIp, 443, 50000, kAck), Action::Allow);
    EXPECT_EQ(In6(kServer6, 443, 50001, kAck), Action::Allow);
    // The newest request can still be answered.
    const u16 last = static_cast<u16>(20000 + 2 * firewall::kConntrackCap - 1);
    EXPECT_EQ(In(kOtherIp, 53, last, 0, Proto::Udp), Action::Allow);

    // A table full of established flows gives way to a new one: the longest idle flow goes, the rest stay.
    firewall::ConntrackReset();
    for (u32 i = 0; i < firewall::kConntrackCap; ++i)
    {
        time::g_w2i_test_ticks += 1;
        OpenFlow(static_cast<u16>(30000 + i));
    }
    time::g_w2i_test_ticks += 1;
    OpenFlow(31000);
    EXPECT_EQ(In(kServerIp, 443, 30000, kAck), Action::Deny);
    EXPECT_EQ(In(kServerIp, 443, 30001, kAck), Action::Allow);
    EXPECT_EQ(In(kServerIp, 443, 31000, kAck), Action::Allow);

    // Expired entries are used before any live one is replaced.
    firewall::ConntrackReset();
    for (u32 i = 0; i + 1 < firewall::kConntrackCap; ++i)
        EXPECT_EQ(Out(kOtherIp, static_cast<u16>(20000 + i), 80, kSyn), Action::Allow);
    time::g_w2i_test_ticks += (firewall::kConntrackTtlNewSecs + 1) * 100u;
    EXPECT_EQ(Out(kServerIp, 50000, 443, kSyn), Action::Allow);
    const u64 evictions = firewall::FwStatsRead().conntrack_evictions;
    EXPECT_EQ(Out(kServerIp, 50001, 443, kSyn), Action::Allow);
    EXPECT_EQ(firewall::FwStatsRead().conntrack_evictions, evictions);
    EXPECT_EQ(In(kServerIp, 443, 50000, kSyn | kAck), Action::Allow);
}

void TestTrackingStillAdmitsReturnTraffic()
{
    DenyIngressExcept(Proto::Tcp, 22);
    // An idle flow whose entry ran out is picked up again when this host sends.
    OpenFlow(50000);
    time::g_w2i_test_ticks += (firewall::kConntrackTtlEstSecs + 1) * 100u;
    EXPECT_EQ(In(kServerIp, 443, 50000, kAck), Action::Deny);
    EXPECT_EQ(Out(kServerIp, 50000, 443, kAck), Action::Allow);
    EXPECT_EQ(In(kServerIp, 443, 50000, kAck), Action::Allow);
    // A reset or a handshake answer that belongs to no flow opens nothing.
    EXPECT_EQ(Out(kOtherIp, 50100, 80, kRst | kAck), Action::Allow);
    EXPECT_EQ(In(kOtherIp, 80, 50100, kAck), Action::Deny);
    EXPECT_EQ(Out(kOtherIp, 50101, 80, kSyn | kAck), Action::Allow);
    EXPECT_EQ(In(kOtherIp, 80, 50101, kAck), Action::Deny);
    // An explicit ingress deny decides before connection tracking does.
    EXPECT_TRUE(firewall::FwAdd(IngressRule(Action::Deny, Proto::Tcp, 50200, 50200)) < firewall::kFwMaxRules);
    EXPECT_EQ(Out(kServerIp, 50200, 443, kSyn), Action::Allow);
    EXPECT_EQ(In(kServerIp, 443, 50200, kSyn | kAck), Action::Deny);
}

void TestPromotedDenialIsExact()
{
    firewall::FwInit();
    firewall::ConntrackReset();
    firewall::FwSetDefaultPolicy(Direction::Ingress, Action::Deny);
    // The log line of a protocol that no rule can name.
    EXPECT_EQ(In(kPeerIp, 0, 0, 0, Proto::Any), Action::Deny);
    u32 idx = 0;
    EXPECT_FALSE(firewall::FwExceptionFromDenial(firewall::FwLogTotalCount(), &idx));
    EXPECT_EQ(firewall::FwExceptionCount(), 0u);
    EXPECT_EQ(In(kPeerIp, 40000, 22, kSyn), Action::Deny);
    EXPECT_EQ(In(kPeerIp, 40000, 53, 0, Proto::Udp), Action::Deny);
    EXPECT_EQ(In(kPeerIp, 0, 0, 0, Proto::Icmp), Action::Deny);

    // ICMP, TCP and UDP lines are still promoted, each for its own protocol only.
    EXPECT_EQ(In(kPeerIp, 0, 0, 0, Proto::Icmp), Action::Deny);
    EXPECT_TRUE(firewall::FwExceptionFromDenial(firewall::FwLogTotalCount(), &idx));
    EXPECT_EQ(In(kPeerIp, 0, 0, 0, Proto::Icmp), Action::Allow);
    EXPECT_EQ(In(kPeerIp, 40000, 22, kSyn), Action::Deny);
    EXPECT_TRUE(firewall::FwExceptionFromDenial(firewall::FwLogTotalCount(), &idx));
    EXPECT_EQ(In(kPeerIp, 40000, 22, kSyn), Action::Allow);
    EXPECT_EQ(In(kPeerIp, 40000, 23, kSyn), Action::Deny);
    EXPECT_EQ(In(kPeerIp, 40000, 22, 0, Proto::Udp), Action::Deny);
    firewall::FwInit();
    firewall::FwSetDefaultPolicy(Direction::Ingress, Action::Allow);
}

// ---------------------------------------------------------------------------
// IPv6 ingress
// ---------------------------------------------------------------------------
u64 BuildUdp6(u8* frame, const Ipv6Address& src, const Ipv6Address& dst, u16 dport)
{
    std::memcpy(frame, kHostMac.octets, 6);
    std::memcpy(frame + 6, kPeerMac.octets, 6);
    frame[12] = 0x86;
    frame[13] = 0xDD;
    u8 udp[12] = {0xC0, 0x01, static_cast<u8>(dport >> 8), static_cast<u8>(dport), 0, 12, 0, 0, 'd', 'a', 't', 'a'};
    const u16 ck = Ipv6PseudoChecksum(src, dst, 17, udp, sizeof(udp));
    udp[6] = static_cast<u8>(ck >> 8);
    udp[7] = static_cast<u8>(ck);
    const u64 hlen = Ipv6HeaderBuild(frame + 14, src, dst, 17, sizeof(udp), 64);
    std::memcpy(frame + 14 + hlen, udp, sizeof(udp));
    return 14 + hlen + sizeof(udp);
}

i64 Receive(i32 sock)
{
    u8 buf[64] = {};
    u32 len = 0;
    Ipv6Address src{};
    u16 port = 0;
    return SocketRecvDgramExV6(static_cast<u32>(sock), buf, sizeof(buf), &len, &src, &port, true);
}

void TestMappedAddressesAreNotAcceptedFromTheWire()
{
    Bind();
    firewall::FwInit();
    firewall::FwSetDefaultPolicy(Direction::Ingress, Action::Allow);
    const i32 sock = SocketAlloc(kSocketDomainInet6, kSocketTypeDgram);
    EXPECT_TRUE(sock >= 0);
    EXPECT_TRUE(SocketBindV6(static_cast<u32>(sock), Ipv6Address{}, 5000));
    const Ipv6Address us = Ipv6InterfaceLinkLocal(0);
    const Ipv6Address peer = ipv6::DeriveLinkLocalFromMac(kPeerMac);
    const Ipv6Address mapped_peer = Ipv6AddressFromV4Mapped(kPeerIp);
    const Ipv6Address mapped_us = Ipv6AddressFromV4Mapped(kHostIp);
    u8 frame[128] = {};

    NetStackInjectRx(0, frame, BuildUdp6(frame, peer, us, 5000));
    EXPECT_EQ(Receive(sock), 4);
    // Source, destination, both: whatever the firewall would have said about the IPv4 address.
    NetStackInjectRx(0, frame, BuildUdp6(frame, mapped_peer, us, 5000));
    EXPECT_EQ(Receive(sock), -11);
    NetStackInjectRx(0, frame, BuildUdp6(frame, peer, mapped_us, 5000));
    EXPECT_EQ(Receive(sock), -11);
    NetStackInjectRx(0, frame, BuildUdp6(frame, mapped_peer, mapped_us, 5000));
    EXPECT_EQ(Receive(sock), -11);
    // One bit away from the mapped prefix is an ordinary address.
    Ipv6Address near = mapped_peer;
    near.octets[9] = 1;
    NetStackInjectRx(0, frame, BuildUdp6(frame, near, us, 5000));
    EXPECT_EQ(Receive(sock), 4);
    SocketRelease(static_cast<u32>(sock));
    Unbind();
}

// ---------------------------------------------------------------------------
// Address autoconfiguration
// ---------------------------------------------------------------------------
Ipv6Address Prefix(u8 n)
{
    return Ipv6Address{{0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, n, 0, 0, 0, 0, 0, 0, 0, 0}};
}
Ipv6Address Router(u8 n)
{
    return Ipv6Address{{0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n}};
}
Ipv6Address AddressOn(u8 n)
{
    return ipv6::DeriveSlaacAddress(Prefix(n), kHostMac);
}

ipv6::RouterAdvertisement Ra(u8 router, u16 router_lifetime, u8 first_prefix, u32 prefixes, u32 valid, u32 preferred)
{
    ipv6::RouterAdvertisement ra{};
    ra.router_ip = Router(router);
    ra.router_lifetime = router_lifetime;
    ra.prefix_count = prefixes;
    for (u32 i = 0; i < prefixes; ++i)
        ra.prefixes[i] =
            ipv6::RaPrefixInfo{Prefix(static_cast<u8>(first_prefix + i)), 64u, true, true, valid, preferred};
    return ra;
}

void TestTwoHourRule()
{
    constexpr u32 kInfinite = 0xFFFFFFFFu;
    constexpr u64 kTwoHours = 7200 * kSecond;
    struct Case
    {
        u32 have;       // valid lifetime that the address has, seconds
        u32 advertised; // valid lifetime of the second advertisement
        u32 left;       // what RFC 4862 5.5.3 (e) leaves
    };
    const Case kCases[] = {
        {86400, 0, 7200},
        {86400, 1, 7200},
        {86400, 7199, 7200},
        {86400, 7200, 7200},
        {86400, 7201, 7201},
        {86400, 172800, 172800},
        {7201, 0, 7200},
        {7200, 0, 7200},
        {7200, 7199, 7200},
        {600, 0, 600},
        {600, 599, 600},
        {600, 601, 601},
        {600, 7200, 7200},
        {kInfinite, 0, 7200},
        {kInfinite, 7201, 7201},
        {600, kInfinite, kInfinite},
        {kInfinite, kInfinite, kInfinite},
    };
    for (const Case& c : kCases)
    {
        ipv6::SlaacTable t{};
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, 1, c.have, c.have), 1000));
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 0, 1, 1, c.advertised, 0), 1000));
        if (c.left == kInfinite)
        {
            EXPECT_TRUE(t.HasAddress(0, AddressOn(1), ~u64(0) - 1));
            continue;
        }
        EXPECT_TRUE(t.HasAddress(0, AddressOn(1), 1000 + c.left * kSecond - 1));
        EXPECT_FALSE(t.HasAddress(0, AddressOn(1), 1000 + c.left * kSecond));
    }

    // Repeating the advertisement does not extend or shorten the last two hours.
    ipv6::SlaacTable t{};
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, 1, 86400, 86400), 0));
    for (u64 now = 0; now < kTwoHours; now += 600 * kSecond)
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 0, 1, 1, 0, 0), now));
    EXPECT_TRUE(t.HasAddress(0, AddressOn(1), kTwoHours - 1));
    EXPECT_FALSE(t.HasAddress(0, AddressOn(1), kTwoHours));

    // A prefix that is not in use is not configured by a zero lifetime.
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 2, 1, 0, 0), 0));
    EXPECT_FALSE(t.HasAddress(0, AddressOn(2), 0));
}

void TestDeprecatedAddressIsTheLastChoice()
{
    // RFC 4862 5.5.4, RFC 6724 rule 3: withdrawn means deprecated at once, and avoided while another address is good.
    ipv6::SlaacTable t{};
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, 2, 86400, 86400), 0));
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, 1, 0, 0), 100));
    Ipv6Address on_link = Prefix(1);
    on_link.octets[15] = 0x99;
    Ipv6Address src{};
    EXPECT_TRUE(t.SelectSourceAddress(0, on_link, Router(9), 100, &src));
    EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(2)));
    EXPECT_TRUE(t.SelectSourceAddress(0, kServer6, Router(9), 100, &src));
    EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(2)));
    // With nothing better, a deprecated address still carries traffic.
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 2, 1, 0, 0), 100));
    EXPECT_TRUE(t.SelectSourceAddress(0, on_link, Router(9), 100, &src));
    EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(1)));
}

void TestOneRouterCannotKeepTheTable()
{
    constexpr u32 kForever = 0xFFFFFFFFu;
    // Four prefixes that never expire, before the network's own router is heard. The router lifetime of the first
    // sender makes no difference, nor does it matter if the four came from four senders.
    for (const u16 first_lifetime : {u16(0), u16(1800), u16(0xFFFF)})
    {
        ipv6::SlaacTable t{};
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, first_lifetime, 10, 4, kForever, kForever), 100));
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 14400), 200));
        EXPECT_TRUE(t.HasAddress(0, AddressOn(1), 200));
    }
    {
        ipv6::SlaacTable t{};
        for (u8 i = 0; i < 4; ++i)
            EXPECT_TRUE(t.ApplyRa(0, kHostMac,
                                  Ra(static_cast<u8>(10 + i), 0, static_cast<u8>(10 + i), 1, kForever, kForever), 100));
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 14400), 200));
        EXPECT_TRUE(t.HasAddress(0, AddressOn(1), 200));
    }

    // The other way round: the address that was there first stays, even when it was refreshed since.
    ipv6::SlaacTable t{};
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 14400), 100));
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(3, 1800, 10, 4, kForever, kForever), 200));
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 14400), 300));
    for (u8 router = 4; router < 12; ++router)
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(router, 1800, static_cast<u8>(router * 10), 4, kForever, kForever), 400));
    EXPECT_TRUE(t.HasAddress(0, AddressOn(1), 400));
    // A sender that is no router replaces nothing.
    ipv6::SlaacAddressEntry before[ipv6::kSlaacTableSlots] = {};
    ipv6::SlaacAddressEntry after[ipv6::kSlaacTableSlots] = {};
    EXPECT_EQ(t.SnapshotAddresses(0, 400, before, ipv6::kSlaacTableSlots), ipv6::kSlaacTableSlots);
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(20, 0, 200, 4, kForever, kForever), 500));
    EXPECT_EQ(t.SnapshotAddresses(0, 500, after, ipv6::kSlaacTableSlots), ipv6::kSlaacTableSlots);
    for (u32 i = 0; i < ipv6::kSlaacTableSlots; ++i)
        EXPECT_TRUE(Ipv6AddressEqual(before[i].address, after[i].address));
}

// Every address of prefixes first .. first + count - 1 is there.
bool HasAll(const ipv6::SlaacTable& t, u8 first, u32 count, u64 now)
{
    for (u32 i = 0; i < count; ++i)
        if (!t.HasAddress(0, AddressOn(static_cast<u8>(first + i)), now))
            return false;
    return true;
}

void TestHostileRouterTakesNoAddressInUse()
{
    constexpr u32 kForever = 0xFFFFFFFFu;
    for (u32 real = 1; real <= 4; ++real)
    {
        for (const bool deprecated_first : {false, true})
        {
            ipv6::SlaacTable t{};
            EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, real, 86400, 14400), 100));
            EXPECT_TRUE(HasAll(t, 1, real, 100));
            // One advertisement can deprecate every address (5.5.3 (e) always takes the preferred lifetime). That
            // must not turn them into victims.
            if (deprecated_first)
                EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(50, 1800, 1, real, 86400, 0), 150));
            EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(50, 1800, 100, 4, kForever, kForever), 200));
            EXPECT_TRUE(HasAll(t, 1, real, 200));
            // The same host under many source addresses, in one tick and later.
            for (u8 i = 0; i < 20; ++i)
                EXPECT_TRUE(t.ApplyRa(
                    0, kHostMac, Ra(static_cast<u8>(60 + i), 1800, static_cast<u8>(110 + 4 * i), 4, kForever, kForever),
                    200u + i / 10u));
            EXPECT_TRUE(HasAll(t, 1, real, 300));
        }
    }
}

void TestThreeRoutersShareTheTable()
{
    // Nobody hostile: default routers with two, two and one prefixes. No address in use may be dropped, in any order.
    const u8 kFirst[] = {1, 3, 5};
    const u32 kCount[] = {2, 2, 1};
    const u32 kOrders[][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    for (const auto& order : kOrders)
    {
        ipv6::SlaacTable t{};
        u32 dropped = 0;
        for (u32 round = 0; round < 20; ++round)
        {
            for (const u32 r : order)
            {
                const u64 now = 100u + round * 200u * kSecond;
                bool before[6] = {};
                for (u8 p = 1; p <= 5; ++p)
                    before[p] = t.HasAddress(0, AddressOn(p), now);
                EXPECT_TRUE(
                    t.ApplyRa(0, kHostMac, Ra(static_cast<u8>(r + 1), 1800, kFirst[r], kCount[r], 86400, 14400), now));
                for (u8 p = 1; p <= 5; ++p)
                    dropped += (before[p] && !t.HasAddress(0, AddressOn(p), now)) ? 1u : 0u;
            }
        }
        EXPECT_EQ(dropped, 0u);
        for (u32 r = 0; r < 3; ++r)
            EXPECT_TRUE(t.HasAddress(0, AddressOn(kFirst[r]), 100u + 19u * 200u * kSecond));
    }
}

void TestForgedSenderDoesNotShutTheRouterOut()
{
    constexpr u32 kForever = 0xFFFFFFFFu;
    // The source address of an advertisement proves nothing: these claim to come from the network's own router. What
    // that router announces later must still find a place.
    for (u32 forged = 1; forged <= 3; ++forged)
    {
        ipv6::SlaacTable t{};
        for (u32 i = 0; i < forged; ++i)
            EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, static_cast<u8>(100 + 4 * i), 4, kForever, kForever), 100));
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, 1, 86400, 14400), 200));
        EXPECT_TRUE(t.HasAddress(0, AddressOn(1), 200));
        // Traffic leaves from the prefix that this router announced last, not from one it was once said to announce.
        Ipv6Address src{};
        EXPECT_TRUE(t.SelectSourceAddress(0, kServer6, Router(9), 200, &src));
        EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(1)));
    }
    {
        // Two prefixes in one advertisement are equals: the first configured is used, before and after a refresh.
        ipv6::SlaacTable t{};
        for (const u64 now : {100u, 200u})
        {
            Ipv6Address src{};
            EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, 2, 86400, 14400), now));
            EXPECT_TRUE(t.SelectSourceAddress(0, kServer6, Router(9), now, &src));
            EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(1)));
        }
    }

    // Renumbering while strangers fill the table: the old prefix is announced as deprecated beside the new one.
    for (const bool old_first : {false, true})
    {
        ipv6::SlaacTable t{};
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(50, 1800, 100, 4, kForever, kForever), 100));
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 1, 1, 86400, 14400), 200));
        ipv6::RouterAdvertisement ra = Ra(1, 1800, 1, 2, 86400, 14400);
        ra.prefixes[0].preferred_lifetime = 0;
        if (!old_first)
        {
            const ipv6::RaPrefixInfo old = ra.prefixes[0];
            ra.prefixes[0] = ra.prefixes[1];
            ra.prefixes[1] = old;
        }
        EXPECT_TRUE(t.ApplyRa(0, kHostMac, ra, 300));
        EXPECT_TRUE(t.HasAddress(0, AddressOn(2), 300));
    }
}

void TestAnySequenceOfAdvertisementsKeepsTheFirstFour()
{
    // 60000 arbitrary advertisements from few routers and prefixes, so that they collide. An address that found one of
    // the first four places leaves only when its valid lifetime ends; a single advertisement drops one address at most.
    u32 seed = 0x2545F491u;
    const auto next = [&seed](u32 bound)
    {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        return seed % bound;
    };
    constexpr u8 kPrefixes = 12;
    const u32 kLifetimes[] = {0, 1, 60, 7200, 7201, 0xFFFFFFFFu};
    u32 took_over = 0;
    for (u32 run = 0; run < 300; ++run)
    {
        ipv6::SlaacTable t{};
        bool first_four[kPrefixes + 1] = {};
        u64 now = 0;
        for (u32 step = 0; step < 200; ++step)
        {
            now += next(3) * (next(50) == 0 ? 7300u * kSecond : next(20) * kSecond);
            bool before[kPrefixes + 1] = {};
            u32 live = 0;
            for (u8 p = 1; p <= kPrefixes; ++p)
            {
                before[p] = t.HasAddress(0, AddressOn(p), now);
                live += before[p] ? 1u : 0u;
                first_four[p] = first_four[p] && before[p]; // expired by itself
            }
            ipv6::RouterAdvertisement ra = Ra(static_cast<u8>(1 + next(4)), next(4) == 0 ? 0 : 1800, 1, next(5), 0, 0);
            for (u32 i = 0; i < ra.prefix_count; ++i)
            {
                ra.prefixes[i].prefix = Prefix(static_cast<u8>(1 + next(kPrefixes)));
                ra.prefixes[i].valid_lifetime = kLifetimes[next(6)];
                ra.prefixes[i].preferred_lifetime = next(3) == 0 ? 0u : ra.prefixes[i].valid_lifetime;
            }
            EXPECT_TRUE(t.ApplyRa(0, kHostMac, ra, now));
            u32 dropped = 0;
            u32 after = 0;
            for (u8 p = 1; p <= kPrefixes; ++p)
            {
                const bool has = t.HasAddress(0, AddressOn(p), now);
                after += has ? 1u : 0u;
                dropped += (before[p] && !has) ? 1u : 0u;
                EXPECT_FALSE(first_four[p] && !has);
            }
            // Places are given in the order of the options, so the newcomers up to a total of four are "first".
            for (u32 i = 0; i < ra.prefix_count; ++i)
            {
                const u8 p = ra.prefixes[i].prefix.octets[7];
                if (!before[p] && live < 4 && t.HasAddress(0, AddressOn(p), now))
                {
                    before[p] = true;
                    first_four[p] = true;
                    ++live;
                }
            }
            EXPECT_TRUE(dropped <= 1);
            EXPECT_TRUE(after <= 5);
            took_over += dropped;
        }
    }
    EXPECT_TRUE(took_over > 100); // the sequences did reach the full table
}

void TestSourceComesFromTheRouterInUse()
{
    constexpr u32 kForever = 0xFFFFFFFFu;
    // RFC 6724 rule 5.5: a destination behind the default router is reached from a prefix which that router
    // announced. Prefixes that another sender put into the table first must not carry the host's traffic.
    ipv6::SlaacTable t{};
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(1, 1800, 10, 4, kForever, kForever), 100));
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 14400), 200));
    Ipv6Address src{};
    EXPECT_TRUE(t.SelectSourceAddress(0, kServer6, Router(9), 200, &src));
    EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(1)));
    // A peer on one of the other prefixes is on-link there and still reached from that prefix.
    Ipv6Address on_link = Prefix(10);
    on_link.octets[15] = 0x99;
    EXPECT_TRUE(t.SelectSourceAddress(0, on_link, Router(9), 200, &src));
    EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(10)));
    // The router's own refresh of its prefix changes nothing.
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 14400), 300));
    EXPECT_TRUE(t.SelectSourceAddress(0, kServer6, Router(9), 300, &src));
    EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(1)));
    // Rule 3 comes first: once the router's prefix is deprecated, a preferred address is used.
    EXPECT_TRUE(t.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 0), 400));
    EXPECT_TRUE(t.SelectSourceAddress(0, kServer6, Router(9), 400, &src));
    EXPECT_FALSE(Ipv6AddressEqual(src, AddressOn(1)));
    EXPECT_TRUE(t.HasAddress(0, src, 400));

    // A router whose lifetime ran out, or that said it is none, is no reason: any good address, as before.
    for (const bool resigned : {false, true})
    {
        ipv6::SlaacTable u{};
        EXPECT_TRUE(u.ApplyRa(0, kHostMac, Ra(1, 0, 10, 3, kForever, kForever), 100));
        EXPECT_TRUE(u.ApplyRa(0, kHostMac, Ra(2, 1800, 1, 1, 86400, 86400), 200));
        u64 now = 200 + 1800 * kSecond - 1;
        EXPECT_TRUE(u.SelectSourceAddress(0, kServer6, Router(9), now, &src));
        EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(1)));
        if (resigned)
            EXPECT_TRUE(u.ApplyRa(0, kHostMac, Ra(2, 0, 1, 0, 0, 0), now));
        else
            now += 1;
        EXPECT_TRUE(u.SelectSourceAddress(0, kServer6, Router(9), now, &src));
        EXPECT_TRUE(Ipv6AddressEqual(src, AddressOn(10)));
    }
}

void TestUnbindForgetsTheNetwork()
{
    Bind();
    const Ipv6Address all_nodes{{0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}};
    ipv6::RouterAdvertisement ra = Ra(0, 1800, 1, 1, 0xFFFFFFFFu, 0xFFFFFFFFu);
    u8 frame[192] = {};
    usize len = 0;
    EXPECT_TRUE(ipv6::BuildRouterAdvertisementFrame(kPeerMac, ipv6::DeriveMulticastMac(all_nodes),
                                                    ipv6::DeriveLinkLocalFromMac(kPeerMac), all_nodes, ra, frame,
                                                    sizeof(frame), &len));
    NetStackInjectRx(0, frame, len);
    EXPECT_TRUE(Ipv6InterfaceHasAddress(0, AddressOn(1)));
    Unbind();
    Bind();
    EXPECT_FALSE(Ipv6InterfaceHasAddress(0, AddressOn(1)));
    ipv6::SlaacInterfaceState st{};
    EXPECT_TRUE(ipv6::GlobalSlaacGetInterfaceState(0, &st));
    EXPECT_FALSE(st.has_default_router);
    Unbind();
}

// ---------------------------------------------------------------------------
// Received frame against a device that still writes to it
// ---------------------------------------------------------------------------
u8 g_dma[1600];
u64 g_checked_before = 0;
bool g_in_hook = false;
u32 g_rewrites = 0;

// Runs after every lock release. The first one that follows the firewall's verdict is the device's chance.
void RewriteAfterVerdict()
{
    if (g_in_hook)
        return;
    g_in_hook = true;
    if (firewall::FwStatsRead().ingress_checked != g_checked_before && g_rewrites == 0)
    {
        g_dma[14 + 20 + 2] = static_cast<u8>(9999 >> 8);
        g_dma[14 + 20 + 3] = static_cast<u8>(9999 & 0xFF);
        ++g_rewrites;
    }
    g_in_hook = false;
}

u64 BuildUdp4(u8* frame, u16 dport, u16 payload)
{
    std::memset(frame, 0, 14 + 28);
    std::memcpy(frame, kHostMac.octets, 6);
    std::memcpy(frame + 6, kPeerMac.octets, 6);
    frame[12] = 0x08;
    u8* ip = frame + 14;
    const u16 total = static_cast<u16>(28 + payload);
    ip[0] = 0x45;
    ip[2] = static_cast<u8>(total >> 8);
    ip[3] = static_cast<u8>(total);
    ip[8] = 64;
    ip[9] = 17;
    std::memcpy(ip + 12, kPeerIp.octets, 4);
    std::memcpy(ip + 16, kHostIp.octets, 4);
    const u16 ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = static_cast<u8>(ck >> 8);
    ip[11] = static_cast<u8>(ck);
    u8* udp = ip + 20;
    udp[0] = 0xC0;
    udp[2] = static_cast<u8>(dport >> 8);
    udp[3] = static_cast<u8>(dport);
    udp[4] = static_cast<u8>((8 + payload) >> 8);
    udp[5] = static_cast<u8>(8 + payload);
    for (u32 i = 0; i < payload; ++i)
        udp[8 + i] = static_cast<u8>(i);
    return 14u + total;
}

void TestFrameIsJudgedAndDeliveredFromOneCopy()
{
    Bind();
    firewall::FwInit();
    firewall::FwSetDefaultPolicy(Direction::Ingress, Action::Allow);
    EXPECT_TRUE(firewall::FwAdd(IngressRule(Action::Deny, Proto::Udp, 9999, 9999)) < firewall::kFwMaxRules);
    const i32 open = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    const i32 blocked = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    EXPECT_TRUE(open >= 0 && blocked >= 0);
    EXPECT_TRUE(SocketBind(static_cast<u32>(open), Ipv4Address{}, 5300));
    EXPECT_TRUE(SocketBind(static_cast<u32>(blocked), Ipv4Address{}, 9999));

    const u64 len = BuildUdp4(g_dma, 5300, 4);
    g_checked_before = firewall::FwStatsRead().ingress_checked;
    sync::g_host_after_release = RewriteAfterVerdict;
    NetStackInjectRx(g_binding, g_dma, len);
    sync::g_host_after_release = nullptr;
    EXPECT_EQ(g_rewrites, 1u);

    u8 buf[1500] = {};
    u32 got = 0;
    EXPECT_EQ(
        SocketRecvDgramEx(static_cast<u32>(blocked), buf, sizeof(buf), &got, nullptr, nullptr, nullptr, nullptr, true),
        -11);
    EXPECT_EQ(
        SocketRecvDgramEx(static_cast<u32>(open), buf, sizeof(buf), &got, nullptr, nullptr, nullptr, nullptr, true), 4);

    // The largest frame arrives whole; one byte more is refused before it is copied.
    const u64 largest = BuildUdp4(g_dma, 5300, 1472);
    EXPECT_EQ(largest, kEthFrameMaxBytes);
    NetStackInjectRx(g_binding, g_dma, largest);
    EXPECT_EQ(
        SocketRecvDgramEx(static_cast<u32>(open), buf, sizeof(buf), &got, nullptr, nullptr, nullptr, nullptr, true),
        1472);
    EXPECT_EQ(buf[1471], static_cast<u8>(1471));
    NetStackInjectRx(g_binding, g_dma, largest + 1);
    EXPECT_EQ(
        SocketRecvDgramEx(static_cast<u32>(open), buf, sizeof(buf), &got, nullptr, nullptr, nullptr, nullptr, true),
        -11);
    SocketRelease(static_cast<u32>(open));
    SocketRelease(static_cast<u32>(blocked));
    Unbind();
    firewall::FwInit();
}

// ---------------------------------------------------------------------------
// Socket slots that change hands
// ---------------------------------------------------------------------------
constexpr u64 kNewOwner = 77;
constexpr u64 kEventHandle = (1ull << ipc::kHandleSlotBits) | (core::Process::kWin32EventBase + 2); // slot 1
core::Process* g_new_owner = nullptr;
i32 g_reused = -1;
i32 g_closing_slot = -1;
bool g_bind_event = false;

// The first release after the slot went free is another CPU that takes it, binds it, and goes on.
void ReuseSlotAtOnce()
{
    if (g_in_hook || g_reused >= 0)
        return;
    g_in_hook = true;
    if (!SocketAlive(static_cast<u32>(g_closing_slot)))
    {
        g_reused = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
        SocketSetOwner(static_cast<u32>(g_reused), kNewOwner);
        const i64 rv =
            g_bind_event
                ? subsystems::win32::SockIocpBindEvent(g_new_owner, static_cast<u32>(g_reused), kEventHandle, 1)
                : subsystems::win32::SockIocpBindIocp(g_new_owner, static_cast<u32>(g_reused), 0xB01, 0x1234);
        EXPECT_EQ(rv, 0);
    }
    g_in_hook = false;
}

void TestCloseLeavesTheNextOwnersBinding()
{
    auto proc = std::make_unique<core::Process>();
    proc->pid = kNewOwner;
    g_new_owner = proc.get();
    subsystems::win32::SockIocpEnsureHooksRegistered();
    for (const bool event : {false, true})
    {
        for (const bool owned : {false, true})
        {
            g_bind_event = event;
            g_port.base.refcount = 0;
            g_event.base.refcount = 0;
            g_port_associations = 0;
            g_posts = 0;
            g_reused = -1;
            g_closing_slot = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
            if (owned)
                SocketSetOwner(static_cast<u32>(g_closing_slot), 5);
            sync::g_host_after_release = ReuseSlotAtOnce;
            if (owned)
                EXPECT_TRUE(SocketReleaseOwned(static_cast<u32>(g_closing_slot), 5));
            else
                SocketRelease(static_cast<u32>(g_closing_slot));
            sync::g_host_after_release = nullptr;
            EXPECT_EQ(g_reused, g_closing_slot);

            EXPECT_EQ(g_port.base.refcount, event ? 0u : 1u);
            EXPECT_EQ(g_port_associations, event ? 0 : 1);
            EXPECT_EQ(g_event.base.refcount, event ? 1u : 0u);
            if (!event)
            {
                EXPECT_EQ(subsystems::win32::SockIocpCompleteIocp(proc.get(), static_cast<u32>(g_reused), 1, 0, 0, 0),
                          0);
                EXPECT_EQ(g_posts, 1u);
            }
            // The new owner's own close does drop it.
            EXPECT_TRUE(SocketReleaseOwned(static_cast<u32>(g_reused), kNewOwner));
            EXPECT_EQ(g_port.base.refcount, 0u);
            EXPECT_EQ(g_port_associations, 0);
            EXPECT_EQ(g_event.base.refcount, 0u);
        }
    }
    g_new_owner = nullptr;
}

u64 g_slot_taker = 0;

// The slot is taken again before the close hook ran, and the old owner waits on its event in that moment.
void ReuseSlotAndWait()
{
    if (g_in_hook || g_reused >= 0)
        return;
    g_in_hook = true;
    if (!SocketAlive(static_cast<u32>(g_closing_slot)))
    {
        g_reused = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
        SocketSetOwner(static_cast<u32>(g_reused), g_slot_taker);
        const u64 handles[] = {kEventHandle};
        g_event_sets = 0;
        EXPECT_EQ(subsystems::win32::SockIocpWaitEvents(g_new_owner, reinterpret_cast<u64>(handles), 1, false, 0),
                  static_cast<i64>(subsystems::win32::kSockEventWaitTimeout));
    }
    g_in_hook = false;
}

void TestEventIsNotSetByTheNextSocketInTheSlot()
{
    constexpr u64 kWritable = 0x02;
    auto proc = std::make_unique<core::Process>();
    proc->pid = kNewOwner;
    g_new_owner = proc.get();
    g_user_memory = true;
    for (const u64 taker : {kNewOwner, kNewOwner + 1})
    {
        g_event.base.refcount = 0;
        g_reused = -1;
        g_slot_taker = taker;
        g_closing_slot = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
        SocketSetOwner(static_cast<u32>(g_closing_slot), kNewOwner);
        EXPECT_EQ(
            subsystems::win32::SockIocpBindEvent(proc.get(), static_cast<u32>(g_closing_slot), kEventHandle, kWritable),
            0);
        // While the socket is open its readiness does set the event.
        const u64 handles[] = {kEventHandle};
        g_event_sets = 0;
        EXPECT_EQ(subsystems::win32::SockIocpWaitEvents(proc.get(), reinterpret_cast<u64>(handles), 1, false, 0),
                  static_cast<i64>(subsystems::win32::kSockEventWaitTimeout));
        EXPECT_EQ(g_event_sets, 1u);

        sync::g_host_after_release = ReuseSlotAndWait;
        EXPECT_TRUE(SocketReleaseOwned(static_cast<u32>(g_closing_slot), kNewOwner));
        sync::g_host_after_release = nullptr;
        EXPECT_EQ(g_reused, g_closing_slot);
        EXPECT_EQ(g_event_sets, 0u);
        EXPECT_EQ(g_event.base.refcount, 0u);
        EXPECT_TRUE(SocketReleaseOwned(static_cast<u32>(g_reused), taker));
    }
    g_user_memory = false;
    g_new_owner = nullptr;
}

const char kPath[] = "/tmp/cve-reaudit";
constexpr u32 kPathLen = sizeof(kPath) - 1;

void TestSecondUnixConnectIsRefused()
{
    const u32 pipes = PipesInUse();
    const i32 listener = SocketAlloc(kSocketDomainUnix, kSocketTypeStream);
    const i32 client = SocketAlloc(kSocketDomainUnix, kSocketTypeStream);
    EXPECT_TRUE(SocketBindUnix(static_cast<u32>(listener), kPath, kPathLen));
    EXPECT_TRUE(SocketListen(static_cast<u32>(listener), 4));
    EXPECT_TRUE(SocketConnectUnix(static_cast<u32>(client), kPath, kPathLen));
    for (u32 i = 0; i < 3; ++i)
    {
        const i32 accepted = SocketAcceptNonblocking(static_cast<u32>(listener), nullptr, nullptr);
        EXPECT_EQ(accepted >= 0, i == 0);
        if (accepted >= 0)
            SocketRelease(static_cast<u32>(accepted));
        EXPECT_FALSE(SocketConnectUnix(static_cast<u32>(client), kPath, kPathLen));
    }
    // A listener does not connect either, not even to itself.
    EXPECT_FALSE(SocketConnectUnix(static_cast<u32>(listener), kPath, kPathLen));
    SocketRelease(static_cast<u32>(client));
    SocketRelease(static_cast<u32>(listener));
    EXPECT_EQ(PipesInUse(), pipes);
}

i32 g_listener = -1;
i32 g_taker = -1;
void ReplaceListener()
{
    SocketRelease(static_cast<u32>(g_listener));
    g_taker = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
}

void TestConnectChecksThatTheListenerIsTheSame()
{
    enum class Kind
    {
        V4,
        V6,
        Unix
    };
    for (const Kind kind : {Kind::V4, Kind::V6, Kind::Unix})
    {
        const u32 pipes = PipesInUse();
        const u16 domain = kind == Kind::V4   ? kSocketDomainInet
                           : kind == Kind::V6 ? kSocketDomainInet6
                                              : kSocketDomainUnix;
        const Ipv4Address loopback{{127, 0, 0, 1}};
        g_listener = SocketAlloc(domain, kSocketTypeStream);
        const i32 client = SocketAlloc(domain, kSocketTypeStream);
        const u32 l = static_cast<u32>(g_listener);
        const u32 c = static_cast<u32>(client);
        EXPECT_TRUE(kind == Kind::V4   ? SocketBind(l, loopback, 7000)
                    : kind == Kind::V6 ? SocketBindV6(l, Ipv6AddressLoopback(), 7000)
                                       : SocketBindUnix(l, kPath, kPathLen));
        EXPECT_TRUE(SocketListen(l, 4));
        g_on_pipe_alloc = ReplaceListener;
        EXPECT_FALSE(kind == Kind::V4   ? SocketConnect(c, loopback, 7000)
                     : kind == Kind::V6 ? SocketConnectV6(c, Ipv6AddressLoopback(), 7000)
                                        : SocketConnectUnix(c, kPath, kPathLen));
        EXPECT_TRUE(g_on_pipe_alloc == nullptr);
        EXPECT_EQ(g_taker, g_listener);
        const Socket* taker = SocketPin(static_cast<u32>(g_taker));
        EXPECT_TRUE(taker != nullptr);
        if (taker != nullptr)
        {
            EXPECT_EQ(taker->loopback_pending_accept_idx, -1);
            SocketUnpin(static_cast<u32>(g_taker));
        }
        EXPECT_EQ(PipesInUse(), pipes);
        SocketRelease(static_cast<u32>(g_taker));
        SocketRelease(c);
    }
}

} // namespace

int main()
{
    NetStackInit();
    time::g_w2i_test_ticks = 1000;
    TestAnswersToInboundTrafficTakeNoEntry();
    TestFullTableKeepsEstablishedFlows();
    TestTrackingStillAdmitsReturnTraffic();
    TestPromotedDenialIsExact();
    TestMappedAddressesAreNotAcceptedFromTheWire();
    TestTwoHourRule();
    TestDeprecatedAddressIsTheLastChoice();
    TestOneRouterCannotKeepTheTable();
    TestHostileRouterTakesNoAddressInUse();
    TestThreeRoutersShareTheTable();
    TestForgedSenderDoesNotShutTheRouterOut();
    TestAnySequenceOfAdvertisementsKeepsTheFirstFour();
    TestSourceComesFromTheRouterInUse();
    TestUnbindForgetsTheNetwork();
    TestFrameIsJudgedAndDeliveredFromOneCopy();
    TestCloseLeavesTheNextOwnersBinding();
    TestEventIsNotSetByTheNextSocketInTheSlot();
    TestSecondUnixConnectIsRefused();
    TestConnectChecksThatTheListenerIsTheSame();
    return duetos_host_test::finish_main("net_cve_reaudit");
}
