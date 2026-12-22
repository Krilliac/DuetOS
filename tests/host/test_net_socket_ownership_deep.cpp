// Deep-pass L3: socket ownership, socket lifetime and DNS receipt isolation,
// against the real kernel/net/socket.cpp + kernel/net/stack.cpp.
//
//   D-S3  a native socket handle resolves only for the process that owns it;
//         a foreign or repeated close never drops another holder's reference.
//   D-S13 a process-exit sweep drops only the exiting process's own native
//         reference, so a socket another holder (a forked child) still
//         references survives its creator's exit.
//   B-S5  (socket half) generation tags: a ref captured before a slot is
//         released never names the socket later published in that slot.
//   D-S7  a DNS answer is readable only through the receipt (transaction +
//         owner) of the query it answers; a superseded query is told so.
//   QUOTA one process cannot fill the pool, through any allocating path.
//   BUSY  a stream socket that is connected or listens refuses connect(), so
//         no pipe pair is overwritten and lost.
//
// The loopback pipes are a small model below (net_stubs.cpp is built with
// DUETOS_NET_STUBS_EXTERNAL_PIPES): connected stream pairs need real ends.

#include "ipc/pipe_pool.h"
#include "mm/kheap.h"
#include "net/socket.h"
#include "net/stack.h"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>

namespace duetos::net
{
void NetUdpDispatch(u32 iface_index, Ipv4Address src_ip, u16 src_port, u16 dst_port, const void* payload, u64 len);
} // namespace duetos::net

namespace
{
// As small as the kernel pool (16). A pipe is free once both ends are released.
constexpr duetos::u32 kModelPipes = 16;

struct ModelPipe
{
    bool read_end = false;
    bool write_end = false;
};

std::mutex g_pipes_mutex; // guards g_pipes: one test connects from two threads
ModelPipe g_pipes[kModelPipes];

// Test seam: runs inside the next PipeAlloc, which a loopback connect calls
// with the socket pool lock dropped. Null outside such a test.
void (*g_pipe_alloc_hook)() = nullptr;

duetos::u32 LivePipes()
{
    const std::lock_guard<std::mutex> guard(g_pipes_mutex);
    duetos::u32 n = 0;
    for (const ModelPipe& p : g_pipes)
        n += (p.read_end || p.write_end) ? 1U : 0U;
    return n;
}
} // namespace

namespace duetos::ipc
{
i32 PipeAlloc()
{
    if (g_pipe_alloc_hook != nullptr)
        g_pipe_alloc_hook();
    const std::lock_guard<std::mutex> guard(g_pipes_mutex);
    for (u32 i = 0; i < kModelPipes; ++i)
    {
        if (!g_pipes[i].read_end && !g_pipes[i].write_end)
        {
            g_pipes[i] = ModelPipe{true, true};
            return static_cast<i32>(i);
        }
    }
    return -1;
}
void PipeReleaseRead(u32 idx)
{
    const std::lock_guard<std::mutex> guard(g_pipes_mutex);
    if (idx < kModelPipes)
        g_pipes[idx].read_end = false;
}
void PipeReleaseWrite(u32 idx)
{
    const std::lock_guard<std::mutex> guard(g_pipes_mutex);
    if (idx < kModelPipes)
        g_pipes[idx].write_end = false;
}
// No test here moves stream bytes.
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
void PipePollTokens(u32, u64* readable, u64* writable)
{
    *readable = 0;
    *writable = 0;
}
bool PipeWritersGone(u32)
{
    return false;
}
bool PipeReadReady(u32)
{
    return false;
}
bool PipeWriteReady(u32)
{
    return false;
}
} // namespace duetos::ipc

namespace
{

using namespace duetos;
using namespace duetos::net;

int g_failures = 0;

#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

constexpr u64 kPidA = 1001;
constexpr u64 kPidB = 2002;

i32 AllocDgram()
{
    const i32 idx = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    if (idx < 0)
    {
        std::fprintf(stderr, "FATAL: SocketAlloc failed\n");
        std::exit(2);
    }
    return idx;
}

// D-S3: every native op resolves (idx, caller) — another process's index,
// a kernel-owned socket and a Linux-KFile-held socket are all refused.
void TestNativeHandleResolvesAgainstCaller()
{
    const u32 owned = static_cast<u32>(AllocDgram());
    SocketSetOwner(owned, kPidA);
    const u32 kernel_owned = static_cast<u32>(AllocDgram()); // DRSH-style: no native owner

    CHECK(SocketOwnerOf(owned) == kPidA);
    CHECK(SocketOwnedBy(owned, kPidA));
    CHECK(!SocketOwnedBy(owned, kPidB));
    CHECK(!SocketOwnedBy(kernel_owned, kPidA));

    // Cross-process access: pid B may not pin (bind/connect/send/recv/accept/
    // listen/shutdown/getsockname/poll all go through this) nor close.
    CHECK(!SocketPinOwned(owned, kPidB));
    {
        const SocketOwnedPin foreign(owned, kPidB);
        CHECK(!foreign);
    }
    CHECK(!SocketReleaseOwned(owned, kPidB));
    CHECK(SocketAlive(owned));

    // Kernel-owned sockets are unreachable through the native ABI, for any pid.
    CHECK(!SocketPinOwned(kernel_owned, kPidA));
    CHECK(!SocketPinOwned(kernel_owned, 0));
    CHECK(!SocketReleaseOwned(kernel_owned, kPidA));
    CHECK(!SocketReleaseOwned(kernel_owned, 0));
    CHECK(SocketAlive(kernel_owned));

    // The owner itself resolves; the pin is released by the scope guard.
    {
        const SocketOwnedPin mine(owned, kPidA);
        CHECK(static_cast<bool>(mine));
        CHECK(mine.index() == owned);
    }

    // Owner close works exactly once.
    CHECK(SocketReleaseOwned(owned, kPidA));
    CHECK(!SocketAlive(owned));
    CHECK(!SocketReleaseOwned(owned, kPidA));
    CHECK(!SocketPinOwned(owned, kPidA));

    SocketRelease(kernel_owned);
    CHECK(!SocketAlive(kernel_owned));
}

// D-S3: a repeated native close may not drop a reference some other holder
// owns (the old kSockOpClose was a bare SocketRelease(idx)).
void TestRepeatedCloseCannotStealReference()
{
    const u32 idx = static_cast<u32>(AllocDgram());
    SocketSetOwner(idx, kPidA);
    SocketRetain(idx); // a second holder
    CHECK(SocketReleaseOwned(idx, kPidA));
    CHECK(SocketAlive(idx));
    CHECK(!SocketReleaseOwned(idx, kPidA)); // second close: refused
    CHECK(SocketAlive(idx));                // the other holder's ref is intact
    SocketRelease(idx);
    CHECK(!SocketAlive(idx));
}

// D-S13: parent creates, child inherits (an extra holder), parent exits.
void TestInheritedSocketSurvivesOwnerExit()
{
    const u32 shared = static_cast<u32>(AllocDgram());
    SocketSetOwner(shared, kPidA);
    SocketRetain(shared); // the forked child's inherited reference

    SocketReleaseByOwner(kPidA); // parent process teardown
    CHECK(SocketAlive(shared));  // RED before the fix: the sweep forced refs = 0
    CHECK(SocketOwnerOf(shared) == 0);
    CHECK(!SocketPinOwned(shared, kPidA)); // the dead parent's handle is gone

    // The child can still use it, and its own release frees it.
    CHECK(SocketBind(shared, Ipv4Address{{127, 0, 0, 1}}, 40123));
    SocketRelease(shared);
    CHECK(!SocketAlive(shared));

    // A Linux-KFile-held socket (never SetOwner) is untouched by any sweep.
    const u32 linux_held = static_cast<u32>(AllocDgram());
    SocketReleaseByOwner(kPidA);
    SocketReleaseByOwner(kPidB);
    CHECK(SocketAlive(linux_held));
    SocketRelease(linux_held);

    // The sweep still reclaims a socket whose only holder was the exiting
    // process's native handle (no leaked slot / bound port).
    const u32 leaked = static_cast<u32>(AllocDgram());
    SocketSetOwner(leaked, kPidB);
    CHECK(SocketBind(leaked, Ipv4Address{{127, 0, 0, 1}}, 40124));
    SocketReleaseByOwner(kPidB);
    CHECK(!SocketAlive(leaked));
    const u32 rebinder = static_cast<u32>(AllocDgram());
    CHECK(SocketBind(rebinder, Ipv4Address{{127, 0, 0, 1}}, 40124)); // port freed
    SocketRelease(rebinder);
}

// Generation tags: a captured ref goes stale when its slot is reused.
void TestGenerationTagsNeverAliasRecycledSlot()
{
    const u32 first = static_cast<u32>(AllocDgram());
    const SocketRef first_ref = SocketRefOf(first);
    CHECK(SocketRefIsValid(first_ref));
    CHECK(first_ref.idx == first);
    CHECK(SocketRefIsLive(first_ref));
    SocketRelease(first);
    CHECK(!SocketRefIsLive(first_ref));
    CHECK(!SocketRefIsValid(SocketRefOf(first)));

    // Lowest free slot is reused: same index, new incarnation.
    const u32 second = static_cast<u32>(AllocDgram());
    CHECK(second == first);
    const SocketRef second_ref = SocketRefOf(second);
    CHECK(second_ref.generation != first_ref.generation);
    CHECK(!SocketRefIsLive(first_ref));
    CHECK(SocketRefIsLive(second_ref));
    SocketRelease(second);

    // Unix peer refs carry the peer's incarnation.
    i32 a = -1;
    i32 b = -1;
    CHECK(SocketPairUnix(kSocketTypeDgram, &a, &b, 0)); // stream pairs need real pipes
    const SocketRef peer = SocketUnixPeerRef(static_cast<u32>(a));
    CHECK(peer.idx == static_cast<u32>(b));
    CHECK(peer.generation == SocketRefOf(static_cast<u32>(b)).generation);
    SocketRelease(static_cast<u32>(b));
    CHECK(!SocketRefIsLive(peer));
    CHECK(!SocketRefIsValid(SocketUnixPeerRef(static_cast<u32>(a))));
    SocketRelease(static_cast<u32>(a));
}

// -------------------------------------------------------------- Quota ---

u64 g_inflight_pid = 0;
i32 g_inflight_nested = -1;

void AllocWhileInFlight()
{
    mm::g_host_kmalloc_hook = nullptr; // one shot
    g_inflight_nested = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, g_inflight_pid);
}

// Allocate stream sockets for `owner` until refused; returns how many.
u32 FillFor(u64 owner, std::array<i32, kSocketPoolCap>& out)
{
    u32 n = 0;
    while (n < kSocketPoolCap)
    {
        const i32 idx = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, owner);
        if (idx < 0)
            break;
        out[n++] = idx;
    }
    return n;
}

void ReleaseAll(const std::array<i32, kSocketPoolCap>& held, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        SocketRelease(static_cast<u32>(held[i]));
}

// One process may not take the whole pool.
void TestOneProcessCannotExhaustThePool()
{
    std::array<i32, kSocketPoolCap> hog{};
    const u32 hogged = FillFor(kPidA, hog);
    CHECK(hogged > 0);
    CHECK(hogged < kSocketPoolCap);
    const i32 other = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPidB);
    CHECK(other >= 0);
    const i32 kernel = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    CHECK(kernel >= 0);
    if (other >= 0)
        SocketRelease(static_cast<u32>(other));
    if (kernel >= 0)
        SocketRelease(static_cast<u32>(kernel));

    // Releasing one of its own lets it allocate again.
    if (hogged > 0)
    {
        SocketRelease(static_cast<u32>(hog[0]));
        hog[0] = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPidA);
        CHECK(hog[0] >= 0);
    }
    ReleaseAll(hog, hogged);
}

// The refusal names its reason: the process's own cap (EMFILE) or a full
// pool (ENFILE).
void TestRefusalReason()
{
    std::array<i32, kSocketPoolCap> first{};
    std::array<i32, kSocketPoolCap> second{};
    const u32 n1 = FillFor(kPidA, first);
    CHECK(SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPidA) == kSocketAllocOwnerLimit);
    i32 a = -1;
    i32 b = -1;
    i32 why = 0;
    CHECK(!SocketPairUnix(kSocketTypeDgram, &a, &b, kPidA, &why));
    CHECK(why == kSocketAllocOwnerLimit);
    const u32 n2 = FillFor(kPidB, second); // stops at the kernel reserve
    CHECK(n2 < kSocketPerOwnerCap);
    CHECK(SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPidB) == kSocketAllocFailed);
    why = 0;
    CHECK(!SocketPairUnix(kSocketTypeDgram, &a, &b, 3003, &why));
    CHECK(why == kSocketAllocFailed);
    ReleaseAll(first, n1);
    ReleaseAll(second, n2);
}

// Several processes together still leave the kernel a reserve.
void TestKernelReserveSurvivesSeveralProcesses()
{
    std::array<i32, kSocketPoolCap> first{};
    std::array<i32, kSocketPoolCap> second{};
    std::array<i32, kSocketPoolCap> third{};
    const u32 n1 = FillFor(kPidA, first);
    const u32 n2 = FillFor(kPidB, second);
    const u32 n3 = FillFor(3003, third);
    CHECK(n1 + n2 + n3 < kSocketPoolCap);
    const i32 kernel = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    CHECK(kernel >= 0);
    if (kernel >= 0)
        SocketRelease(static_cast<u32>(kernel));
    ReleaseAll(first, n1);
    ReleaseAll(second, n2);
    ReleaseAll(third, n3);
}

// A datagram socket still being built (its RX ring allocation is running
// outside the lock) already counts against its process.
void TestInFlightDatagramIsCounted()
{
    std::array<i32, kSocketPoolCap> hog{};
    const u32 cap = FillFor(kPidA, hog);
    CHECK(cap > 1);
    if (cap <= 1)
        return;
    SocketRelease(static_cast<u32>(hog[cap - 1])); // exactly one left
    g_inflight_pid = kPidA;
    g_inflight_nested = -1;
    mm::g_host_kmalloc_hook = AllocWhileInFlight;
    const i32 dgram = SocketAllocForOwner(kSocketDomainInet, kSocketTypeDgram, kPidA);
    mm::g_host_kmalloc_hook = nullptr;
    CHECK(dgram >= 0);
    CHECK(g_inflight_nested < 0);
    if (g_inflight_nested >= 0)
        SocketRelease(static_cast<u32>(g_inflight_nested));
    if (dgram >= 0)
        SocketRelease(static_cast<u32>(dgram));
    ReleaseAll(hog, cap - 1);
}

// Accepted loopback children are charged to the listener's process. A child
// whose two ends are shut down gives its pipes back but keeps its slot, so
// the pipe pool does not bound this.
enum class Loop
{
    V4,
    V6,
    Unix
};

constexpr char kUnixPath[] = "/run/quota.sock";

u16 LoopDomain(Loop kind)
{
    if (kind == Loop::V4)
        return kSocketDomainInet;
    return kind == Loop::V6 ? kSocketDomainInet6 : kSocketDomainUnix;
}

bool LoopListen(Loop kind, u32 idx)
{
    bool bound = false;
    if (kind == Loop::V4)
        bound = SocketBind(idx, Ipv4Address{{127, 0, 0, 1}}, 40200);
    else if (kind == Loop::V6)
        bound = SocketBindV6(idx, Ipv6AddressLoopback(), 40201);
    else
        bound = SocketBindUnix(idx, kUnixPath, sizeof(kUnixPath) - 1);
    return bound && SocketListen(idx, 4);
}

bool LoopConnect(Loop kind, u32 idx)
{
    if (kind == Loop::V4)
        return SocketConnect(idx, Ipv4Address{{127, 0, 0, 1}}, 40200);
    if (kind == Loop::V6)
        return SocketConnectV6(idx, Ipv6AddressLoopback(), 40201);
    return SocketConnectUnix(idx, kUnixPath, sizeof(kUnixPath) - 1);
}

void TestLoopbackChildrenAreCharged(Loop kind)
{
    const i32 listener = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    CHECK(listener >= 0);
    if (listener < 0)
        return;
    CHECK(LoopListen(kind, static_cast<u32>(listener)));

    // Connect, accept, shut both ends down, close the client, keep the child.
    std::array<i32, kSocketPoolCap> children{};
    u32 n = 0;
    while (n < kSocketPoolCap)
    {
        const i32 client = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
        if (client < 0)
            break;
        i32 child = -1;
        if (LoopConnect(kind, static_cast<u32>(client)))
            child = SocketAcceptNonblocking(static_cast<u32>(listener), nullptr, nullptr);
        if (child >= 0)
        {
            CHECK(SocketShutdown(static_cast<u32>(child), 2));
            children[n++] = child;
        }
        CHECK(SocketShutdown(static_cast<u32>(client), 2));
        SocketRelease(static_cast<u32>(client));
        if (child < 0)
            break;
    }

    CHECK(n > 0);
    CHECK(n + 1 <= kSocketPerOwnerCap);
    CHECK(LivePipes() == 0);
    const i32 kernel = SocketAlloc(kSocketDomainInet, kSocketTypeStream);
    CHECK(kernel >= 0);
    const i32 other = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPidB);
    CHECK(other >= 0);
    if (other >= 0)
        SocketRelease(static_cast<u32>(other));
    if (kernel >= 0)
        SocketRelease(static_cast<u32>(kernel));
    ReleaseAll(children, n);
    SocketRelease(static_cast<u32>(listener));
}

// A loopback connect drops the pool lock to build the child. If the listener
// is closed in that window and another socket takes its slot, the connect must
// fail instead of parking the child on the newcomer.
Loop g_swap_kind = Loop::V4;
bool g_swap_listens = false;
i32 g_swap_listener = -1;
i32 g_swap_replacement = -1;

void SwapListenerForAnotherSocket()
{
    g_pipe_alloc_hook = nullptr; // one shot
    SocketRelease(static_cast<u32>(g_swap_listener));
    g_swap_replacement = SocketAllocForOwner(LoopDomain(g_swap_kind), kSocketTypeStream, kPidB);
    if (g_swap_replacement < 0 || !g_swap_listens)
        return;
    const u32 idx = static_cast<u32>(g_swap_replacement);
    if (g_swap_kind == Loop::V4)
        CHECK(SocketBind(idx, Ipv4Address{{127, 0, 0, 1}}, 40300));
    else if (g_swap_kind == Loop::V6)
        CHECK(SocketBindV6(idx, Ipv6AddressLoopback(), 40301));
    else
        CHECK(SocketBindUnix(idx, "/run/other.sock", 15));
    CHECK(SocketListen(idx, 4));
}

void TestConnectRefusesAReplacedListener(Loop kind, bool replacement_listens)
{
    g_swap_kind = kind;
    g_swap_listens = replacement_listens;
    g_swap_replacement = -1;
    g_swap_listener = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    CHECK(g_swap_listener >= 0);
    CHECK(LoopListen(kind, static_cast<u32>(g_swap_listener)));
    const i32 client = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    CHECK(client >= 0);

    g_pipe_alloc_hook = SwapListenerForAnotherSocket;
    CHECK(!LoopConnect(kind, static_cast<u32>(client)));
    g_pipe_alloc_hook = nullptr;

    CHECK(g_swap_replacement == g_swap_listener); // the slot was reused
    if (g_swap_replacement >= 0)
    {
        CHECK(SocketAcceptNonblocking(static_cast<u32>(g_swap_replacement), nullptr, nullptr) < 0);
        SocketRelease(static_cast<u32>(g_swap_replacement));
    }
    SocketRelease(static_cast<u32>(client));
    CHECK(LivePipes() == 0);
}

// A stream socket holds one pair of pipe ends. A connect() on one that is
// already connected, or that listens, must fail: committing it would overwrite
// the ends, and the teardown could then never give the old ones back.
void TestSecondConnectIsRefused(Loop kind)
{
    const u32 before = LivePipes();
    const i32 listener = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    const i32 client = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    CHECK(listener >= 0 && client >= 0);
    if (listener < 0 || client < 0)
        return;
    const u32 lis = static_cast<u32>(listener);
    const u32 cli = static_cast<u32>(client);
    CHECK(LoopListen(kind, lis));
    CHECK(!LoopConnect(kind, lis)); // a listener, here to its own address
    const i32 self = SocketAcceptNonblocking(lis, nullptr, nullptr);
    CHECK(self < 0);
    if (self >= 0)
        SocketRelease(static_cast<u32>(self));

    CHECK(LoopConnect(kind, cli));
    CHECK(!LoopConnect(kind, cli)); // first child still waits for accept()
    const i32 child = SocketAcceptNonblocking(lis, nullptr, nullptr);
    CHECK(child >= 0);
    CHECK(LivePipes() == before + 2);

    CHECK(!LoopConnect(kind, cli)); // the listener's pending slot is free again
    const i32 extra = SocketAcceptNonblocking(lis, nullptr, nullptr);
    CHECK(extra < 0);
    CHECK(LivePipes() == before + 2);
    CHECK(SocketIsConnected(cli)); // the refusal leaves the first connection alone
    if (kind == Loop::Unix)
        CHECK(SocketUnixPeerOf(cli) == child);
    if (extra >= 0)
        SocketRelease(static_cast<u32>(extra));

    // The peer going away does not make the socket connectable again: its own
    // pipe ends are still there.
    if (child >= 0)
        SocketRelease(static_cast<u32>(child));
    CHECK(!LoopConnect(kind, cli));
    const i32 late = SocketAcceptNonblocking(lis, nullptr, nullptr);
    CHECK(late < 0);
    if (late >= 0)
        SocketRelease(static_cast<u32>(late));

    SocketRelease(cli);
    SocketRelease(lis);
    CHECK(LivePipes() == before);
}

// listen() on a connected AF_UNIX stream socket is EINVAL, as on Linux; before
// connect() and on a listener it succeeds.
void TestConnectedUnixSocketCannotListen()
{
    constexpr char kClientPath[] = "/tmp/client";
    const i32 listener = SocketAllocForOwner(kSocketDomainUnix, kSocketTypeStream, kPidA);
    const i32 client = SocketAllocForOwner(kSocketDomainUnix, kSocketTypeStream, kPidA);
    CHECK(listener >= 0 && client >= 0);
    if (listener < 0 || client < 0)
        return;
    const u32 lis = static_cast<u32>(listener);
    const u32 cli = static_cast<u32>(client);
    CHECK(LoopListen(Loop::Unix, lis));
    CHECK(SocketListen(lis, 1));
    CHECK(SocketBindUnix(cli, kClientPath, sizeof(kClientPath) - 1));
    CHECK(LoopConnect(Loop::Unix, cli));
    CHECK(!SocketListen(cli, 4));
    const i32 child = SocketAcceptNonblocking(lis, nullptr, nullptr);
    CHECK(child >= 0);
    CHECK(!SocketListen(cli, 4));
    const i32 third = SocketAllocForOwner(kSocketDomainUnix, kSocketTypeStream, kPidA);
    CHECK(third >= 0 && !SocketConnectUnix(static_cast<u32>(third), kClientPath, sizeof(kClientPath) - 1));
    for (const i32 idx : {third, child, client, listener})
        if (idx >= 0)
            SocketRelease(static_cast<u32>(idx));
}

// The same with the pool lock dropped inside the connect: another thread
// connects the same socket, or makes it a listener, before the commit.
Loop g_rival_kind = Loop::V4;
u32 g_rival_client = 0;
u32 g_rival_listener = 0;
i32 g_rival_child = -1;

void ConnectTheSameSocketFirst()
{
    g_pipe_alloc_hook = nullptr; // one shot
    CHECK(LoopConnect(g_rival_kind, g_rival_client));
    // Accepted at once, so the listener's pending slot is free at the commit
    // and only the connector's own state can refuse it.
    g_rival_child = SocketAcceptNonblocking(g_rival_listener, nullptr, nullptr);
    CHECK(g_rival_child >= 0);
}

void ListenOnTheSameSocketFirst()
{
    g_pipe_alloc_hook = nullptr; // one shot
    if (g_rival_kind == Loop::V4)
        CHECK(SocketBind(g_rival_client, Ipv4Address{{127, 0, 0, 1}}, 40300));
    else if (g_rival_kind == Loop::V6)
        CHECK(SocketBindV6(g_rival_client, Ipv6AddressLoopback(), 40301));
    else
        CHECK(SocketBindUnix(g_rival_client, "/run/other.sock", 15));
    CHECK(SocketListen(g_rival_client, 4));
}

void TestConnectRefusesARivalCommit(Loop kind, void (*rival)())
{
    const u32 before = LivePipes();
    const i32 listener = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    const i32 client = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    CHECK(listener >= 0 && client >= 0);
    if (listener < 0 || client < 0)
        return;
    CHECK(LoopListen(kind, static_cast<u32>(listener)));
    g_rival_kind = kind;
    g_rival_client = static_cast<u32>(client);
    g_rival_listener = static_cast<u32>(listener);
    g_rival_child = -1;

    g_pipe_alloc_hook = rival;
    CHECK(!LoopConnect(kind, g_rival_client));
    CHECK(g_pipe_alloc_hook == nullptr); // the rival ran
    g_pipe_alloc_hook = nullptr;

    const i32 extra = SocketAcceptNonblocking(g_rival_listener, nullptr, nullptr);
    CHECK(extra < 0);
    CHECK(LivePipes() == before + (g_rival_child >= 0 ? 2U : 0U));
    if (extra >= 0)
        SocketRelease(static_cast<u32>(extra));
    if (g_rival_child >= 0)
        SocketRelease(static_cast<u32>(g_rival_child));
    SocketRelease(g_rival_client);
    SocketRelease(g_rival_listener);
    CHECK(LivePipes() == before);
}

void ReleaseAcceptedAndClient(const std::array<i32, 2>& children, u32 client)
{
    for (const i32 child : children)
    {
        if (child >= 0)
            SocketRelease(static_cast<u32>(child));
    }
    SocketRelease(client);
}

// Two threads connect one socket while a third accepts: exactly one wins.
void TestTwoThreadsConnectOneSocket(Loop kind)
{
    const u32 before = LivePipes();
    const i32 listener = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
    CHECK(listener >= 0);
    if (listener < 0)
        return;
    const u32 lis = static_cast<u32>(listener);
    CHECK(LoopListen(kind, lis));
    for (u32 round = 0; round < 200 && g_failures == 0; ++round)
    {
        const i32 client = SocketAllocForOwner(LoopDomain(kind), kSocketTypeStream, kPidA);
        CHECK(client >= 0);
        if (client < 0)
            break;
        std::atomic<u32> ready{0};
        std::atomic<u32> finished{0};
        std::atomic<u32> wins{0};
        const auto connect = [&]
        {
            ready.fetch_add(1);
            while (ready.load() < 2)
                std::this_thread::yield();
            if (LoopConnect(kind, static_cast<u32>(client)))
                wins.fetch_add(1);
            finished.fetch_add(1);
        };
        std::thread first(connect);
        std::thread second(connect);
        std::array<i32, 2> children{-1, -1};
        u32 accepted = 0;
        for (bool last = false; accepted < children.size();)
        {
            const i32 child = SocketAcceptNonblocking(lis, nullptr, nullptr);
            if (child >= 0)
                children[accepted++] = child;
            else if (last)
                break;
            else
                last = finished.load() == 2; // one more look after both are done
        }
        first.join();
        second.join();
        CHECK(wins.load() == 1);
        CHECK(accepted == 1);
        CHECK(LivePipes() == before + 2);
        ReleaseAcceptedAndClient(children, static_cast<u32>(client));
        CHECK(LivePipes() == before);
    }
    SocketRelease(lis);
}

// A datagram connect() only names the default peer; repeating it is legal.
void TestDatagramReconnectStaysLegal()
{
    const i32 target = SocketAllocForOwner(kSocketDomainUnix, kSocketTypeDgram, kPidA);
    const i32 client = SocketAllocForOwner(kSocketDomainUnix, kSocketTypeDgram, kPidA);
    CHECK(target >= 0 && client >= 0);
    if (target < 0 || client < 0)
        return;
    CHECK(SocketBindUnix(static_cast<u32>(target), kUnixPath, sizeof(kUnixPath) - 1));
    CHECK(LoopConnect(Loop::Unix, static_cast<u32>(client)));
    CHECK(LoopConnect(Loop::Unix, static_cast<u32>(client)));
    CHECK(SocketUnixPeerOf(static_cast<u32>(client)) == target);
    SocketRelease(static_cast<u32>(client));
    SocketRelease(static_cast<u32>(target));
}

// Charge 0 is the kernel's, exempt from the cap and the reserve, so a caller
// has to name the owner of a pair: there is no default.
template <typename T>
concept OwnerlessSocketPair = requires(T type, i32* end) { SocketPairUnix(type, end, end); };
static_assert(!OwnerlessSocketPair<u16>);

// socketpair() obeys the same cap, and a refused pair leaves nothing behind.
void TestSocketPairIsCharged()
{
    std::array<i32, kSocketPoolCap> hog{};
    const u32 cap = FillFor(kPidA, hog);
    CHECK(cap > 1);
    if (cap <= 1)
        return;
    for (const u16 type : {kSocketTypeStream, kSocketTypeDgram})
    {
        i32 a = -1;
        i32 b = -1;
        CHECK(!SocketPairUnix(type, &a, &b, kPidA)); // at the cap
        SocketRelease(static_cast<u32>(hog[0]));
        CHECK(!SocketPairUnix(type, &a, &b, kPidA)); // room for one end only
        hog[0] = SocketAllocForOwner(kSocketDomainInet, kSocketTypeStream, kPidA);
        CHECK(hog[0] >= 0); // the first end was given back
        CHECK(LivePipes() == 0);
    }
    ReleaseAll(hog, cap);
}

// ---------------------------------------------------------------- DNS ---

struct OutboundDatagram
{
    u32 iface_index{};
    Ipv4Address dst_ip{};
    u16 src_port{};
    u16 dst_port{};
    u16 payload_len{};
    std::array<u8, 512> payload{};
};

struct TxContext
{
    std::mutex mutex;
    std::condition_variable ready;
    std::deque<OutboundDatagram> pending;
};

bool Tx(void* raw, u32 iface_index, const void* frame, u64 frame_len)
{
    auto* context = static_cast<TxContext*>(raw);
    if (frame == nullptr || frame_len < 42)
        return true;
    const auto* bytes = static_cast<const u8*>(frame);
    if (bytes[12] != 0x08 || bytes[13] != 0x00 || bytes[23] != 17)
        return true;
    const u64 ip_header_len = static_cast<u64>(bytes[14] & 0x0F) * 4;
    const u64 udp_offset = 14 + ip_header_len;
    if (ip_header_len < 20 || frame_len < udp_offset + 8)
        return true;
    const u16 udp_len =
        static_cast<u16>((static_cast<u16>(bytes[udp_offset + 4]) << 8) | static_cast<u16>(bytes[udp_offset + 5]));
    if (udp_len < 8 || frame_len < udp_offset + udp_len || udp_len - 8 > 512)
        return true;
    OutboundDatagram datagram{};
    datagram.iface_index = iface_index;
    for (u32 i = 0; i < 4; ++i)
        datagram.dst_ip.octets[i] = bytes[30 + i];
    datagram.src_port =
        static_cast<u16>((static_cast<u16>(bytes[udp_offset]) << 8) | static_cast<u16>(bytes[udp_offset + 1]));
    datagram.dst_port =
        static_cast<u16>((static_cast<u16>(bytes[udp_offset + 2]) << 8) | static_cast<u16>(bytes[udp_offset + 3]));
    datagram.payload_len = static_cast<u16>(udp_len - 8);
    std::memcpy(datagram.payload.data(), bytes + udp_offset + 8, datagram.payload_len);
    {
        std::lock_guard lock(context->mutex);
        context->pending.push_back(datagram);
    }
    context->ready.notify_one();
    return true;
}

bool PopDatagram(TxContext& context, OutboundDatagram& out)
{
    std::unique_lock lock(context.mutex);
    if (!context.ready.wait_for(lock, std::chrono::seconds(10), [&] { return !context.pending.empty(); }))
        return false;
    out = context.pending.front();
    context.pending.pop_front();
    return true;
}

// Answer `request` with A = 198.51.100.<last_octet>.
void DispatchDnsAnswer(const OutboundDatagram& request, u8 last_octet)
{
    const u32 qsec_len = static_cast<u32>(request.payload_len) - 12u;
    std::array<u8, 512> response{};
    response[0] = request.payload[0];
    response[1] = request.payload[1];
    response[2] = 0x81;
    response[3] = 0x80;
    response[5] = 1; // QDCOUNT
    response[7] = 1; // ANCOUNT
    std::memcpy(response.data() + 12, request.payload.data() + 12, qsec_len);
    const u32 ans = 12u + qsec_len;
    response[ans + 0] = 0xC0;
    response[ans + 1] = 0x0C;
    response[ans + 3] = 1;  // A
    response[ans + 5] = 1;  // IN
    response[ans + 11] = 4; // RDLENGTH
    response[ans + 12] = 198;
    response[ans + 13] = 51;
    response[ans + 14] = 100;
    response[ans + 15] = last_octet;
    NetUdpDispatch(request.iface_index, request.dst_ip, 53, request.src_port, response.data(), ans + 16u);
}

void TestDnsReceiptIsolation()
{
    TxContext tx{};
    const MacAddress mac{{0x02, 0, 0, 0, 0, 7}};
    const Ipv4Address ip{{10, 0, 0, 7}};
    NetInterfaceBinding binding = kInvalidNetInterfaceBinding;
    CHECK(NetStackBindInterfaceOwned(0, mac, ip, Tx, &tx, &binding));
    const Ipv4Address dns_server{{10, 0, 0, 53}};
    ArpInsert(0, dns_server, MacAddress{{0x52, 0x54, 0, 0, 0, 53}});

    // Processes A and B look up different names at the same time; B's answer
    // arrives first.
    DnsQueryReceipt receipt_a = kInvalidDnsQueryReceipt;
    CHECK(NetDnsQueryA(0, dns_server, "a.example", kPidA, &receipt_a));
    CHECK(DnsQueryReceiptIsValid(receipt_a));
    CHECK(receipt_a.owner == kPidA);
    OutboundDatagram query_a{};
    CHECK(PopDatagram(tx, query_a));

    DnsQueryReceipt receipt_b = kInvalidDnsQueryReceipt;
    CHECK(NetDnsQueryA(0, dns_server, "b.example", kPidB, &receipt_b));
    CHECK(receipt_b.owner == kPidB);
    CHECK(receipt_b.transaction != receipt_a.transaction);
    OutboundDatagram query_b{};
    CHECK(PopDatagram(tx, query_b));

    // Before any answer both are pending.
    DnsResult a_result = NetDnsResultRead(receipt_a);
    CHECK(!a_result.resolved);
    CHECK(!a_result.superseded);
    DnsResult b_result = NetDnsResultRead(receipt_b);
    CHECK(!b_result.resolved);
    CHECK(!b_result.superseded);

    DispatchDnsAnswer(query_b, 22);

    // A never reads B's answer; B does.
    a_result = NetDnsResultRead(receipt_a);
    CHECK(!a_result.resolved);
    CHECK(!a_result.superseded);
    CHECK(a_result.ip.octets[3] == 0);
    b_result = NetDnsResultRead(receipt_b);
    CHECK(b_result.resolved);
    CHECK(b_result.ip.octets[0] == 198 && b_result.ip.octets[3] == 22);

    // A receipt for B's transaction carrying A's owner reads nothing.
    DnsQueryReceipt forged = receipt_b;
    forged.owner = kPidA;
    const DnsResult forged_result = NetDnsResultRead(forged);
    CHECK(!forged_result.resolved);

    // A's reply decides A's receipt and leaves B's alone.
    DispatchDnsAnswer(query_a, 11);
    a_result = NetDnsResultRead(receipt_a);
    CHECK(a_result.resolved && a_result.ip.octets[3] == 11);
    b_result = NetDnsResultRead(receipt_b);
    CHECK(b_result.resolved && b_result.ip.octets[3] == 22);

    // Kernel callers use owner kDnsOwnerKernel.
    DnsQueryReceipt kernel_receipt = kInvalidDnsQueryReceipt;
    CHECK(NetDnsQueryA(0, dns_server, "k.example", &kernel_receipt));
    CHECK(kernel_receipt.owner == kDnsOwnerKernel);
    OutboundDatagram query_k{};
    CHECK(PopDatagram(tx, query_k));
    DispatchDnsAnswer(query_k, 33);
    const DnsResult k_result = NetDnsResultRead(kernel_receipt);
    CHECK(k_result.resolved && k_result.ip.octets[3] == 33);
    CHECK(NetDnsResultRead(receipt_b).ip.octets[3] == 22);
}

} // namespace

int main()
{
    NetStackInit();
    TestNativeHandleResolvesAgainstCaller();
    TestRepeatedCloseCannotStealReference();
    TestInheritedSocketSurvivesOwnerExit();
    TestGenerationTagsNeverAliasRecycledSlot();
    TestOneProcessCannotExhaustThePool();
    TestKernelReserveSurvivesSeveralProcesses();
    TestInFlightDatagramIsCounted();
    TestLoopbackChildrenAreCharged(Loop::V4);
    TestLoopbackChildrenAreCharged(Loop::V6);
    TestLoopbackChildrenAreCharged(Loop::Unix);
    TestSocketPairIsCharged();
    for (const Loop kind : {Loop::V4, Loop::V6, Loop::Unix})
    {
        TestConnectRefusesAReplacedListener(kind, false);
        TestConnectRefusesAReplacedListener(kind, true);
        TestSecondConnectIsRefused(kind);
        TestConnectRefusesARivalCommit(kind, ConnectTheSameSocketFirst);
        TestConnectRefusesARivalCommit(kind, ListenOnTheSameSocketFirst);
        TestTwoThreadsConnectOneSocket(kind);
    }
    TestConnectedUnixSocketCannotListen();
    TestDatagramReconnectStaysLegal();
    TestRefusalReason();
    TestDnsReceiptIsolation();
    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_net_socket_ownership_deep: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_net_socket_ownership_deep: all checks passed\n");
    return 0;
}
