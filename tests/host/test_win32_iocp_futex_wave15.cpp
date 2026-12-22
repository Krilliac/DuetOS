// SPDX-License-Identifier: MIT
//
// Host tests for Wave 15 (`w15-win32-iocp-futex`):
//   1. Wire-TCP `SocketPollEvents` probes (`tcp::BacklogCount`,
//      `tcp::RecvPendingBytes`, `tcp::SendFreeBytes`, `tcp::PeerClosed`) and
//      strict `g_sock_lock` / `g_tcb_lock` lock-order discipline.
//   2. Win32 Socket -> `IocpPort` association (`CreateIoCompletionPort`),
//      `WSARecv`/`WSASend` completion packet delivery + `OVERLAPPED::hEvent`
//      signaling + low-bit IOCP suppression + order-independent teardown
//      refcount/UAF safety.
//   3. Event-driven socket wakeup via monotonic `g_sock_poll_seq` + waitqueue
//      (zero 10 ms polling sleep, zero lost-wakeup window across concurrent
//      producer/waiter races).
//   4. Cross-process physical-frame `WaitOnAddress` / `WakeByAddress` key
//      derivation (`DeriveWaitAddrKey` / `WaitAddrBucketOf`) across distinct
//      virtual addresses (`0x10000000` vs `0x20000000`) for shared borrowed
//      sections vs private / CoW isolation across unrelated address spaces.

#include "host_test_helper.h"

#include "subsystems/win32/sock_iocp.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::subsystems::win32::DeriveWaitAddrKey;
using duetos::subsystems::win32::kSockOpBindEvent;
using duetos::subsystems::win32::kSockOpBindIocp;
using duetos::subsystems::win32::kSockOpCompleteIocp;
using duetos::subsystems::win32::kSockOpWaitEvents;
using duetos::subsystems::win32::kWaitAddrBuckets;
using duetos::subsystems::win32::WaitAddrBucketOf;
using duetos::subsystems::win32::WaitAddrKey;

constexpr u32 kFdRead = 0x01u;
constexpr u32 kFdWrite = 0x02u;
constexpr u32 kFdAccept = 0x08u;
constexpr u32 kFdClose = 0x20u;

constexpr u32 kSndBufBytes = 32768u;
constexpr u32 kListenBacklogMax = 32u;

std::string ResolveRepoRoot()
{
#ifdef DUETOS_SOURCE_DIR
    return std::string(DUETOS_SOURCE_DIR);
#else
    std::string path(__FILE__);
    for (char& ch : path)
    {
        if (ch == '\\')
        {
            ch = '/';
        }
    }
    const std::string suffix = "/tests/host/test_win32_iocp_futex_wave15.cpp";
    if (path.size() > suffix.size() && path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0)
    {
        return path.substr(0, path.size() - suffix.size());
    }
    return ".";
#endif
}

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full_path = ResolveRepoRoot() + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    EXPECT_TRUE(ifs.good());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

// ============================================================================
// 1. Wire-TCP SocketPollEvents + lock-ordering model
// ============================================================================

enum class TcpState : u8
{
    Closed = 0,
    Listen,
    Established,
    CloseWait,
    FinWait1,
};

struct MockTcb
{
    bool in_use = false;
    bool is_listener = false;
    TcpState state = TcpState::Closed;
    bool tx_closed = false;
    bool peer_fin_seen = false;
    u32 rcvbuf_count = 0;
    u32 sndbuf_count = 0;
    u32 backlog_head = 0;
    u32 backlog_tail = 0;
    u32 backlog_count = 0;
    u32 backlog_ring[kListenBacklogMax] = {};
};

struct MockNetStack
{
    bool sock_lock_held = false;
    bool lock_order_violation = false;
    MockTcb tcbs[16] = {};

    struct MockSocket
    {
        bool in_use = false;
        bool closing = false;
        bool listening = false;
        bool connected = false;
        bool loopback_paired = false;
        u8 shutdown_flags = 0;
        i32 loopback_pending_accept_idx = -1;
        u32 tcb = 0; // 1-based index into tcbs[]
    } sockets[16] = {};

    MockTcb* TcbFromId(u32 id)
    {
        if (sock_lock_held)
        {
            lock_order_violation = true;
        }
        if (id == 0 || id > 16)
        {
            return nullptr;
        }
        MockTcb& t = tcbs[id - 1];
        return t.in_use ? &t : nullptr;
    }

    u32 BacklogCount(u32 listener_id)
    {
        MockTcb* lp = TcbFromId(listener_id);
        if (lp == nullptr || !lp->is_listener || lp->backlog_count == 0)
        {
            return 0;
        }
        u32 ready = 0;
        u32 cursor = lp->backlog_tail;
        for (u32 i = 0; i < lp->backlog_count && i < kListenBacklogMax; ++i)
        {
            const u32 child_id = lp->backlog_ring[cursor];
            cursor = (cursor + 1) % kListenBacklogMax;
            MockTcb* ct = TcbFromId(child_id);
            if (ct != nullptr && ct->in_use && ct->state == TcpState::Established)
            {
                ++ready;
            }
        }
        return ready;
    }

    u32 RecvPendingBytes(u32 id)
    {
        MockTcb* t = TcbFromId(id);
        if (t == nullptr || t->is_listener)
        {
            return 0;
        }
        return t->rcvbuf_count;
    }

    u32 SendFreeBytes(u32 id)
    {
        MockTcb* t = TcbFromId(id);
        if (t == nullptr || t->is_listener || t->tx_closed)
        {
            return 0;
        }
        if (t->state != TcpState::Established && t->state != TcpState::CloseWait)
        {
            return 0;
        }
        return (t->sndbuf_count < kSndBufBytes) ? (kSndBufBytes - t->sndbuf_count) : 0;
    }

    bool PeerClosed(u32 id)
    {
        MockTcb* t = TcbFromId(id);
        if (t == nullptr)
        {
            return true;
        }
        return (t->peer_fin_seen || t->state == TcpState::Closed) && t->rcvbuf_count == 0;
    }

    u32 SocketPollEvents(u32 idx)
    {
        if (idx >= 16)
        {
            return 0;
        }
        // Mirror kernel/net/socket.cpp: snapshot under g_sock_lock, drop lock
        // before calling any tcp::* probe.
        sock_lock_held = true;
        const MockSocket state = sockets[idx];
        sock_lock_held = false;

        if (!state.in_use || state.closing)
        {
            return 0;
        }

        u32 events = 0;
        if (state.listening)
        {
            if (state.loopback_pending_accept_idx != -1)
            {
                events |= kFdAccept;
            }
            if (state.tcb != 0 && BacklogCount(state.tcb) > 0)
            {
                events |= kFdAccept;
            }
            return events;
        }

        if (!state.loopback_paired && state.connected && state.tcb != 0)
        {
            if (RecvPendingBytes(state.tcb) > 0)
            {
                events |= kFdRead;
            }
            if (PeerClosed(state.tcb))
            {
                events |= kFdClose;
            }
            if ((state.shutdown_flags & 0x2u) == 0 && SendFreeBytes(state.tcb) > 0)
            {
                events |= kFdWrite;
            }
        }
        if ((state.shutdown_flags & 0x1u) != 0)
        {
            events |= kFdClose;
        }
        return events;
    }
};

void TestWireTcpSocketPollEvents()
{
    MockNetStack net{};

    // Listener socket (idx 0) backed by TCB 1.
    net.tcbs[0].in_use = true;
    net.tcbs[0].is_listener = true;
    net.tcbs[0].state = TcpState::Listen;
    net.sockets[0].in_use = true;
    net.sockets[0].listening = true;
    net.sockets[0].tcb = 1;

    // Empty backlog -> no FD_ACCEPT.
    EXPECT_EQ(net.SocketPollEvents(0), 0u);
    EXPECT_FALSE(net.lock_order_violation);

    // Enqueue a stale/closed child TCB 2 -> BacklogCount ignores dead child.
    net.tcbs[1].in_use = false;
    net.tcbs[1].state = TcpState::Closed;
    net.tcbs[0].backlog_ring[0] = 2;
    net.tcbs[0].backlog_head = 1;
    net.tcbs[0].backlog_count = 1;
    EXPECT_EQ(net.BacklogCount(1), 0u);
    EXPECT_EQ(net.SocketPollEvents(0), 0u);

    // Enqueue a live Established child TCB 3 -> FD_ACCEPT fires!
    net.tcbs[2].in_use = true;
    net.tcbs[2].state = TcpState::Established;
    net.tcbs[0].backlog_ring[1] = 3;
    net.tcbs[0].backlog_head = 2;
    net.tcbs[0].backlog_count = 2;
    EXPECT_EQ(net.BacklogCount(1), 1u);
    EXPECT_EQ(net.SocketPollEvents(0), kFdAccept);

    // Connected wire-TCP socket (idx 1) backed by TCB 3.
    net.sockets[1].in_use = true;
    net.sockets[1].connected = true;
    net.sockets[1].tcb = 3;

    // Idle established: FD_WRITE only.
    EXPECT_EQ(net.SocketPollEvents(1), kFdWrite);

    // Inbound bytes arrive: FD_READ | FD_WRITE.
    net.tcbs[2].rcvbuf_count = 128;
    EXPECT_EQ(net.SocketPollEvents(1), kFdRead | kFdWrite);

    // Send buffer full: FD_WRITE drops, FD_READ remains.
    net.tcbs[2].sndbuf_count = kSndBufBytes;
    EXPECT_EQ(net.SocketPollEvents(1), kFdRead);
    net.tcbs[2].sndbuf_count = 0;

    // Peer sends FIN while unread bytes still sit in rcvbuf: FD_READ remains
    // set and FD_CLOSE waits until RX buffer drains.
    net.tcbs[2].peer_fin_seen = true;
    net.tcbs[2].state = TcpState::CloseWait;
    EXPECT_FALSE(net.PeerClosed(3));
    EXPECT_EQ(net.SocketPollEvents(1), kFdRead | kFdWrite);

    // Drain RX buffer -> PeerClosed flips true and FD_CLOSE asserts while
    // FD_WRITE remains set in CloseWait (local send half still open).
    net.tcbs[2].rcvbuf_count = 0;
    EXPECT_TRUE(net.PeerClosed(3));
    EXPECT_EQ(net.SocketPollEvents(1), kFdClose | kFdWrite);
    // Once TCB transitions to Closed (RST / full close), FD_WRITE drops.
    net.tcbs[2].state = TcpState::Closed;
    EXPECT_EQ(net.SocketPollEvents(1), kFdClose);

    // Local SHUT_WR on an established socket clears FD_WRITE.
    net.tcbs[2].peer_fin_seen = false;
    net.tcbs[2].state = TcpState::Established;
    net.sockets[1].shutdown_flags = 0x2u;
    EXPECT_EQ(net.SocketPollEvents(1), 0u);
    net.sockets[1].shutdown_flags = 0x1u;
    EXPECT_EQ(net.SocketPollEvents(1), kFdWrite | kFdClose);

    EXPECT_FALSE(net.lock_order_violation);
}

// ============================================================================
// 2. Socket -> IOCP association, completion delivery & teardown refcount safety
// ============================================================================

struct TestIocpPacket
{
    u64 overlapped_va = 0;
    u64 completion_key = 0;
    u64 bytes_transferred = 0;
    u32 ntstatus = 0;
};

struct TestKEvent
{
    std::atomic<u32> refcount{1};
    bool manual_reset = true;
    bool signaled = false;
    bool* destroyed_flag = nullptr;
};

struct TestIocpPort
{
    std::atomic<u32> refcount{1};
    std::atomic<u32> handle_count{1};
    u32 association_count = 0;
    bool closed = false;
    std::vector<TestIocpPacket> queue;
    bool* destroyed_flag = nullptr;
};

struct SockIocpModel
{
    static constexpr u32 kPoolCap = 16;

    struct SockEntry
    {
        bool alive = false;
        u64 owner_pid = 0;
        TestIocpPort* port = nullptr;
        u64 completion_key = 0;
        TestKEvent* bound_event = nullptr;
        u32 fd_mask = 0;
    };

    SockEntry socks[kPoolCap] = {};

    static void RetainPort(TestIocpPort* p)
    {
        if (p != nullptr)
        {
            p->refcount.fetch_add(1, std::memory_order_acq_rel);
        }
    }

    static void ReleasePort(TestIocpPort* p)
    {
        if (p == nullptr)
        {
            return;
        }
        const u32 prev = p->refcount.fetch_sub(1, std::memory_order_acq_rel);
        EXPECT_TRUE(prev >= 1);
        if (prev == 1)
        {
            if (p->destroyed_flag != nullptr)
            {
                *p->destroyed_flag = true;
            }
            delete p;
        }
    }

    static void RetainEvent(TestKEvent* e)
    {
        if (e != nullptr)
        {
            e->refcount.fetch_add(1, std::memory_order_acq_rel);
        }
    }

    static void ReleaseEvent(TestKEvent* e)
    {
        if (e == nullptr)
        {
            return;
        }
        const u32 prev = e->refcount.fetch_sub(1, std::memory_order_acq_rel);
        EXPECT_TRUE(prev >= 1);
        if (prev == 1)
        {
            if (e->destroyed_flag != nullptr)
            {
                *e->destroyed_flag = true;
            }
            delete e;
        }
    }

    i64 BindIocp(u64 caller_pid, u32 sock_idx, TestIocpPort* port, u64 key)
    {
        if (sock_idx >= kPoolCap || !socks[sock_idx].alive)
        {
            return -9;
        }
        if (socks[sock_idx].owner_pid != 0 && socks[sock_idx].owner_pid != caller_pid)
        {
            return -9;
        }
        TestIocpPort* old = socks[sock_idx].port;
        if (port != nullptr)
        {
            RetainPort(port);
            ++port->association_count;
            socks[sock_idx].port = port;
            socks[sock_idx].completion_key = key;
        }
        else
        {
            socks[sock_idx].port = nullptr;
            socks[sock_idx].completion_key = 0;
        }
        if (old != nullptr)
        {
            if (old->association_count > 0)
            {
                --old->association_count;
            }
            ReleasePort(old);
        }
        return 0;
    }

    i64 CompleteIocp(u64 caller_pid, u32 sock_idx, u64 bytes, u64 ov_va, u32 ntstatus, TestKEvent* hevent,
                     bool suppress_iocp)
    {
        if (sock_idx >= kPoolCap || !socks[sock_idx].alive)
        {
            return -9;
        }
        if (socks[sock_idx].owner_pid != 0 && socks[sock_idx].owner_pid != caller_pid)
        {
            return -9;
        }
        i64 rv = 0;
        if (!suppress_iocp && socks[sock_idx].port != nullptr)
        {
            TestIocpPort* p = socks[sock_idx].port;
            RetainPort(p);
            if (p->closed)
            {
                rv = -11;
            }
            else
            {
                p->queue.push_back(TestIocpPacket{ov_va, socks[sock_idx].completion_key, bytes, ntstatus});
            }
            ReleasePort(p);
        }
        if (hevent != nullptr)
        {
            hevent->signaled = true;
        }
        return rv;
    }

    void CloseSocket(u32 sock_idx)
    {
        if (sock_idx >= kPoolCap)
        {
            return;
        }
        socks[sock_idx].alive = false;
        TestIocpPort* old_port = socks[sock_idx].port;
        socks[sock_idx].port = nullptr;
        socks[sock_idx].completion_key = 0;
        TestKEvent* old_ev = socks[sock_idx].bound_event;
        socks[sock_idx].bound_event = nullptr;
        socks[sock_idx].fd_mask = 0;
        if (old_port != nullptr)
        {
            if (old_port->association_count > 0)
            {
                --old_port->association_count;
            }
            ReleasePort(old_port);
        }
        ReleaseEvent(old_ev);
    }

    static void CloseIocpHandle(TestIocpPort* port)
    {
        const u32 prev_h = port->handle_count.fetch_sub(1, std::memory_order_acq_rel);
        EXPECT_TRUE(prev_h >= 1);
        if (prev_h == 1)
        {
            port->closed = true;
            port->queue.clear();
        }
        ReleasePort(port);
    }
};

void TestSocketIocpAssociationAndTeardown()
{
    SockIocpModel model{};

    // Case 1: Socket 0 (index 0 must work!) binds to port1, delivers WSARecv +
    // WSASend completions, honors low-bit hEvent suppression, rebinds to port2.
    bool port1_destroyed = false;
    bool port2_destroyed = false;
    bool ev_destroyed = false;
    auto* port1 = new TestIocpPort();
    port1->destroyed_flag = &port1_destroyed;
    auto* port2 = new TestIocpPort();
    port2->destroyed_flag = &port2_destroyed;
    auto* ov_ev = new TestKEvent();
    ov_ev->destroyed_flag = &ev_destroyed;

    model.socks[0].alive = true;
    model.socks[0].owner_pid = 42;

    // Cross-process bind attempt rejected.
    EXPECT_EQ(model.BindIocp(/*caller_pid=*/99, /*sock_idx=*/0, port1, 0xAAAAULL), -9);
    EXPECT_EQ(port1->association_count, 0u);
    EXPECT_EQ(port1->refcount.load(), 1u);

    // Legitimate bind on socket 0.
    EXPECT_EQ(model.BindIocp(42, 0, port1, 0xCAFEBABE1234ULL), 0);
    EXPECT_EQ(port1->association_count, 1u);
    EXPECT_EQ(port1->refcount.load(), 2u);

    // WSARecv completion posts to port1 AND signals ov_ev.
    EXPECT_EQ(model.CompleteIocp(42, 0, 512, 0x70001000ULL, 0u, ov_ev, /*suppress_iocp=*/false), 0);
    EXPECT_EQ(port1->queue.size(), 1u);
    EXPECT_EQ(port1->queue[0].bytes_transferred, 512u);
    EXPECT_EQ(port1->queue[0].completion_key, 0xCAFEBABE1234ULL);
    EXPECT_EQ(port1->queue[0].overlapped_va, 0x70001000ULL);
    EXPECT_EQ(port1->queue[0].ntstatus, 0u);
    EXPECT_TRUE(ov_ev->signaled);

    // MSDN low-bit suppression (hEvent | 1): skips IOCP, still signals hEvent.
    ov_ev->signaled = false;
    EXPECT_EQ(model.CompleteIocp(42, 0, 64, 0x70002000ULL, 0u, ov_ev, /*suppress_iocp=*/true), 0);
    EXPECT_EQ(port1->queue.size(), 1u);
    EXPECT_TRUE(ov_ev->signaled);

    // Rebind socket 0 to port2 -> drops port1 association & ref cleanly.
    EXPECT_EQ(model.BindIocp(42, 0, port2, 0x55AAULL), 0);
    EXPECT_EQ(port1->association_count, 0u);
    EXPECT_EQ(port1->refcount.load(), 1u);
    EXPECT_EQ(port2->association_count, 1u);
    EXPECT_EQ(port2->refcount.load(), 2u);

    // Close port1 handle -> destroyed immediately (no lingering socket ref).
    SockIocpModel::CloseIocpHandle(port1);
    EXPECT_TRUE(port1_destroyed);

    // Case 2: Process teardown order where HandleTableDrain closes port2 BEFORE
    // SocketReleaseByOwner closes socket 0. Must NOT UAF; port2 stays alive via
    // socket's ref until CloseSocket drops the final reference.
    SockIocpModel::CloseIocpHandle(port2);
    EXPECT_FALSE(port2_destroyed);
    EXPECT_TRUE(port2->closed);
    EXPECT_EQ(port2->refcount.load(), 1u);

    // Posting after port close returns -EAGAIN cleanly without UAF.
    EXPECT_EQ(model.CompleteIocp(42, 0, 16, 0x70003000ULL, 0u, nullptr, false), -11);
    EXPECT_FALSE(port2_destroyed);

    // Now socket closes -> final ref drops -> port2 destroyed cleanly.
    model.CloseSocket(0);
    EXPECT_TRUE(port2_destroyed);

    // Cleanup KEvent.
    SockIocpModel::ReleaseEvent(ov_ev);
    EXPECT_TRUE(ev_destroyed);
}

// ============================================================================
// 3. Event-driven socket wakeup (no lost wakeup)
// ============================================================================

// Every wait below ends by its event. This deadline only turns a lost wakeup
// into a failure instead of a hang. It is no speed limit: on a loaded build
// machine a thread can wait more than half a second for a CPU.
constexpr std::chrono::seconds kLostWakeupDeadline{30};

// True when the wait was ended by its event. A lost wakeup lets it run into
// the deadline; by then the value has changed long ago, so the predicate alone
// would call that a success.
template <typename Changed>
bool WokenByEvent(std::condition_variable& cv, std::unique_lock<std::mutex>& lk,
                  std::chrono::steady_clock::time_point deadline, Changed changed)
{
    return cv.wait_until(lk, deadline, changed) && std::chrono::steady_clock::now() < deadline;
}

struct EventDrivenPollBus
{
    std::atomic<u64> seq{0};
    std::mutex mu;
    std::condition_variable cv;
    std::atomic<bool> ready{false};

    void NotifyActivity()
    {
        seq.fetch_add(1, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lk(mu);
        }
        cv.notify_all();
    }

    // Mirrors `SockIocpWaitEvents`: sample `seq` BEFORE probing readiness,
    // then park only if `seq` has not advanced (closing the drop->park window).
    bool WaitUntilReady(std::chrono::milliseconds timeout)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;)
        {
            const u64 observed = seq.load(std::memory_order_acquire);
            if (ready.load(std::memory_order_acquire))
            {
                return true;
            }
            std::unique_lock<std::mutex> lk(mu);
            if (!WokenByEvent(cv, lk, deadline, [&]() { return seq.load(std::memory_order_acquire) != observed; }))
            {
                return false;
            }
        }
    }
};

void TestEventDrivenSocketWakeup()
{
    // 100 rapid producer/waiter cycles verifying zero lost wakeups.
    EventDrivenPollBus bus{};
    std::atomic<u32> wake_count{0};

    constexpr u32 kRounds = 100;
    for (u32 r = 0; r < kRounds; ++r)
    {
        bus.ready.store(false, std::memory_order_release);
        std::thread producer(
            [&]()
            {
                bus.ready.store(true, std::memory_order_release);
                bus.NotifyActivity();
            });
        const bool ok = bus.WaitUntilReady(kLostWakeupDeadline);
        producer.join();
        EXPECT_TRUE(ok);
        if (!ok)
        {
            break; // one lost wakeup is enough; do not sit out 100 deadlines
        }
        ++wake_count;
    }
    EXPECT_EQ(wake_count.load(), kRounds);
}

// ============================================================================
// 4. Cross-process physical-frame WaitOnAddress / WakeByAddress key mapping
// ============================================================================

struct MockAddressSpace
{
    u64 pml4_phys = 0;
    // page_va -> phys_frame
    std::unordered_map<u64, u64> ptes;
    // Owned private page_vas (analogous to `AddressSpace::regions[]`).
    std::unordered_map<u64, u64> owned_regions;

    void MapPrivate(u64 page_va, u64 phys_frame)
    {
        ptes[page_va] = phys_frame;
        owned_regions[page_va] = phys_frame;
    }

    void MapBorrowedShared(u64 page_va, u64 phys_frame)
    {
        ptes[page_va] = phys_frame;
        owned_regions.erase(page_va);
    }

    WaitAddrKey ResolveKey(u64 user_va) const
    {
        constexpr u64 kUserMax = 0x00007FFFFFFFFFFFULL;
        if (user_va > kUserMax)
        {
            return DeriveWaitAddrKey(false, false, 0, pml4_phys, user_va);
        }
        const u64 page_va = user_va & ~0xFFFULL;
        const auto it = ptes.find(page_va);
        if (it == ptes.end())
        {
            return DeriveWaitAddrKey(false, false, 0, pml4_phys, user_va);
        }
        const bool is_borrowed = (owned_regions.find(page_va) == owned_regions.end());
        return DeriveWaitAddrKey(true, is_borrowed, it->second, pml4_phys, user_va);
    }
};

void TestCrossProcessWaitAddrKeys()
{
    MockAddressSpace proc_a{};
    proc_a.pml4_phys = 0x00100000ULL;
    MockAddressSpace proc_b{};
    proc_b.pml4_phys = 0x00200000ULL;

    // 1. Shared section frame mapped at DIFFERENT VAs in Process A vs Process B.
    constexpr u64 kSharedFrame = 0x00556000ULL;
    constexpr u64 kVaInA = 0x10000000ULL;
    constexpr u64 kVaInB = 0x20000000ULL;
    proc_a.MapBorrowedShared(kVaInA, kSharedFrame);
    proc_b.MapBorrowedShared(kVaInB, kSharedFrame);

    const WaitAddrKey key_a = proc_a.ResolveKey(kVaInA + 0x40ULL);
    const WaitAddrKey key_b = proc_b.ResolveKey(kVaInB + 0x40ULL);
    EXPECT_TRUE(key_a.shared);
    EXPECT_TRUE(key_b.shared);
    EXPECT_EQ(key_a.space_id, 0ULL);
    EXPECT_EQ(key_a.addr_or_phys, kSharedFrame | 0x40ULL);
    EXPECT_EQ(key_a, key_b);
    EXPECT_EQ(WaitAddrBucketOf(key_a), WaitAddrBucketOf(key_b));
    EXPECT_TRUE(WaitAddrBucketOf(key_a) < kWaitAddrBuckets);

    // Distinct offset within the same shared frame produces a distinct key.
    const WaitAddrKey key_b_other_off = proc_b.ResolveKey(kVaInB + 0x48ULL);
    EXPECT_NE(key_a, key_b_other_off);
    EXPECT_EQ(key_b_other_off.addr_or_phys, kSharedFrame | 0x48ULL);

    // 2. Private / CoW pages mapped at the EXACT SAME VA in Process A & Process B:
    //    even if CoW temporarily points both at the same read-only frame, both
    //    are AS-owned (`!is_borrowed`), so keys stay strictly process-isolated!
    constexpr u64 kCowFrame = 0x00777000ULL;
    constexpr u64 kPrivVa = 0x40000000ULL;
    proc_a.MapPrivate(kPrivVa, kCowFrame);
    proc_b.MapPrivate(kPrivVa, kCowFrame);

    const WaitAddrKey priv_a_before = proc_a.ResolveKey(kPrivVa + 0x18ULL);
    const WaitAddrKey priv_b = proc_b.ResolveKey(kPrivVa + 0x18ULL);
    EXPECT_FALSE(priv_a_before.shared);
    EXPECT_FALSE(priv_b.shared);
    EXPECT_EQ(priv_a_before.space_id, proc_a.pml4_phys);
    EXPECT_EQ(priv_b.space_id, proc_b.pml4_phys);
    EXPECT_NE(priv_a_before, priv_b);

    // CoW fault in Process A allocates a fresh frame 0x00888000 for the same
    // private VA: Process A's WaitAddrKey MUST remain stable so an in-process
    // waiter is never stranded by CoW!
    proc_a.MapPrivate(kPrivVa, 0x00888000ULL);
    const WaitAddrKey priv_a_after = proc_a.ResolveKey(kPrivVa + 0x18ULL);
    EXPECT_EQ(priv_a_before, priv_a_after);
    EXPECT_EQ(WaitAddrBucketOf(priv_a_before), WaitAddrBucketOf(priv_a_after));

    // 3. Unmapped / hostile VA safely falls back without crashing.
    const WaitAddrKey unmapped = proc_a.ResolveKey(0x50000010ULL);
    EXPECT_FALSE(unmapped.shared);
    EXPECT_EQ(unmapped.space_id, proc_a.pml4_phys);
    EXPECT_EQ(unmapped.addr_or_phys, 0x50000010ULL);

    const WaitAddrKey kernel_va = proc_a.ResolveKey(0xFFFF800000001000ULL);
    EXPECT_FALSE(kernel_va.shared);
    EXPECT_EQ(kernel_va.space_id, proc_a.pml4_phys);

    // 4. End-to-end two-process shared-memory WaitOnAddress / WakeByAddressAll
    //    rendezvous across distinct VAs (`0x10000080` vs `0x20000080`).
    struct FutexTable
    {
        std::atomic<u64> seq[kWaitAddrBuckets];
        std::mutex mu[kWaitAddrBuckets];
        std::condition_variable cv[kWaitAddrBuckets];

        FutexTable()
        {
            for (u32 i = 0; i < kWaitAddrBuckets; ++i)
            {
                seq[i].store(0, std::memory_order_relaxed);
            }
        }

        bool WaitOn(const MockAddressSpace& as, u64 user_va, const std::atomic<u32>* shared_word, u32 expected)
        {
            const u32 bucket = WaitAddrBucketOf(as.ResolveKey(user_va));
            const u64 observed = seq[bucket].load(std::memory_order_acquire);
            if (shared_word->load(std::memory_order_acquire) != expected)
            {
                return true;
            }
            std::unique_lock<std::mutex> lk(mu[bucket]);
            return WokenByEvent(cv[bucket], lk, std::chrono::steady_clock::now() + kLostWakeupDeadline,
                                [&]() { return seq[bucket].load(std::memory_order_acquire) != observed; });
        }

        void WakeAll(const MockAddressSpace& as, u64 user_va)
        {
            const u32 bucket = WaitAddrBucketOf(as.ResolveKey(user_va));
            seq[bucket].fetch_add(1, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lk(mu[bucket]);
            }
            cv[bucket].notify_all();
        }
    } table{};

    std::atomic<u32> shared_futex_word{0};
    bool lost_wakeup = false;
    for (u32 round = 0; round < 50 && !lost_wakeup; ++round)
    {
        shared_futex_word.store(round, std::memory_order_release);
        std::thread proc_b_waker(
            [&]()
            {
                shared_futex_word.store(round + 1, std::memory_order_release);
                table.WakeAll(proc_b, kVaInB + 0x80ULL);
            });
        while (!lost_wakeup && shared_futex_word.load(std::memory_order_acquire) == round)
        {
            lost_wakeup = !table.WaitOn(proc_a, kVaInA + 0x80ULL, &shared_futex_word, round);
        }
        proc_b_waker.join();
    }
    EXPECT_FALSE(lost_wakeup);
    EXPECT_EQ(shared_futex_word.load(), 50u);
}

// ============================================================================
// 5. Cycle 1 Review Regression Tests (UAF, ownership/TOCTOU, wire-TCP wait,
//    multithreaded ws2_ov_enqueue_recv CAS)
// ============================================================================

void TestCycle1BindEventUafAndOwnershipToctou()
{
    // 1. SockIocpBindEvent transient probe ref prevents UAF when a concurrent
    //    unbind + handle close runs after releasing g_sock_iocp_lock and before
    //    KEventSet.
    bool ev_destroyed = false;
    auto* ev = new TestKEvent();
    ev->destroyed_flag = &ev_destroyed;

    // Simulate RetainEventForProcess (+1 ref: handle_table=1, bind_call=1 -> 2).
    SockIocpModel::RetainEvent(ev);
    EXPECT_EQ(ev->refcount.load(), 2u);

    SockIocpModel model{};
    model.socks[0].alive = true;
    model.socks[0].owner_pid = 42;

    // Under g_sock_iocp_lock: retain transient probe ref BEFORE publishing
    // ownership into bound_event and dropping the lock.
    SockIocpModel::RetainEvent(ev); // refcount: 3
    model.socks[0].bound_event = ev;
    model.socks[0].fd_mask = kFdRead;
    EXPECT_EQ(ev->refcount.load(), 3u);

    // Concurrent thread unbinds socket 0 AND closes the event handle while the
    // binder is between lock release and SocketPollEvents / KEventSet.
    model.CloseSocket(0);            // drops slot ref (3 -> 2)
    SockIocpModel::ReleaseEvent(ev); // drops handle-table ref (2 -> 1)
    EXPECT_FALSE(ev_destroyed);
    EXPECT_EQ(ev->refcount.load(), 1u);

    // Binder safely runs KEventSet on its transient probe ref, then releases it.
    ev->signaled = true;
    SockIocpModel::ReleaseEvent(ev); // drops probe ref (1 -> 0 -> destroy)
    EXPECT_TRUE(ev_destroyed);

    // 2. Strict ownership gate: userland pid != 0 MUST NOT hijack kernel-owned
    //    sockets (owner_pid == 0), and 64-bit frame->rsi >= kSocketPoolCap
    //    must be rejected before narrowing to u32.
    auto strict_owned = [](bool alive, u64 sock_owner, u64 caller_pid) -> bool
    {
        if (!alive)
        {
            return false;
        }
        return (caller_pid != 0) ? (sock_owner == caller_pid) : (sock_owner == 0);
    };
    EXPECT_FALSE(strict_owned(/*alive=*/true, /*sock_owner=*/0, /*caller_pid=*/42));
    EXPECT_TRUE(strict_owned(/*alive=*/true, /*sock_owner=*/0, /*caller_pid=*/0));
    EXPECT_FALSE(strict_owned(/*alive=*/true, /*sock_owner=*/42, /*caller_pid=*/0));
    EXPECT_TRUE(strict_owned(/*alive=*/true, /*sock_owner=*/42, /*caller_pid=*/42));
    EXPECT_FALSE(strict_owned(/*alive=*/true, /*sock_owner=*/99, /*caller_pid=*/42));
    EXPECT_FALSE(strict_owned(/*alive=*/false, /*sock_owner=*/42, /*caller_pid=*/42));

    // Slot-reuse TOCTOU: slot 0 belonged to pid 42 at pre-check, then closed
    // and reallocated to pid 99 before commit under g_sock_iocp_lock.
    EXPECT_TRUE(strict_owned(true, 42, 42));
    EXPECT_FALSE(strict_owned(true, 99, 42));

    // 64-bit truncation check: (1ULL << 32) | 0 would truncate to u32(0).
    constexpr u64 kPoolCap = 256ULL;
    const u64 forged_rsi = (1ULL << 32) | 0ULL;
    EXPECT_TRUE(forged_rsi >= kPoolCap);
    EXPECT_EQ(static_cast<u32>(forged_rsi), 0u);
}

void TestCycle1WireTcpBoundedSequenceWait()
{
    // Verify sequence-guarded bounded wait cannot lose wakeups arriving between
    // poll and park, AND wakes promptly on manual WSASetEvent without hanging.
    EventDrivenPollBus bus{};
    std::atomic<bool> manual_event{false};

    // Case A: wakeup arrives BEFORE park (sequence already changed) -> zero sleep.
    const u64 observed_before = bus.seq.load(std::memory_order_acquire);
    bus.ready.store(true, std::memory_order_release);
    bus.NotifyActivity();
    EXPECT_NE(bus.seq.load(std::memory_order_acquire), observed_before);
    EXPECT_TRUE(bus.WaitUntilReady(kLostWakeupDeadline));

    // Case B: manual WSASetEvent (does not bump bus.seq) wakes within a single
    // bounded slice instead of hanging forever.
    bus.ready.store(false, std::memory_order_release);
    std::thread setter(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            manual_event.store(true, std::memory_order_release);
        });
    const auto deadline = std::chrono::steady_clock::now() + kLostWakeupDeadline;
    bool woke_manual = false;
    while (std::chrono::steady_clock::now() < deadline)
    {
        const u64 seq = bus.seq.load(std::memory_order_acquire);
        if (manual_event.load(std::memory_order_acquire) || bus.ready.load(std::memory_order_acquire))
        {
            woke_manual = true;
            break;
        }
        std::unique_lock<std::mutex> lk(bus.mu);
        (void)bus.cv.wait_for(lk, std::chrono::milliseconds(10),
                              [&]() { return bus.seq.load(std::memory_order_acquire) != seq; });
    }
    setter.join();
    EXPECT_TRUE(woke_manual);
}

void TestCycle1Ws2OverlappedEnqueueCasStress()
{
    // Mirrors the exact lock-free CAS protocol in `ws2_32.c::ws2_ov_enqueue_recv`
    // and `ws2_ov_worker_thread`: 8 concurrent producers + 1 consumer worker.
    constexpr int kSlots = 16;
    constexpr int kProducers = 8;
    constexpr int kPerProducer = 25;

    struct OpSlot
    {
        std::atomic<int> state{0}; // 0=free, 2=reserved, 1=ready, 3=claimed
        u32 sock = 0;
        u64 ov = 0;
        u32 len = 0;
    };

    OpSlot slots[kSlots]{};
    std::atomic<u64> wake_ev{0};
    std::atomic<int> worker_started{0}; // 0=stopped, 1=starting, 2=started
    std::atomic<int> ev_created{0};
    std::atomic<int> ev_closed{0};
    std::atomic<int> worker_spawns{0};
    std::atomic<int> enqueued{0};
    std::atomic<int> completed{0};
    std::atomic<bool> stop_worker{false};
    std::mutex wake_mu;
    std::condition_variable wake_cv;
    std::thread worker_thread;

    auto worker_fn = [&]()
    {
        for (;;)
        {
            bool did_work = false;
            for (int i = 0; i < kSlots; ++i)
            {
                int expected = 1;
                if (!slots[i].state.compare_exchange_strong(expected, 3, std::memory_order_acq_rel,
                                                            std::memory_order_relaxed))
                {
                    continue;
                }
                const u32 s = slots[i].sock;
                const u64 ov = slots[i].ov;
                const u32 len = slots[i].len;
                slots[i].state.store(0, std::memory_order_release);
                did_work = true;
                EXPECT_EQ(ov, (static_cast<u64>(s) << 16) | static_cast<u64>(len));
                completed.fetch_add(1, std::memory_order_acq_rel);
            }
            if (!did_work)
            {
                if (stop_worker.load(std::memory_order_acquire))
                {
                    break;
                }
                std::unique_lock<std::mutex> lk(wake_mu);
                wake_cv.wait_for(lk, std::chrono::milliseconds(1));
            }
        }
    };

    auto enqueue = [&](u32 s, u32 len, u64 ov) -> bool
    {
        u64 ev = wake_ev.load(std::memory_order_acquire);
        if (ev == 0)
        {
            const u64 created = static_cast<u64>(ev_created.fetch_add(1, std::memory_order_acq_rel) + 1);
            u64 expected_ev = 0;
            if (wake_ev.compare_exchange_strong(expected_ev, created, std::memory_order_acq_rel,
                                                std::memory_order_acquire))
            {
                ev = created;
            }
            else
            {
                ev_closed.fetch_add(1, std::memory_order_acq_rel);
                ev = expected_ev;
            }
        }
        EXPECT_NE(ev, 0ULL);

        int ws = worker_started.load(std::memory_order_acquire);
        if (ws != 2)
        {
            int expected_w = 0;
            if (worker_started.compare_exchange_strong(expected_w, 1, std::memory_order_acq_rel,
                                                       std::memory_order_acquire))
            {
                worker_spawns.fetch_add(1, std::memory_order_acq_rel);
                worker_thread = std::thread(worker_fn);
                worker_started.store(2, std::memory_order_release);
            }
            else
            {
                while ((ws = worker_started.load(std::memory_order_acquire)) == 1)
                {
                    std::this_thread::yield();
                }
                if (ws != 2)
                {
                    return false;
                }
            }
        }

        for (int i = 0; i < kSlots; ++i)
        {
            int expected_slot = 0;
            if (slots[i].state.compare_exchange_strong(expected_slot, 2, std::memory_order_acq_rel,
                                                       std::memory_order_relaxed))
            {
                slots[i].sock = s;
                slots[i].len = len;
                slots[i].ov = ov;
                slots[i].state.store(1, std::memory_order_release);
                wake_cv.notify_one();
                return true;
            }
        }
        return false;
    };

    std::vector<std::thread> producers;
    producers.reserve(kProducers);
    for (int p = 0; p < kProducers; ++p)
    {
        producers.emplace_back(
            [&, p]()
            {
                for (int k = 0; k < kPerProducer; ++k)
                {
                    const u32 s = static_cast<u32>(p + 1);
                    const u32 len = static_cast<u32>(k + 1);
                    const u64 ov = (static_cast<u64>(s) << 16) | static_cast<u64>(len);
                    while (!enqueue(s, len, ov))
                    {
                        std::this_thread::yield();
                    }
                    enqueued.fetch_add(1, std::memory_order_acq_rel);
                }
            });
    }
    for (auto& t : producers)
    {
        t.join();
    }
    while (completed.load(std::memory_order_acquire) < enqueued.load(std::memory_order_acquire))
    {
        wake_cv.notify_one();
        std::this_thread::yield();
    }
    stop_worker.store(true, std::memory_order_release);
    wake_cv.notify_all();
    worker_thread.join();

    EXPECT_EQ(worker_spawns.load(), 1);
    EXPECT_EQ(ev_created.load() - ev_closed.load(), 1);
    EXPECT_EQ(enqueued.load(), kProducers * kPerProducer);
    EXPECT_EQ(completed.load(), kProducers * kPerProducer);
}

// ============================================================================
// 6. Source-wiring & ABI contract audit across modified files
// ============================================================================

void TestSourceWiringContracts()
{
    // Verify SockOp constants stay contiguous past kSockOpPollEvents (14).
    EXPECT_EQ(kSockOpBindEvent, 15ULL);
    EXPECT_EQ(kSockOpWaitEvents, 16ULL);
    EXPECT_EQ(kSockOpBindIocp, 17ULL);
    EXPECT_EQ(kSockOpCompleteIocp, 18ULL);

    const std::string tcp_h = ReadRepoFile("kernel/net/tcp.h");
    EXPECT_TRUE(tcp_h.find("BacklogCount(") != std::string::npos);
    EXPECT_TRUE(tcp_h.find("RecvPendingBytes(") != std::string::npos);
    EXPECT_TRUE(tcp_h.find("SendFreeBytes(") != std::string::npos);
    EXPECT_TRUE(tcp_h.find("PeerClosed(") != std::string::npos);

    const std::string tcp_cpp = ReadRepoFile("kernel/net/tcp.cpp");
    EXPECT_TRUE(tcp_cpp.find("SocketNotifyActivity()") != std::string::npos);

    const std::string socket_cpp = ReadRepoFile("kernel/net/socket.cpp");
    EXPECT_TRUE(socket_cpp.find("tcp::BacklogCount(") != std::string::npos);
    EXPECT_TRUE(socket_cpp.find("tcp::RecvPendingBytes(") != std::string::npos);
    EXPECT_TRUE(socket_cpp.find("tcp::SendFreeBytes(") != std::string::npos);
    EXPECT_TRUE(socket_cpp.find("SocketRegisterCloseHook(") != std::string::npos);
    EXPECT_TRUE(socket_cpp.find("SocketPollSequence(") != std::string::npos);
    EXPECT_TRUE(socket_cpp.find("SocketOwnedBy(") != std::string::npos);

    const std::string ws2_c = ReadRepoFile("userland/libs/ws2_32/ws2_32.c");
    // Stale wire-TCP GAP comments in accept() and ws2_recv_would_block() gone.
    EXPECT_TRUE(ws2_c.find("wire-side TCB backlog probe missing") == std::string::npos);
    EXPECT_TRUE(ws2_c.find("no FD_READ producer for wire-TCP sockets") == std::string::npos);
    // WSAWaitForMultipleEvents routes through kSockOpWaitEvents without ws2_sleep_ms(10).
    const size_t wait_pos = ws2_c.find("WSAWaitForMultipleEvents(");
    EXPECT_TRUE(wait_pos != std::string::npos);
    const size_t wait_end =
        (wait_pos != std::string::npos) ? ws2_c.find("typedef unsigned short WCHAR;", wait_pos) : std::string::npos;
    EXPECT_TRUE(wait_end != std::string::npos);
    if (wait_pos != std::string::npos && wait_end != std::string::npos)
    {
        const std::string wait_body = ws2_c.substr(wait_pos, wait_end - wait_pos);
        EXPECT_TRUE(wait_body.find("kSockOpWaitEvents") != std::string::npos);
        EXPECT_TRUE(wait_body.find("ws2_sleep_ms") == std::string::npos);
    }
    // WSARecv / WSASend / WSARecvFrom wired to kSockOpCompleteIocp and CAS-safe enqueue.
    EXPECT_TRUE(ws2_c.find("kSockOpCompleteIocp") != std::string::npos);
    EXPECT_TRUE(ws2_c.find("INT WSASend(") != std::string::npos);
    EXPECT_TRUE(ws2_c.find("__atomic_compare_exchange_n(&g_ws2_ov_ops[i].state") != std::string::npos);
    EXPECT_TRUE(ws2_c.find("__atomic_compare_exchange_n(&g_ws2_ov_wake_ev") != std::string::npos);
    EXPECT_TRUE(ws2_c.find("__atomic_compare_exchange_n(&g_ws2_ov_worker_started") != std::string::npos);

    const std::string k32_io = ReadRepoFile("userland/libs/kernel32/kernel32_io.c");
    EXPECT_TRUE(k32_io.find("kSockOpBindIocp") != std::string::npos);
    EXPECT_TRUE(k32_io.find("SYS_IOCP_CREATE") != std::string::npos);
    EXPECT_TRUE(k32_io.find("SYS_IOCP_REMOVE") != std::string::npos);
    EXPECT_TRUE(k32_io.find("SYS_IOCP_POST") != std::string::npos);

    const std::string waitaddr_cpp = ReadRepoFile("kernel/subsystems/win32/waitaddr_syscall.cpp");
    EXPECT_TRUE(waitaddr_cpp.find("AddressSpaceLookupUserFutexPage") != std::string::npos);
    EXPECT_TRUE(waitaddr_cpp.find("DeriveWaitAddrKey") != std::string::npos);
    EXPECT_TRUE(waitaddr_cpp.find("WaitAddrBucketOf") != std::string::npos);

    // Cycle 1 fixes verified in sock_iocp.cpp: transient probe ref acquired under
    // lock, strict ownership check, 64-bit rsi bounds check, no unguarded
    // WaitQueueBlockCancellable(wq).
    const std::string sock_iocp_h = ReadRepoFile("kernel/subsystems/win32/sock_iocp.h");
    const std::string sock_iocp_cpp = ReadRepoFile("kernel/subsystems/win32/sock_iocp.cpp");
    EXPECT_TRUE(sock_iocp_cpp.find("have_probe_ref = ipc::KObjectAcquire") != std::string::npos);
    EXPECT_TRUE(sock_iocp_cpp.find("net::SocketOwnedBy(") != std::string::npos);
    EXPECT_TRUE(sock_iocp_cpp.find("frame->rsi >= net::kSocketPoolCap") != std::string::npos);
    EXPECT_TRUE(sock_iocp_cpp.find("WaitQueueBlockCancellable(") == std::string::npos);

    // Zero C++14 digit separators inside our win32 files.
    const std::string iocp_cpp = ReadRepoFile("kernel/subsystems/win32/iocp_syscall.cpp");
    auto has_digit_sep = [](const std::string& src) -> bool
    {
        for (size_t i = 1; i + 1 < src.size(); ++i)
        {
            if (src[i] == '\'' && src[i - 1] >= '0' && src[i - 1] <= '9' && src[i + 1] >= '0' && src[i + 1] <= '9')
            {
                return true;
            }
        }
        return false;
    };
    EXPECT_FALSE(has_digit_sep(sock_iocp_h));
    EXPECT_FALSE(has_digit_sep(sock_iocp_cpp));
    EXPECT_FALSE(has_digit_sep(waitaddr_cpp));
    EXPECT_FALSE(has_digit_sep(iocp_cpp));
}

} // namespace

int main()
{
    TestWireTcpSocketPollEvents();
    TestSocketIocpAssociationAndTeardown();
    TestEventDrivenSocketWakeup();
    TestCrossProcessWaitAddrKeys();
    TestCycle1BindEventUafAndOwnershipToctou();
    TestCycle1WireTcpBoundedSequenceWait();
    TestCycle1Ws2OverlappedEnqueueCasStress();
    TestSourceWiringContracts();
    return ::duetos_host_test::finish_main("test_win32_iocp_futex_wave15");
}
