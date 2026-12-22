/*
 * DuetOS — TCP v1 implementation: TCB table + public API.
 *
 * See tcp.h for the public surface, and wiki/networking/TCP-State-Machine.md
 * for the design + RFC mapping. This TU owns the TCB table, the
 * lookup helpers, allocation/release, and the user-facing Listen /
 * Connect / Accept / Send / Recv / Close API. The state machine
 * (segment dispatcher + RFC-793 transitions) lives in tcp_segment.cpp;
 * the periodic timer in tcp_timer.cpp; the selftest in tcp_selftest.cpp.
 *
 * Concurrency: every public entry and the RX/timer paths take the
 * shared IRQ-save TCB spinlock. Internal state-machine helpers require
 * that lock to be held. The global lock is intentionally simple for
 * this cap; per-bucket locks remain a follow-up optimization.
 */

#include "net/ipv6.h"
#include "net/socket.h"
#include "net/tcp.h"
#include "net/tcp_internal.h"
#include "net/tcp_send_policy.h"

#include "drivers/net/net.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/random.h"
#include "util/string.h"
#include "util/compiler.h"

namespace duetos::net::tcp
{

namespace internal
{

// constinit: these live in a header (tcp_internal.h) and are touched on
// early boot paths; constant (zero) initialization is required because the
// kernel only walks .init_array after the heap is online.
constinit Tcb g_tcbs[kTcbCap] = {};
constinit u16 g_buckets[kTcbBuckets] = {};
constinit Stats g_stats = {};
constinit bool g_initialised = false;

// Ephemeral port pool — kicked off above the well-known + reserved
// range. Wraps in RFC-6056 dynamic range. Allocated under g_tcb_lock.
constinit u16 g_ephemeral_cursor = 49152;

// ML-02 (net-0): see tcp_internal.h. Seeded in tcp::Init (tcp_timer.cpp).
constinit u64 g_isn_secret = 0;
constinit u32 g_rcv_growth_bytes = 0;
// Tagged with `kLockClassNetTcb` for lockdep. May nest above
// `kLockClassNetInterface` (via NetStackTransmit) and `kLockClassSched`
// (via WaitQueueWakeAll); never acquires `kLockClassNetSocket` or any
// Sleep-kind lock.
constinit sync::SpinLock g_tcb_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassNetTcb};

u64 NowTicks()
{
    return ::duetos::time::TickCount();
}

u32 MsToTicks(u32 ms)
{
    return (ms + 9) / 10;
}

bool IpEq(Ipv4Address a, Ipv4Address b)
{
    for (u64 i = 0; i < 4; ++i)
        if (a.octets[i] != b.octets[i])
            return false;
    return true;
}

bool IpZero(Ipv4Address a)
{
    return a.octets[0] == 0 && a.octets[1] == 0 && a.octets[2] == 0 && a.octets[3] == 0;
}

DUETOS_NO_SANITIZE_WRAP u32 BucketHash(NetInterfaceBinding binding, Ipv4Address local_ip, u16 local_port,
                                       Ipv4Address peer_ip, u16 peer_port)
{
    u32 h = 5381u;
    h = ((h << 5) + h) + binding.iface_index;
    h = ((h << 5) + h) + u32(binding.generation);
    h = ((h << 5) + h) + u32(binding.generation >> 32);
    h = ((h << 5) + h) + local_port;
    h = ((h << 5) + h) + peer_port;
    for (u32 i = 0; i < 4; ++i)
        h = ((h << 5) + h) + local_ip.octets[i];
    for (u32 i = 0; i < 4; ++i)
        h = ((h << 5) + h) + peer_ip.octets[i];
    return h & (kTcbBuckets - 1);
}

DUETOS_NO_SANITIZE_WRAP u32 BucketHashV6(NetInterfaceBinding binding, const Ipv6Address& local_ip6, u16 local_port,
                                         const Ipv6Address& remote_ip6, u16 peer_port)
{
    u32 h = 5381u;
    h = ((h << 5) + h) + 6u; // domain separator from IPv4
    h = ((h << 5) + h) + binding.iface_index;
    h = ((h << 5) + h) + u32(binding.generation);
    h = ((h << 5) + h) + u32(binding.generation >> 32);
    h = ((h << 5) + h) + local_port;
    h = ((h << 5) + h) + peer_port;
    for (u32 i = 0; i < 16; ++i)
        h = ((h << 5) + h) + local_ip6.octets[i];
    for (u32 i = 0; i < 16; ++i)
        h = ((h << 5) + h) + remote_ip6.octets[i];
    return h & (kTcbBuckets - 1);
}

// ML-02 (net-0): RFC 6528 keyed initial sequence number. Replaces the
// predictable LCG (NowTicks * prime) that leaked the ISN to any off-path
// attacker who could estimate the coarse boot-relative tick (CWE-330).
// FNV-1a mixes the per-boot secret with the connection 4-tuple, then a
// coarse clock term is added so two connections on the same 4-tuple still
// advance monotonically (TIME_WAIT old-duplicate protection).
DUETOS_NO_SANITIZE_WRAP u32 GenIsn(Ipv4Address local_ip, u16 local_port, Ipv4Address peer_ip, u16 peer_port)
{
    u64 h = 0xCBF29CE484222325ull ^ g_isn_secret;
    const auto mix = [&h](u64 v) DUETOS_NO_SANITIZE_WRAP { h = (h ^ v) * 0x100000001B3ull; };
    for (u32 i = 0; i < 4; ++i)
        mix(local_ip.octets[i]);
    for (u32 i = 0; i < 4; ++i)
        mix(peer_ip.octets[i]);
    mix(local_port);
    mix(peer_port);
    // Fold the 64-bit hash down to 32 bits, then add the coarse clock.
    const u32 keyed = u32(h ^ (h >> 32));
    return u32(NowTicks() >> 6) + keyed;
}

DUETOS_NO_SANITIZE_WRAP u32 GenIsnV6(const Ipv6Address& local_ip6, u16 local_port, const Ipv6Address& remote_ip6,
                                     u16 peer_port)
{
    u64 h = 0xCBF29CE484222325ull ^ g_isn_secret ^ 0x0606060606060606ull;
    const auto mix = [&h](u64 v) DUETOS_NO_SANITIZE_WRAP { h = (h ^ v) * 0x100000001B3ull; };
    for (u32 i = 0; i < 16; ++i)
        mix(local_ip6.octets[i]);
    for (u32 i = 0; i < 16; ++i)
        mix(remote_ip6.octets[i]);
    mix(local_port);
    mix(peer_port);
    const u32 keyed = u32(h ^ (h >> 32));
    return u32(NowTicks() >> 6) + keyed;
}

static_assert(kTcbCap < 0xFFFFu);

TcbId MakeId(u32 idx, u64 generation)
{
    // Bits[63:16] = generation, bits[15:0] = idx + 1 (so idx 0 is
    // a valid handle and TcbId == 0 still means "invalid").
    return (generation << 16) | ((idx + 1) & 0xFFFFu);
}

bool DecodeId(TcbId id, u32* out_idx)
{
    if (id == kInvalidTcbId)
        return false;
    const u32 idx_plus_one = u32(id & 0xFFFFu);
    if (idx_plus_one == 0 || idx_plus_one > kTcbCap)
        return false;
    const u32 idx = idx_plus_one - 1;
    if (!g_tcbs[idx].in_use || g_tcbs[idx].initializing)
        return false;
    if (MakeId(idx, g_tcbs[idx].generation) != id)
        return false;
    *out_idx = idx;
    return true;
}

Tcb* TcbFromId(TcbId id)
{
    u32 idx;
    if (!DecodeId(id, &idx))
        return nullptr;
    return &g_tcbs[idx];
}

void BucketInsert(u32 idx)
{
    Tcb& t = g_tcbs[idx];
    const u32 h = t.is_ipv6 ? BucketHashV6(t.interface_binding, t.local_ip6, t.local_port, t.remote_ip6, t.peer_port)
                            : BucketHash(t.interface_binding, t.local_ip, t.local_port, t.peer_ip, t.peer_port);
    t.bucket_next = g_buckets[h];
    g_buckets[h] = u16(idx);
}

void BucketRemove(u32 idx)
{
    Tcb& t = g_tcbs[idx];
    const u32 h = t.is_ipv6 ? BucketHashV6(t.interface_binding, t.local_ip6, t.local_port, t.remote_ip6, t.peer_port)
                            : BucketHash(t.interface_binding, t.local_ip, t.local_port, t.peer_ip, t.peer_port);
    u16* prev = &g_buckets[h];
    while (*prev != kBucketNone)
    {
        if (*prev == u16(idx))
        {
            *prev = t.bucket_next;
            t.bucket_next = kBucketNone;
            return;
        }
        prev = &g_tcbs[*prev].bucket_next;
    }
}

u32 LookupExact(NetInterfaceBinding binding, Ipv4Address local_ip, u16 local_port, Ipv4Address peer_ip, u16 peer_port)
{
    const u32 h = BucketHash(binding, local_ip, local_port, peer_ip, peer_port);
    u16 idx = g_buckets[h];
    while (idx != kBucketNone)
    {
        Tcb& t = g_tcbs[idx];
        if (t.in_use && !t.is_listener && !t.is_ipv6 && NetInterfaceBindingEqual(t.interface_binding, binding) &&
            t.local_port == local_port && t.peer_port == peer_port && IpEq(t.local_ip, local_ip) &&
            IpEq(t.peer_ip, peer_ip))
            return idx;
        idx = t.bucket_next;
    }
    return kTcbCap;
}

u32 LookupExactV6(NetInterfaceBinding binding, const Ipv6Address& local_ip6, u16 local_port,
                  const Ipv6Address& remote_ip6, u16 peer_port)
{
    const u32 h = BucketHashV6(binding, local_ip6, local_port, remote_ip6, peer_port);
    u16 idx = g_buckets[h];
    while (idx != kBucketNone)
    {
        Tcb& t = g_tcbs[idx];
        if (t.in_use && !t.is_listener && t.is_ipv6 && NetInterfaceBindingEqual(t.interface_binding, binding) &&
            t.local_port == local_port && t.peer_port == peer_port && Ipv6AddressEqual(t.local_ip6, local_ip6) &&
            Ipv6AddressEqual(t.remote_ip6, remote_ip6))
            return idx;
        idx = t.bucket_next;
    }
    return kTcbCap;
}

u32 LookupListener(NetInterfaceBinding binding, u16 local_port)
{
    for (u32 i = 0; i < kTcbCap; ++i)
    {
        Tcb& t = g_tcbs[i];
        if (t.in_use && !t.initializing && t.is_listener && !t.is_ipv6 &&
            NetInterfaceBindingEqual(t.interface_binding, binding) && t.local_port == local_port)
            return i;
    }
    return kTcbCap;
}

u32 LookupListenerV6(NetInterfaceBinding binding, const Ipv6Address& dst_ip6, u16 local_port)
{
    u32 wildcard_match = kTcbCap;
    for (u32 i = 0; i < kTcbCap; ++i)
    {
        Tcb& t = g_tcbs[i];
        if (!t.in_use || t.initializing || !t.is_listener || !t.is_ipv6 ||
            !NetInterfaceBindingEqual(t.interface_binding, binding) || t.local_port != local_port)
            continue;
        if (Ipv6AddressEqual(t.local_ip6, dst_ip6))
            return i;
        if (Ipv6AddressIsZero(t.local_ip6) && wildcard_match == kTcbCap)
            wildcard_match = i;
    }
    return wildcard_match;
}

u32 AllocSlot()
{
    for (u32 i = 0; i < kTcbCap; ++i)
        if (!g_tcbs[i].in_use)
            return i;
    return kTcbCap;
}

u16 AllocEphemeralPort()
{
    for (u32 attempts = 0; attempts < 65536; ++attempts)
    {
        u16 candidate = g_ephemeral_cursor;
        ++g_ephemeral_cursor;
        if (g_ephemeral_cursor < 49152 || g_ephemeral_cursor == 0)
            g_ephemeral_cursor = 49152;
        if (candidate == 0)
            continue;
        // Make sure no listener / connected TCB owns this port.
        bool in_use = false;
        for (u32 i = 0; i < kTcbCap; ++i)
        {
            if (g_tcbs[i].in_use && g_tcbs[i].local_port == candidate)
            {
                in_use = true;
                break;
            }
        }
        if (!in_use)
            return candidate;
    }
    return 0;
}

void ResetTcbStorage(Tcb& t)
{
    // Zero non-pointer fields. We can't memset the whole struct
    // because the heap-backed buffers (sndbuf/rcvbuf/rtx/oo) outlive
    // a state reset; they're freed only on FreeTcbBuffers.
    t.in_use = false;
    t.is_listener = false;
    t.state = State::Closed;
    t.retries = 0;
    t.interface_binding = kInvalidNetInterfaceBinding;
    t.local_ip = {};
    t.peer_ip = {};
    t.local_port = 0;
    t.peer_port = 0;
    for (u32 i = 0; i < 6; ++i)
        t.local_mac.octets[i] = 0;
    for (u32 i = 0; i < 6; ++i)
        t.peer_mac.octets[i] = 0;
    t.is_ipv6 = false;
    t.local_ip6 = {};
    t.remote_ip6 = {};
    t.refs = 0;
    t.initializing = false;
    t.backlog_max = 0;
    t.backlog_count = 0;
    t.syn_backlog_count = 0;
    t.backlog_head = 0;
    t.backlog_tail = 0;
    for (u32 i = 0; i < kListenBacklogMax; ++i)
        t.backlog_ring[i] = 0;
    t.accept_wq.head = nullptr;
    t.accept_wq.tail = nullptr;
    t.parent_listener = 0;
    t.iss = 0;
    t.irs = 0;
    t.snd_una = 0;
    t.snd_nxt = 0;
    t.snd_wnd = 65535;
    t.snd_wl1 = 0;
    t.snd_wl2 = 0;
    t.rcv_nxt = 0;
    t.rcv_wnd = kRcvBufBytes;
    t.snd_wscale = 0;
    t.rcv_wscale = 0;
    t.peer_supports_wscale = false;
    t.peer_supports_timestamps = false;
    t.peer_supports_sack = false;
    t.sack_high = 0;
    // RFC 6675 scoreboard: free any holes a previous incarnation of
    // this slot left behind (no-op on a fresh slot — teardown already
    // funnels through FreeTcbBuffers).
    SackScoreboardClear(t);
    t.ecn_ok = false;
    t.peer_ce_pending = false;
    t.sent_cwr = false;
    t.ecn_react_seq = 0;
    AccEcnReset(t.accecn);
    t.ts_recent = 0;
    t.ts_recent_age_ticks = 0;
    t.mss_send = kDefaultMss;
    t.cwnd = 4u * kDefaultMss; // IW=4 (RFC-3390 lower bound is fine for v0)
    t.ssthresh = 0x7FFFFFFFu;
    t.dup_acks = 0;
    t.in_fast_recovery = false;
    t.cubic.last_max_cwnd = 0;
    t.cubic.bic_origin_point = 0;
    t.cubic.bic_K = 0;
    t.cubic.tcp_cwnd = 0;
    t.cubic.cnt = 0;
    t.cubic.cwnd_cnt = 0;
    t.cubic.ack_cnt = 0;
    t.cubic.delay_min_ticks = 0;
    t.cubic.epoch_start = 0;
    t.cubic.enabled = true; // CUBIC on by default, NewReno-floored
    t.rtt_have_sample = false;
    t.srtt_ticks = 0;
    t.rttvar_ticks = 0;
    t.rto_ticks = MsToTicks(kInitialRtoMs);
    t.rtx_deadline = 0;
    t.timewait_deadline = 0;
    t.delack_deadline = 0;
    t.keepalive_deadline = 0;
    t.persist_deadline = 0;
    t.persist_backoff_ticks = 0;
    t.delack_pending = false;
    t.keepalive_on = false;
    t.keepalive_unanswered = 0;
    t.nodelay = false;
    t.sws_override = false;
    t.max_snd_wnd = 0;
    t.ack_reply_round_start = 0;
    t.ack_replies = 0;
    t.peer_fin_seen = false;
    t.peer_fin_seq = 0;
    t.tx_closed = false;
    t.read_wq.head = nullptr;
    t.read_wq.tail = nullptr;
    t.write_wq.head = nullptr;
    t.write_wq.tail = nullptr;
    t.connect_wq.head = nullptr;
    t.connect_wq.tail = nullptr;
    t.bucket_next = kBucketNone;
    t.sndbuf_head = 0;
    t.sndbuf_tail = 0;
    t.sndbuf_count = 0;
    t.rcvbuf_head = 0;
    t.rcvbuf_tail = 0;
    t.rcvbuf_count = 0;
    t.rtx_count = 0;
    t.oo_count = 0;
    t.oo_newest = 0;
    t.rcv_round_start = 0;
    t.rcv_round_bytes = 0;
    t.rcv_growing = false;
    t.handshake_rtt_ticks = kDefaultRcvRttTicks;
    t.handshake_sent_ticks = 0;
}

bool AllocTcbBuffers(Tcb& t)
{
    t.sndbuf = static_cast<u8*>(mm::KMalloc(kSndBufBytes));
    if (t.sndbuf == nullptr)
        return false;
    t.rcvbuf = static_cast<u8*>(mm::KMalloc(kRcvBufBytes));
    if (t.rcvbuf == nullptr)
    {
        mm::KFree(t.sndbuf);
        t.sndbuf = nullptr;
        return false;
    }
    t.rtx_queue = static_cast<SegmentBuf*>(mm::KMalloc(sizeof(SegmentBuf) * kRtxQueueMax));
    if (t.rtx_queue == nullptr)
    {
        mm::KFree(t.rcvbuf);
        mm::KFree(t.sndbuf);
        t.rcvbuf = nullptr;
        t.sndbuf = nullptr;
        return false;
    }
    for (u32 i = 0; i < kRtxQueueMax; ++i)
        t.rtx_queue[i].len = 0;
    t.rcvbuf_cap = kRcvBufBytes;
    return true;
}

static void ReleaseRcvGrowth(u32 bytes)
{
    __atomic_fetch_sub(&g_rcv_growth_bytes, bytes, __ATOMIC_RELAXED);
}

static bool ReserveRcvGrowth(u32 bytes)
{
    u32 used = __atomic_load_n(&g_rcv_growth_bytes, __ATOMIC_RELAXED);
    do
    {
        if (used > kRcvGrowthBudgetBytes || bytes > kRcvGrowthBudgetBytes - used)
            return false;
    } while (!__atomic_compare_exchange_n(&g_rcv_growth_bytes, &used, used + bytes, false, __ATOMIC_RELAXED,
                                          __ATOMIC_RELAXED));
    return true;
}

void FreeTcbBuffers(Tcb& t)
{
    SackScoreboardClear(t);
    if (t.sndbuf != nullptr)
    {
        mm::KFree(t.sndbuf);
        t.sndbuf = nullptr;
    }
    if (t.rcvbuf != nullptr)
    {
        mm::KFree(t.rcvbuf);
        t.rcvbuf = nullptr;
        if (t.rcvbuf_cap > kRcvBufBytes)
            ReleaseRcvGrowth(t.rcvbuf_cap - kRcvBufBytes);
        t.rcvbuf_cap = 0;
    }
    if (t.rtx_queue != nullptr)
    {
        mm::KFree(t.rtx_queue);
        t.rtx_queue = nullptr;
    }
}

} // namespace internal

const char* StateName(State s)
{
    switch (s)
    {
    case State::Closed:
        return "CLOSED";
    case State::Listen:
        return "LISTEN";
    case State::SynSent:
        return "SYN_SENT";
    case State::SynRcvd:
        return "SYN_RCVD";
    case State::Established:
        return "ESTABLISHED";
    case State::FinWait1:
        return "FIN_WAIT_1";
    case State::FinWait2:
        return "FIN_WAIT_2";
    case State::CloseWait:
        return "CLOSE_WAIT";
    case State::Closing:
        return "CLOSING";
    case State::LastAck:
        return "LAST_ACK";
    case State::TimeWait:
        return "TIME_WAIT";
    }
    return "?";
}

Stats StatsRead()
{
    auto flags = sync::SpinLockAcquire(internal::g_tcb_lock);
    Stats s = internal::g_stats;
    u64 alive = 0;
    for (u32 i = 0; i < kTcbCap; ++i)
        if (internal::g_tcbs[i].in_use && !internal::g_tcbs[i].initializing)
            ++alive;
    s.tcbs_alive = alive;
    sync::SpinLockRelease(internal::g_tcb_lock, flags);
    return s;
}

// -------------------------------------------------------------------
// Public API — Listen / Accept / Connect / Send / Recv / Close.
// All grab the shared TCB lock on entry and release it on every exit path.
// -------------------------------------------------------------------

TcbId Listen(u32 iface_index, Ipv4Address local_ip, u16 local_port, u32 backlog)
{
    using namespace internal;
    if (backlog == 0)
        backlog = 1;
    if (backlog > kListenBacklogMax)
        backlog = kListenBacklogMax;
    if (local_port == 0)
        return kInvalidTcbId;
    const StackInterfacePinGuard interface_guard(iface_index);
    if (!interface_guard)
        return kInvalidTcbId;
    const NetInterfaceSnapshot& interface = interface_guard.snapshot();

    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    if (LookupListener(interface.binding, local_port) != kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    const u32 idx = AllocSlot();
    if (idx == kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    Tcb& t = g_tcbs[idx];
    const u64 gen = t.generation + 1;
    ResetTcbStorage(t);
    t.generation = gen;
    t.in_use = true;
    t.is_listener = true;
    t.state = State::Listen;
    t.interface_binding = interface.binding;
    t.local_ip = local_ip;
    t.local_mac = interface.mac;
    t.local_port = local_port;
    t.backlog_max = backlog;
    t.refs = 1;
    // Listener doesn't go into the 5-tuple bucket — it'd collide
    // with future children that share its local_port. LookupListener
    // does a linear scan, fast enough at v0 cap.
    t.bucket_next = kBucketNone;
    ++g_stats.listens;
    sync::SpinLockRelease(g_tcb_lock, flags);
    return MakeId(idx, gen);
}

namespace
{

// A queued child is accept()able once its handshake completed, including
// after the peer half-closed it before accept() (RFC 9293 3.10.7.4: a FIN
// in ESTABLISHED moves to CLOSE-WAIT). Its received data and the EOF still
// belong to whoever accepts it.
bool ChildAcceptable(const internal::Tcb& ct)
{
    return ct.state == State::Established || ct.state == State::CloseWait;
}

// Caller holds g_tcb_lock. Pops the listener's accept ring until it finds
// an acceptable child of the listener's family. A stale ID (child already
// dropped) is discarded. A child still allocated but no longer acceptable
// is reset and dropped here: its only reference was the ring slot just
// popped, so leaving it would leak the TCB slot and its buffers.
TcbId PopAcceptableChild(internal::Tcb& lp)
{
    using namespace internal;
    while (lp.backlog_count != 0)
    {
        const TcbId child_id = lp.backlog_ring[lp.backlog_tail];
        lp.backlog_tail = (lp.backlog_tail + 1) % kListenBacklogMax;
        --lp.backlog_count;
        Tcb* ct = TcbFromId(child_id);
        if (ct == nullptr || !ct->in_use)
            continue; // child was dropped after being queued
        if (!ct->is_listener && ct->is_ipv6 == lp.is_ipv6 && ChildAcceptable(*ct))
            return child_id;
        if (!ct->is_listener)
        {
            if (ct->state != State::Closed && ct->state != State::TimeWait)
            {
                SendSegment(*ct, kFlagRst | kFlagAck, ct->snd_nxt, ct->rcv_nxt, nullptr, 0);
                ++g_stats.rst_tx;
            }
            DropTcb(u32(ct - &g_tcbs[0]));
        }
    }
    return kInvalidTcbId;
}

} // namespace

TcbId AcceptNonblocking(TcbId listener, Ipv4Address* out_peer_ip, u16* out_peer_port)
{
    using namespace internal;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* lp = TcbFromId(listener);
    if (lp == nullptr || !lp->is_listener)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    const TcbId child_id = PopAcceptableChild(*lp);
    if (child_id != kInvalidTcbId)
    {
        Tcb* ct = TcbFromId(child_id);
        if (out_peer_ip != nullptr)
            *out_peer_ip = ct->peer_ip;
        if (out_peer_port != nullptr)
            *out_peer_port = ct->peer_port;
        ++g_stats.accepts;
        sync::SpinLockRelease(g_tcb_lock, flags);
        SocketNotifyActivity();
        return child_id;
    }
    sync::SpinLockRelease(g_tcb_lock, flags);
    return kInvalidTcbId;
}

sched::WaitQueue* AcceptWaitQueue(TcbId listener)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* lp = TcbFromId(listener);
    if (lp == nullptr || !lp->is_listener)
        return nullptr;
    return &lp->accept_wq;
}

TcbId Connect(u32 iface_index, Ipv4Address dst_ip, u16 dst_port, u16 local_port)
{
    using namespace internal;
    const StackInterfacePinGuard interface_guard(iface_index);
    if (!interface_guard)
        return kInvalidTcbId;
    const NetInterfaceSnapshot& interface = interface_guard.snapshot();
    MacAddress peer_mac{};
    if (!NetResolveIpv4Destination(interface.binding, dst_ip, &peer_mac))
        return kInvalidTcbId;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    if (local_port == 0)
    {
        local_port = AllocEphemeralPort();
        if (local_port == 0)
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return kInvalidTcbId;
        }
    }
    // Source IP — bind to the iface's IP. The caller may pass 0.
    const Ipv4Address local_ip = interface.ip;
    if (LookupExact(interface.binding, local_ip, local_port, dst_ip, dst_port) != kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    const u32 idx = AllocSlot();
    if (idx == kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    Tcb& t = g_tcbs[idx];
    const u64 gen = t.generation + 1;
    ResetTcbStorage(t);
    t.generation = gen;
    MarkTcbLive(t);
    t.initializing = true;
    // Pin the chosen local port before releasing g_tcb_lock so a peer CPU
    // running AllocEphemeralPort() cannot hand out the same port while
    // AllocTcbBuffers() allocates the rings unlocked.
    t.local_port = local_port;
    sync::SpinLockRelease(g_tcb_lock, flags);
    if (!AllocTcbBuffers(t))
    {
        flags = sync::SpinLockAcquire(g_tcb_lock);
        t.local_port = 0;
        t.in_use = false;
        t.initializing = false;
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    flags = sync::SpinLockAcquire(g_tcb_lock);
    // Re-check for a duplicate 5-tuple inserted while g_tcb_lock was dropped
    // across AllocTcbBuffers (e.g. two concurrent active opens with the same
    // explicit local_port). Free the rings unlocked on collision.
    if (LookupExact(interface.binding, local_ip, local_port, dst_ip, dst_port) != kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        FreeTcbBuffers(t);
        flags = sync::SpinLockAcquire(g_tcb_lock);
        t.local_port = 0;
        t.in_use = false;
        t.initializing = false;
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    t.generation = gen;
    t.initializing = false;
    t.is_listener = false;
    t.state = State::SynSent;
    t.interface_binding = interface.binding;
    t.local_ip = local_ip;
    t.local_mac = interface.mac;
    t.peer_ip = dst_ip;
    t.peer_mac = peer_mac;
    t.local_port = local_port;
    t.peer_port = dst_port;
    t.refs = 1;
    // ML-02 (net-0): RFC 6528 keyed ISN — see GenIsn.
    t.iss = GenIsn(t.local_ip, t.local_port, t.peer_ip, t.peer_port);
    t.snd_una = t.iss;
    t.snd_nxt = SeqAdd(t.iss, 1); // SYN consumes one
    t.ecn_react_seq = t.iss;      // ECE reactions armed from the first byte
    t.rcv_wnd = kRcvBufBytes;
    t.mss_send = kDefaultMss;
    BucketInsert(idx);
    ++g_stats.connects;
    // Send the SYN with options (MSS, WS, TS, SACK-Permitted) +
    // RFC-9768 AccECN SYN flags (AE=1, CWR=1, ECE=1). An AccECN peer
    // replies with Table 2 feedback (010/011/100/110); a classic RFC
    // 3168 ECN peer ignores AE and echoes ECE=1, CWR=0 (seamless
    // classic fallback); a non-ECN peer clears all three bits.
    AccEcnInitClientSyn(t.accecn);
    SendSegment(t, kFlagSyn | kFlagEce | kFlagCwr, t.iss, 0, nullptr, 0);
    t.handshake_sent_ticks = NowTicks();
    // Arm retransmit.
    t.rtx_deadline = NowTicks() + t.rto_ticks;
    sync::SpinLockRelease(g_tcb_lock, flags);
    return MakeId(idx, gen);
}

bool WaitConnected(TcbId id, u64 timeout_ticks)
{
    using namespace internal;
    const u64 deadline = NowTicks() + timeout_ticks;
    while (true)
    {
        auto flags = sync::SpinLockAcquire(g_tcb_lock);
        Tcb* t = TcbFromId(id);
        if (t == nullptr)
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return false;
        }
        // Anything past the handshake counts: a server that answers and closes at once has already moved us on to
        // CLOSE_WAIT, with its data waiting to be read.
        if (static_cast<u8>(t->state) >= static_cast<u8>(State::Established))
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return true;
        }
        if (t->state == State::Closed)
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return false;
        }
        const u64 now = NowTicks();
        if (now >= deadline)
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return false;
        }
        const StreamWait wait{&t->connect_wq, &t->event_seq, __atomic_load_n(&t->event_seq, __ATOMIC_RELAXED)};
        sync::SpinLockRelease(g_tcb_lock, flags);
        if (StreamWaitPark(wait, deadline - now) == sched::WaitQueueBlockResult::Cancelled)
            return false;
    }
}

i32 Send(TcbId id, const u8* data, u32 len)
{
    using namespace internal;
    if (data == nullptr && len > 0)
        return -1;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr || t->is_listener)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return -1;
    }
    if (t->tx_closed)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return -1;
    }
    if (t->state != State::Established && t->state != State::CloseWait)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return -1;
    }
    const u32 free_bytes = kSndBufBytes - t->sndbuf_count;
    const u32 take = (len < free_bytes) ? len : free_bytes;
    if (take > 0)
        RingWrite(t->sndbuf, kSndBufBytes, t->sndbuf_head, data, take);
    t->sndbuf_head = RingAdvance(t->sndbuf_head, take, kSndBufBytes);
    t->sndbuf_count += take;
    DrainSendBuffer(*t);
    sync::SpinLockRelease(g_tcb_lock, flags);
    if (take > 0)
        SocketNotifyActivity();
    return i32(take);
}

namespace
{

// Caller holds g_tcb_lock. Counts `taken` bytes the reader just removed and, once per round trip, decides whether the
// ring limits the connection: a reader that takes at least half the ring per round trip is keeping up with a sender
// that our window holds back (or is about to). Half, not all, so the window is already open when the sender's own
// window doubles. Returns the capacity to grow to, or 0.
u32 RcvGrowthTarget(internal::Tcb& t, u32 taken)
{
    t.rcv_round_bytes = (taken > 0xFFFFFFFFu - t.rcv_round_bytes) ? 0xFFFFFFFFu : t.rcv_round_bytes + taken;
    const u64 now = internal::NowTicks();
    u32 rtt = t.rtt_have_sample ? t.srtt_ticks : t.handshake_rtt_ticks;
    rtt = (rtt == 0) ? 1 : rtt; // below one tick: judge per tick
    const u64 elapsed = now - t.rcv_round_start;
    if (elapsed < rtt)
        return 0;
    const u64 per_round = u64(t.rcv_round_bytes) * rtt / elapsed;
    t.rcv_round_start = now;
    t.rcv_round_bytes = 0;
    const u32 limit = (t.rcv_wscale != 0) ? kRcvBufMaxBytes : kRcvBufUnscaledMaxBytes;
    if (per_round < t.rcvbuf_cap / 2 || t.rcvbuf_cap >= limit || t.rcv_growing || t.peer_fin_seen)
        return 0;
    return t.rcvbuf_cap * 2;
}

// Bytes from the first unread one to the end of the last out-of-order run. Those runs sit behind rcvbuf_count.
DUETOS_NO_SANITIZE_WRAP u32 RcvBytesInUse(const internal::Tcb& t)
{
    const u32 runs = (t.oo_count == 0) ? 0 : t.oo_ranges[t.oo_count - 1].right - t.rcv_nxt;
    return (runs > t.rcvbuf_cap - t.rcvbuf_count) ? t.rcvbuf_cap : t.rcvbuf_count + runs;
}

// Swap in a ring of `new_cap` bytes (twice the current one). Task context, no locks held: the allocation happens
// unlocked with t.rcv_growing set, so at most one grower works on a TCB, and the id is checked again afterwards. Over
// budget or out of memory the connection keeps its ring. The copy runs under g_tcb_lock with interrupts off. A reader
// that keeps up leaves little to copy; the worst case is a full ring, 256 KiB on the last of at most four doublings.
void GrowRcvBuffer(TcbId id, u32 new_cap)
{
    using namespace internal;
    const u32 extra = new_cap / 2;
    const bool reserved = ReserveRcvGrowth(extra);
    u8* unused = reserved ? static_cast<u8*>(mm::KMalloc(new_cap)) : nullptr;
    bool grown = false;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t != nullptr)
    {
        if (unused != nullptr && t->rcvbuf != nullptr && t->rcvbuf_cap == new_cap - extra)
        {
            RingRead(t->rcvbuf, t->rcvbuf_cap, t->rcvbuf_tail, unused, RcvBytesInUse(*t));
            u8* const old = t->rcvbuf;
            t->rcvbuf = unused;
            unused = old;
            t->rcvbuf_cap = new_cap;
            t->rcvbuf_tail = 0;
            t->rcvbuf_head = t->rcvbuf_count;
            grown = true;
            if (!t->peer_fin_seen)
            {
                t->rcv_wnd = t->rcvbuf_cap - t->rcvbuf_count;
                SendSegment(*t, kFlagAck, t->snd_nxt, t->rcv_nxt, nullptr, 0);
            }
        }
        t->rcv_growing = false;
    }
    sync::SpinLockRelease(g_tcb_lock, flags);
    if (unused != nullptr)
        mm::KFree(unused);
    if (reserved && !grown)
        ReleaseRcvGrowth(extra);
}

} // namespace

i32 RecvNonblocking(TcbId id, u8* out, u32 cap, i32 peek_at)
{
    using namespace internal;
    if (cap > kRecvCopyMaxBytes)
        cap = kRecvCopyMaxBytes;
    if (cap > 0 && out == nullptr)
        return -1;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr || t->is_listener)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return -1;
    }
    const u32 skip = (peek_at > 0) ? static_cast<u32>(peek_at) : 0;
    if (t->rcvbuf_count <= skip)
    {
        // Peer FIN consumed and buffer drained → orderly EOF.
        if (t->peer_fin_seen)
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return 0;
        }
        if (t->state == State::Closed)
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return 0;
        }
        sync::SpinLockRelease(g_tcb_lock, flags);
        return -2; // would block
    }
    const u32 available = t->rcvbuf_count - skip;
    const u32 take = (cap < available) ? cap : available;
    if (take > 0)
        RingRead(t->rcvbuf, t->rcvbuf_cap, RingAdvance(t->rcvbuf_tail, skip, t->rcvbuf_cap), out, take);
    if (peek_at >= 0)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return i32(take);
    }
    t->rcvbuf_tail = RingAdvance(t->rcvbuf_tail, take, t->rcvbuf_cap);
    t->rcvbuf_count -= take;
    // Tell the peer about the space only when it matters (RFC 9293 3.8.6.2.2): at least a segment more, and either the
    // window it knows is running low or the step is large. Otherwise the ACK of its next segment carries the news.
    const u32 free_bytes = t->rcvbuf_cap - t->rcvbuf_count;
    const u32 gain = (free_bytes > t->rcv_wnd) ? free_bytes - t->rcv_wnd : 0;
    if (gain >= t->mss_send && !t->peer_fin_seen && (t->rcv_wnd < t->rcvbuf_cap / 2 || gain >= t->rcvbuf_cap / 4))
    {
        t->rcv_wnd = free_bytes;
        SendSegment(*t, kFlagAck, t->snd_nxt, t->rcv_nxt, nullptr, 0);
    }
    const u32 grow_to = RcvGrowthTarget(*t, take);
    if (grow_to != 0)
        t->rcv_growing = true;
    sync::SpinLockRelease(g_tcb_lock, flags);
    if (grow_to != 0)
        GrowRcvBuffer(id, grow_to);
    if (take > 0)
        SocketNotifyActivity();
    return i32(take);
}

void Close(TcbId id)
{
    using namespace internal;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return;
    }
    if (t->is_listener)
    {
        DropTcb(u32(t - &g_tcbs[0]));
        sync::SpinLockRelease(g_tcb_lock, flags);
        SocketNotifyActivity();
        return;
    }
    if (t->tx_closed)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return;
    }
    // Queue the FIN behind every byte already in sndbuf (RFC 9293
    // 3.10.4). DrainSendBuffer sends what the windows allow now and emits
    // the FIN once sndbuf is empty -- here, or from a later ACK / window
    // update -- moving the TCB to FinWait1 / LastAck at that point.
    t->tx_closed = true;
    DrainSendBuffer(*t);
    SignalTcb(*t, t->write_wq); // a writer parked on a full buffer must learn that no more bytes are taken
    sync::SpinLockRelease(g_tcb_lock, flags);
    SocketNotifyActivity();
}

void Abort(TcbId id)
{
    using namespace internal;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return;
    }
    if (!t->is_listener && t->state != State::Closed && t->state != State::Listen)
    {
        SendSegment(*t, kFlagRst | kFlagAck, t->snd_nxt, t->rcv_nxt, nullptr, 0);
        ++g_stats.rst_tx;
    }
    DropTcb(u32(t - &g_tcbs[0]));
    sync::SpinLockRelease(g_tcb_lock, flags);
    SocketNotifyActivity();
}

void Retain(TcbId id)
{
    using namespace internal;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t != nullptr)
        ++t->refs;
    sync::SpinLockRelease(g_tcb_lock, flags);
}

void Release(TcbId id)
{
    using namespace internal;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return;
    }
    if (t->refs > 0)
        --t->refs;
    bool notified_release = false;
    if (t->refs == 0)
    {
        // Listener, or a connection already past the handshake
        // (Closed/TimeWait): tear down immediately. An otherwise-live
        // connected TCB triggers a close so the four-way handshake
        // runs first; the timer + segment paths eventually call DropTcb.
        if (t->is_listener || t->state == State::Closed || t->state == State::TimeWait)
        {
            DropTcb(u32(t - &g_tcbs[0]));
            notified_release = true;
        }
        else if (!t->tx_closed)
        {
            // Inject a FIN if the user hadn't already half-closed. As in
            // Close(), DrainSendBuffer queues it behind unsent data.
            t->tx_closed = true;
            DrainSendBuffer(*t);
            notified_release = true;
        }
    }
    sync::SpinLockRelease(g_tcb_lock, flags);
    if (notified_release)
        SocketNotifyActivity();
}

bool Alive(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    u32 idx;
    return DecodeId(id, &idx);
}

State GetState(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return State::Closed;
    return t->state;
}

u32 BacklogCount(TcbId listener)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* lp = TcbFromId(listener);
    if (lp == nullptr || !lp->is_listener || lp->backlog_count == 0)
        return 0;
    u32 ready = 0;
    u32 cursor = lp->backlog_tail;
    for (u32 i = 0; i < lp->backlog_count && i < kListenBacklogMax; ++i)
    {
        const TcbId child_id = lp->backlog_ring[cursor];
        cursor = (cursor + 1) % kListenBacklogMax;
        Tcb* ct = TcbFromId(child_id);
        if (ct != nullptr && ct->in_use && !ct->is_listener && ct->is_ipv6 == lp->is_ipv6 && ChildAcceptable(*ct))
            ++ready;
    }
    return ready;
}

u32 RecvPendingBytes(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr || t->is_listener)
        return 0;
    return t->rcvbuf_count;
}

u32 SendFreeBytes(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr || t->is_listener || t->tx_closed)
        return 0;
    if (t->state != State::Established && t->state != State::CloseWait)
        return 0;
    return (t->sndbuf_count < kSndBufBytes) ? (kSndBufBytes - t->sndbuf_count) : 0;
}

bool PeerClosed(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return true;
    return (t->peer_fin_seen || t->state == State::Closed) && t->rcvbuf_count == 0;
}

PollTokens PollTokensRead(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    const Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return {0, 0, true};
    if (t->is_listener)
        return {t->backlog_arrivals, 0, false};
    // Stream positions: received up to / read up to, and sent up to / queued up to.
    return {(u64(t->rcv_nxt) << 32) | SeqSub(t->rcv_nxt, t->rcvbuf_count),
            (u64(t->snd_nxt) << 32) | SeqAdd(t->snd_nxt, t->sndbuf_count),
            t->peer_fin_seen || t->state == State::Closed};
}

bool GetLocalEndpoint(TcbId id, Ipv4Address* out_ip, u16* out_port)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return false;
    if (out_ip != nullptr)
        *out_ip = t->local_ip;
    if (out_port != nullptr)
        *out_port = t->local_port;
    return true;
}

bool GetPeerEndpoint(TcbId id, Ipv4Address* out_ip, u16* out_port)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return false;
    if (out_ip != nullptr)
        *out_ip = t->peer_ip;
    if (out_port != nullptr)
        *out_port = t->peer_port;
    return true;
}

namespace
{

bool MacIsValidUnicastLocal(const MacAddress& m)
{
    if ((m.octets[0] & 0x01u) != 0u)
        return false;
    u8 any = 0u;
    for (u32 i = 0; i < 6; ++i)
        any = static_cast<u8>(any | m.octets[i]);
    return any != 0u;
}

} // namespace

TcbId ListenV6(u32 iface_index, const Ipv6Address& local_ip6, u16 local_port, u32 backlog)
{
    using namespace internal;
    if (backlog == 0)
        backlog = 1;
    if (backlog > kListenBacklogMax)
        backlog = kListenBacklogMax;
    if (local_port == 0 || local_ip6.octets[0] == 0xFFu)
        return kInvalidTcbId;
    const StackInterfacePinGuard interface_guard(iface_index);
    if (!interface_guard)
        return kInvalidTcbId;
    const NetInterfaceSnapshot& interface = interface_guard.snapshot();

    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    for (u32 i = 0; i < kTcbCap; ++i)
    {
        const Tcb& existing = g_tcbs[i];
        if (existing.in_use && !existing.initializing && existing.is_listener && existing.is_ipv6 &&
            NetInterfaceBindingEqual(existing.interface_binding, interface.binding) &&
            existing.local_port == local_port &&
            (Ipv6AddressIsZero(existing.local_ip6) || Ipv6AddressIsZero(local_ip6) ||
             Ipv6AddressEqual(existing.local_ip6, local_ip6)))
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return kInvalidTcbId;
        }
    }
    const u32 idx = AllocSlot();
    if (idx == kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    Tcb& t = g_tcbs[idx];
    const u64 gen = t.generation + 1;
    ResetTcbStorage(t);
    t.generation = gen;
    t.in_use = true;
    t.is_listener = true;
    t.is_ipv6 = true;
    t.state = State::Listen;
    t.interface_binding = interface.binding;
    t.local_ip6 = local_ip6;
    t.local_mac = interface.mac;
    t.local_port = local_port;
    t.backlog_max = backlog;
    t.refs = 1;
    t.bucket_next = kBucketNone;
    ++g_stats.listens;
    sync::SpinLockRelease(g_tcb_lock, flags);
    return MakeId(idx, gen);
}

TcbId AcceptNonblockingV6(TcbId listener, Ipv6Address* out_peer_ip6, u16* out_peer_port)
{
    using namespace internal;
    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* lp = TcbFromId(listener);
    if (lp == nullptr || !lp->is_listener || !lp->is_ipv6)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    const TcbId child_id = PopAcceptableChild(*lp);
    if (child_id != kInvalidTcbId)
    {
        Tcb* ct = TcbFromId(child_id);
        if (out_peer_ip6 != nullptr)
            *out_peer_ip6 = ct->remote_ip6;
        if (out_peer_port != nullptr)
            *out_peer_port = ct->peer_port;
        ++g_stats.accepts;
        sync::SpinLockRelease(g_tcb_lock, flags);
        SocketNotifyActivity();
        return child_id;
    }
    sync::SpinLockRelease(g_tcb_lock, flags);
    return kInvalidTcbId;
}

TcbId ConnectV6(u32 iface_index, const Ipv6Address& dst_ip6, u16 dst_port, u16 local_port,
                const MacAddress* peer_mac_opt)
{
    using namespace internal;
    if (dst_port == 0 || Ipv6AddressIsZero(dst_ip6) || dst_ip6.octets[0] == 0xFFu)
        return kInvalidTcbId;
    const StackInterfacePinGuard interface_guard(iface_index);
    if (!interface_guard)
        return kInvalidTcbId;
    const NetInterfaceSnapshot& interface = interface_guard.snapshot();

    MacAddress peer_mac{};
    bool have_mac = false;
    if (peer_mac_opt != nullptr)
    {
        if (!MacIsValidUnicastLocal(*peer_mac_opt))
            return kInvalidTcbId;
        peer_mac = *peer_mac_opt;
        have_mac = true;
    }
#if (!defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOSTED_TEST)) || defined(DUETOS_ENABLE_IPV6_WIRE_HOOK)
    // GAP: this fallback is lookup-only (NDP cache, then router MAC) - callers that may face an uncached on-link
    // neighbour resolve first via ResolveIpv6UnicastNextHop (socket.cpp) - revisit if tcp.cpp gains a non-socket caller.
    if (!have_mac)
    {
        ipv6::NdpEntry ndp_entry{};
        if (ipv6::GlobalNdpLookup(iface_index, dst_ip6, NowTicks(), &ndp_entry) &&
            MacIsValidUnicastLocal(ndp_entry.mac))
        {
            peer_mac = ndp_entry.mac;
            have_mac = true;
        }
        else
        {
            ipv6::SlaacInterfaceState slaac_st{};
            if (ipv6::GlobalSlaacGetInterfaceState(iface_index, &slaac_st) && slaac_st.has_default_router &&
                slaac_st.has_default_router_mac && MacIsValidUnicastLocal(slaac_st.default_router_mac))
            {
                peer_mac = slaac_st.default_router_mac;
                have_mac = true;
            }
        }
    }
#endif
    if (!have_mac)
        return kInvalidTcbId;

    const Ipv6Address local_ip6 = Ipv6SelectSourceAddress(iface_index, dst_ip6);
    if (Ipv6AddressIsZero(local_ip6))
        return kInvalidTcbId;

    auto flags = sync::SpinLockAcquire(g_tcb_lock);
    if (local_port == 0)
    {
        local_port = AllocEphemeralPort();
        if (local_port == 0)
        {
            sync::SpinLockRelease(g_tcb_lock, flags);
            return kInvalidTcbId;
        }
    }
    if (LookupExactV6(interface.binding, local_ip6, local_port, dst_ip6, dst_port) != kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    const u32 idx = AllocSlot();
    if (idx == kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    Tcb& t = g_tcbs[idx];
    const u64 gen = t.generation + 1;
    ResetTcbStorage(t);
    t.generation = gen;
    MarkTcbLive(t);
    t.initializing = true;
    t.local_port = local_port;
    sync::SpinLockRelease(g_tcb_lock, flags);
    if (!AllocTcbBuffers(t))
    {
        flags = sync::SpinLockAcquire(g_tcb_lock);
        t.local_port = 0;
        t.in_use = false;
        t.initializing = false;
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    flags = sync::SpinLockAcquire(g_tcb_lock);
    if (LookupExactV6(interface.binding, local_ip6, local_port, dst_ip6, dst_port) != kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, flags);
        FreeTcbBuffers(t);
        flags = sync::SpinLockAcquire(g_tcb_lock);
        t.local_port = 0;
        t.in_use = false;
        t.initializing = false;
        sync::SpinLockRelease(g_tcb_lock, flags);
        return kInvalidTcbId;
    }
    t.generation = gen;
    t.initializing = false;
    t.is_listener = false;
    t.is_ipv6 = true;
    t.state = State::SynSent;
    t.interface_binding = interface.binding;
    t.local_ip6 = local_ip6;
    t.remote_ip6 = dst_ip6;
    t.local_mac = interface.mac;
    t.peer_mac = peer_mac;
    t.local_port = local_port;
    t.peer_port = dst_port;
    t.refs = 1;
    t.iss = GenIsnV6(t.local_ip6, t.local_port, t.remote_ip6, t.peer_port);
    t.snd_una = t.iss;
    t.snd_nxt = SeqAdd(t.iss, 1);
    t.ecn_react_seq = t.iss;
    t.rcv_wnd = kRcvBufBytes;
    t.mss_send = kDefaultMssV6;
    t.cwnd = 4u * kDefaultMssV6;
    BucketInsert(idx);
    ++g_stats.connects;
    AccEcnInitClientSyn(t.accecn);
    SendSegment(t, kFlagSyn | kFlagEce | kFlagCwr, t.iss, 0, nullptr, 0);
    t.handshake_sent_ticks = NowTicks();
    t.rtx_deadline = NowTicks() + t.rto_ticks;
    sync::SpinLockRelease(g_tcb_lock, flags);
    return MakeId(idx, gen);
}

bool GetLocalEndpointV6(TcbId id, Ipv6Address* out_ip6, u16* out_port)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr || !t->is_ipv6)
        return false;
    if (out_ip6 != nullptr)
        *out_ip6 = t->local_ip6;
    if (out_port != nullptr)
        *out_port = t->local_port;
    return true;
}

bool GetPeerEndpointV6(TcbId id, Ipv6Address* out_ip6, u16* out_port)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr || !t->is_ipv6)
        return false;
    if (out_ip6 != nullptr)
        *out_ip6 = t->remote_ip6;
    if (out_port != nullptr)
        *out_port = t->peer_port;
    return true;
}

bool IsIpv6(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    return t != nullptr && t->is_ipv6;
}

bool RecvWaitSnapshot(TcbId id, StreamWait* out)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return false;
    *out = StreamWait{&t->read_wq, &t->event_seq, __atomic_load_n(&t->event_seq, __ATOMIC_RELAXED)};
    return true;
}

bool SendWaitSnapshot(TcbId id, StreamWait* out)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return false;
    *out = StreamWait{&t->write_wq, &t->event_seq, __atomic_load_n(&t->event_seq, __ATOMIC_RELAXED)};
    return true;
}

sched::WaitQueueBlockResult StreamWaitPark(const StreamWait& wait, u64 ticks)
{
    const u64 park = (ticks < kStreamParkMaxTicks) ? ticks : kStreamParkMaxTicks;
    return sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(wait.wq, wait.sequence, wait.observed, park);
}

void WakeStreamWaiters(TcbId id)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return;
    SignalTcb(*t, t->read_wq);
    SignalTcb(*t, t->write_wq);
}

// TCP_NODELAY. The socket layer forwards opt_tcp_nodelay here (SocketSetTcpNodelay and on every TCB a socket
// commits, socket.cpp SyncStreamOptions). Nagle is on by default; NODELAY lets a sub-MSS tail go with data in flight.
// Like Linux, switching NODELAY on pushes a tail Nagle was holding.
bool SetNoDelay(TcbId id, bool on)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return false;
    t->nodelay = on;
    if (on)
        DrainSendBuffer(*t, 0); // returns at once outside Established / CloseWait
    return true;
}

// SO_KEEPALIVE. Arms / disarms the keep-alive the timer task runs (tcp_timer.cpp). Reached from Linux setsockopt
// through the socket layer (SocketSetKeepAlive -> SyncStreamOptions). Idempotent: a re-sync of the current value must
// not re-arm the idle deadline or forget unanswered probes.
bool SetKeepAlive(TcbId id, bool on)
{
    using namespace internal;
    sync::SpinLockGuard guard(g_tcb_lock);
    Tcb* t = TcbFromId(id);
    if (t == nullptr)
        return false;
    if (t->keepalive_on == on)
        return true;
    t->keepalive_on = on;
    t->keepalive_unanswered = 0;
    t->keepalive_deadline = on ? NowTicks() + MsToTicks(kKeepAliveIdleMs) : 0;
    return true;
}

} // namespace duetos::net::tcp
