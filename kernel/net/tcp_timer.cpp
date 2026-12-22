/*
 * DuetOS — TCP v1 periodic timer.
 *
 * Spawned as a kernel task by tcp::Init. While any connection exists it
 * sleeps kTimerTickMs ms at a time, grabs g_tcb_lock, walks every TCB, and
 * fires (with no connection it parks, see TcpTimerEntry):
 *   - retransmits when rtx_deadline expired
 *   - the delayed-ACK timer
 *   - TIME_WAIT expiry → DropTcb
 *   - bounded keepalive (RFC 1122: probes, then RST + drop after kKeepAliveMaxProbes)
 *   - the persist deadline, which doubles as the SWS override timeout
 *
 * Stays small — the heavy state-machine logic is in tcp_segment.cpp.
 */

#include "net/tcp.h"
#include "net/tcp_internal.h"
#include "net/tcp_send_policy.h"

#include "log/klog.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "util/random.h"

namespace duetos::net::tcp
{

namespace internal
{

void RetransmitFirstUnacked(Tcb& t)
{
    if (t.rtx_queue == nullptr)
        return;
    SegmentBuf* sb = nullptr;
    u32 best = 0xFFFFFFFFu;
    for (u32 i = 0; i < kRtxQueueMax; ++i)
    {
        if (t.rtx_queue[i].len == 0)
            continue;
        const u32 off = SeqSub(t.rtx_queue[i].seq, t.snd_una);
        if (off < best)
        {
            best = off;
            sb = &t.rtx_queue[i];
        }
    }
    if (sb == nullptr)
        return;
    // RFC 2018 §8 / RFC 6675 §5.1: the receiver may have reneged —
    // flush the SACK scoreboard (holes + per-segment bits) so the
    // post-RTO recovery starts from wire truth only.
    SackOnRto(t);
    // RFC-6298 §5: collapse cwnd to one MSS, multiply RTO by two,
    // re-arm the timer. Karn's algorithm: don't sample RTT off this
    // retransmit.
    if (t.cubic.enabled)
    {
        // CUBIC RTO reaction: record W_max (fast-convergence) and end
        // the epoch via CubicRecalcSsthresh; cwnd still collapses to 1.
        const u32 mss = t.mss_send ? t.mss_send : 1u;
        const u32 ssh_pkts = CubicRecalcSsthresh(t, t.cwnd / mss ? t.cwnd / mss : 1u);
        t.ssthresh = ssh_pkts * mss;
        if (t.ssthresh < 2u * t.mss_send)
            t.ssthresh = 2u * t.mss_send;
    }
    else
    {
        t.ssthresh = SeqSub(t.snd_nxt, t.snd_una) / 2;
        if (t.ssthresh < 2u * t.mss_send)
            t.ssthresh = 2u * t.mss_send;
    }
    t.cwnd = t.mss_send;
    t.in_fast_recovery = false;
    t.rto_ticks = t.rto_ticks * 2;
    if (t.rto_ticks > MsToTicks(kMaxRtoMs))
        t.rto_ticks = MsToTicks(kMaxRtoMs);
    SendSegment(t, sb->flags, sb->seq, t.rcv_nxt, sb->data, sb->len);
    sb->ticks_sent = NowTicks();
    ++g_stats.retrans;
    ++t.retries;
}

} // namespace internal

void TimerTick()
{
    using namespace internal;
    auto lock_flags = sync::SpinLockAcquire(g_tcb_lock);
    const u64 now = NowTicks();
    for (u32 i = 0; i < kTcbCap; ++i)
    {
        Tcb& t = g_tcbs[i];
        if (!t.in_use || t.initializing)
            continue;
        if (t.is_listener)
            continue;

        // TIME_WAIT expiry.
        if (t.state == State::TimeWait && t.timewait_deadline != 0 && now >= t.timewait_deadline)
        {
            DropTcb(i);
            continue;
        }

        // Retransmit.
        if (t.rtx_count > 0 && t.rtx_deadline != 0 && now >= t.rtx_deadline)
        {
            if (t.retries >= kMaxRetries)
            {
                ++g_stats.timeouts;
                // Give up: drop with RST so the peer notices.
                SendSegment(t, kFlagRst | kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
                ++g_stats.rst_tx;
                DropTcb(i);
                continue;
            }
            RetransmitFirstUnacked(t);
            t.rtx_deadline = now + t.rto_ticks;
        }

        // Retransmit a SYN / SYN+ACK / FIN that's stuck.
        if ((t.state == State::SynSent || t.state == State::SynRcvd) && t.rtx_deadline != 0 && now >= t.rtx_deadline)
        {
            if (t.retries >= kMaxRetries)
            {
                ++g_stats.timeouts;
                DropTcb(i);
                continue;
            }
            ++t.retries;
            t.rto_ticks = t.rto_ticks * 2;
            if (t.rto_ticks > MsToTicks(kMaxRtoMs))
                t.rto_ticks = MsToTicks(kMaxRtoMs);
            const u8 flags = (t.state == State::SynSent) ? kFlagSyn : u8(kFlagSyn | kFlagAck);
            const u32 seq = t.iss;
            const u32 ack = (t.state == State::SynRcvd) ? t.rcv_nxt : 0u;
            SendSegment(t, flags, seq, ack, nullptr, 0);
            ++g_stats.retrans;
            t.rtx_deadline = now + t.rto_ticks;
        }

        // FinWait1 / Closing / LastAck retransmit FIN if not acked. The
        // FIN is the last sequence number (snd_nxt - 1) in all three.
        if ((t.state == State::FinWait1 || t.state == State::Closing || t.state == State::LastAck) &&
            t.rtx_count == 0 && t.rtx_deadline != 0 && now >= t.rtx_deadline)
        {
            if (t.retries >= kMaxRetries)
            {
                ++g_stats.timeouts;
                DropTcb(i);
                continue;
            }
            ++t.retries;
            t.rto_ticks = t.rto_ticks * 2;
            if (t.rto_ticks > MsToTicks(kMaxRtoMs))
                t.rto_ticks = MsToTicks(kMaxRtoMs);
            SendSegment(t, kFlagAck | kFlagFin, SeqSub(t.snd_nxt, 1), t.rcv_nxt, nullptr, 0);
            ++g_stats.retrans;
            t.rtx_deadline = now + t.rto_ticks;
        }

        // Orphaned FIN_WAIT_2 timeout (RFC 9293 3.10.4 leaves FIN_WAIT_2
        // unbounded; RFC 1122 4.2.2.13 / Linux tcp_fin_timeout bound it for
        // connections no process can read any more). Nobody holds a
        // reference (refs == 0) and our FIN is acknowledged, so only the
        // peer's FIN can retire the TCB; a peer that never sends it would
        // pin a slot forever. timewait_deadline is otherwise unused before
        // TIME_WAIT, so it carries this deadline.
        if (t.state == State::FinWait2 && t.refs == 0)
        {
            if (t.timewait_deadline == 0)
            {
                t.timewait_deadline = now + MsToTicks(kFinWait2OrphanTimeoutMs);
            }
            else if (now >= t.timewait_deadline)
            {
                ++g_stats.timeouts;
                SendSegment(t, kFlagRst | kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
                ++g_stats.rst_tx;
                DropTcb(i);
                continue;
            }
        }

        // Delayed ACK timer.
        if (t.delack_pending && t.delack_deadline != 0 && now >= t.delack_deadline)
        {
            SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
            t.delack_pending = false;
            t.delack_deadline = 0;
        }

        // Keepalive (RFC 1122 4.2.3.6): after kKeepAliveIdleMs without an acceptable segment from the peer, probe
        // every kKeepAliveIntervalMs; kKeepAliveMaxProbes unanswered probes mean the peer is gone (half-open), so
        // reset and free the TCB like a retransmit give-up. NoteKeepAliveActivity (tcp_segment.cpp) re-arms the
        // deadline on every acceptable inbound segment.
        const KeepAliveAction keepalive =
            KeepAliveDecide(t.keepalive_on, t.state == State::Established || t.state == State::CloseWait,
                            t.rtx_count == 0 && t.sndbuf_count == 0, now, t.keepalive_deadline, t.keepalive_unanswered);
        if (keepalive == KeepAliveAction::Drop)
        {
            ++g_stats.timeouts;
            SendSegment(t, kFlagRst | kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
            ++g_stats.rst_tx;
            DropTcb(i);
            continue;
        }
        if (keepalive == KeepAliveAction::Probe)
        {
            // Empty ACK at the stale sequence snd_una - 1: unacceptable to the peer, which MUST answer with an ACK
            // (RFC 9293 3.10.7.4).
            SendSegment(t, kFlagAck, SeqSub(t.snd_una, 1), t.rcv_nxt, nullptr, 0);
            ++g_stats.keepalive_probes;
            ++t.keepalive_unanswered;
            t.keepalive_deadline = now + MsToTicks(kKeepAliveIntervalMs);
        }

        // SWS override timeout (RFC 9293 3.8.6.2.1 (4)): DrainSendBuffer held a sub-threshold tail with nothing in
        // flight and armed the persist deadline; the window is open, so release one segment.
        if ((t.state == State::Established || t.state == State::CloseWait) && t.snd_wnd != 0 &&
            t.persist_deadline != 0 && now >= t.persist_deadline)
        {
            t.persist_deadline = 0;
            t.persist_backoff_ticks = 0;
            t.sws_override = true;
            DrainSendBuffer(t, 0);
            t.sws_override = false;
        }

        // Zero-window persist probe (RFC 9293 §3.8.6.1 / RFC 1122
        // §4.2.2.17). Armed by DrainSendBuffer when the peer shut its
        // window while we still have queued data. The probe is an ACK at
        // the stale sequence snd_una-1 (same shape as keepalive): it is
        // unacceptable to the peer, so per RFC 9293 §3.10 the peer MUST
        // reply with an ACK — which carries its CURRENT window. If that
        // window is non-zero, the inbound-ACK path's DrainSendBuffer
        // disarms this timer and resumes sending, breaking the deadlock
        // a lost window-reopening ACK would otherwise cause. Re-arm with
        // exponential backoff capped at kMaxRtoMs.
        //
        // A deferred FIN (tx_closed in these states) counts as queued
        // data. A connected socket probes indefinitely while the peer
        // answers (RFC 1122 4.2.2.17), but an orphan (refs == 0: closed
        // and released, nobody can read or write it) is bounded like a
        // retransmit: after kMaxRetries unanswered-by-a-window probes it
        // is reset and freed (RFC 6429), so a peer holding a zero window
        // cannot pin TCB slots forever. `retries` is that counter: it is
        // only cleared when the peer acknowledges new data.
        if ((t.state == State::Established || t.state == State::CloseWait) && t.snd_wnd == 0 &&
            (t.sndbuf_count > 0 || t.tx_closed) && t.persist_deadline != 0 && now >= t.persist_deadline)
        {
            if (t.refs == 0 && t.tx_closed)
            {
                if (t.retries >= kMaxRetries)
                {
                    ++g_stats.timeouts;
                    SendSegment(t, kFlagRst | kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
                    ++g_stats.rst_tx;
                    DropTcb(i);
                    continue;
                }
                ++t.retries;
            }
            SendSegment(t, kFlagAck, SeqSub(t.snd_una, 1), t.rcv_nxt, nullptr, 0);
            ++g_stats.persist_probes;
            t.persist_backoff_ticks = t.persist_backoff_ticks ? (t.persist_backoff_ticks * 2) : t.rto_ticks;
            if (t.persist_backoff_ticks > MsToTicks(kMaxRtoMs))
                t.persist_backoff_ticks = MsToTicks(kMaxRtoMs);
            t.persist_deadline = now + t.persist_backoff_ticks;
        }
    }
    sync::SpinLockRelease(g_tcb_lock, lock_flags);
}

namespace
{

// Parked tcp-timer task. `g_timer_seq` moves before every wake (atomic).
constinit sched::WaitQueue g_timer_wait = {};
constinit u64 g_timer_seq = 0;

// Backstop for a slot that went live without MarkTcbLive (the in-kernel
// self-tests build theirs by hand).
constexpr u64 kTimerParkMs = 1000;

// True when some connection may need a deadline served. A listener has none.
bool AnyConnectionLive()
{
    using namespace internal;
    const auto flags = sync::SpinLockAcquire(g_tcb_lock);
    bool live = false;
    for (u32 i = 0; i < kTcbCap && !live; ++i)
        live = g_tcbs[i].in_use && !g_tcbs[i].is_listener;
    sync::SpinLockRelease(g_tcb_lock, flags);
    return live;
}

void TcpTimerEntry(void*)
{
    while (true)
    {
        // Sampled before the table is read: a connection made after the scan
        // moves the sequence, so the park below returns at once.
        const u64 observed = __atomic_load_n(&g_timer_seq, __ATOMIC_ACQUIRE);
        if (!AnyConnectionLive())
        {
            const auto woke = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(
                &g_timer_wait, &g_timer_seq, observed, internal::MsToTicks(kTimerParkMs));
            if (woke == sched::WaitQueueBlockResult::TimedOut)
                continue;
        }
        sched::SchedSleepTicks(internal::MsToTicks(kTimerTickMs));
        TimerTick();
    }
}

} // namespace

namespace internal
{

void MarkTcbLive(Tcb& t)
{
    t.in_use = true;
    (void)__atomic_add_fetch(&g_timer_seq, 1ULL, __ATOMIC_RELEASE);
    (void)sched::WaitQueueWakeAll(&g_timer_wait);
}

void StartTimerTask()
{
    sched::SchedCreate(TcpTimerEntry, nullptr, "tcp-timer");
}

} // namespace internal

void Init()
{
    // Draw the per-boot ISN secret outside g_tcb_lock, then serialize the
    // one-shot initialization check and table reset under g_tcb_lock so
    // concurrent callers cannot wipe live TCBs or spawn duplicate timer tasks.
    const u64 isn_secret = ::duetos::core::RandomU64();
    auto flags = sync::SpinLockAcquire(internal::g_tcb_lock);
    if (internal::g_initialised)
    {
        sync::SpinLockRelease(internal::g_tcb_lock, flags);
        return;
    }
    for (u32 i = 0; i < kTcbCap; ++i)
    {
        internal::g_tcbs[i].in_use = false;
        internal::g_tcbs[i].initializing = false;
    }
    for (u32 i = 0; i < kTcbBuckets; ++i)
        internal::g_buckets[i] = internal::kBucketNone;
    internal::g_stats = {};
    // ML-02 (net-0): seed the per-boot ISN secret from the CSPRNG once.
    internal::g_isn_secret = isn_secret;
    internal::g_initialised = true;
    sync::SpinLockRelease(internal::g_tcb_lock, flags);
    internal::StartTimerTask();
}

} // namespace duetos::net::tcp
