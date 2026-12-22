#pragma once

#include "net/tcp.h"
#include "net/tcp_accecn.h"
#include "net/tcp_bbr.h"
#include "net/tcp_sack.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS — TCP v1 internal types. Shared between tcp.cpp,
 * tcp_segment.cpp, tcp_timer.cpp, and tcp_selftest.cpp.
 *
 * Nothing in here is part of the public API — kernel callers should
 * include net/tcp.h. The split exists so the state machine can know
 * about the TCB layout without dragging it into the public header.
 */

namespace duetos::net::tcp
{

namespace internal
{

// Sequence-space arithmetic is modulo 2^32 (RFC 9293 3.4). Every sum or
// difference of sequence numbers goes through these (or sits in a function
// marked as a whole), so the integer sanitizer reports only real overflows.
DUETOS_NO_SANITIZE_WRAP constexpr u32 SeqAdd(u32 seq, u32 len)
{
    return seq + len;
}
/// The number `len` before `seq`; also the bytes from `len` up to `seq`.
DUETOS_NO_SANITIZE_WRAP constexpr u32 SeqSub(u32 seq, u32 len)
{
    return seq - len;
}

inline constexpr u8 kFlagFin = 0x01;
inline constexpr u8 kFlagSyn = 0x02;
inline constexpr u8 kFlagRst = 0x04;
inline constexpr u8 kFlagPsh = 0x08;
inline constexpr u8 kFlagAck = 0x10;
inline constexpr u8 kFlagUrg = 0x20;
inline constexpr u8 kFlagEce = 0x40; ///< ECN-Echo (RFC 3168).
inline constexpr u8 kFlagCwr = 0x80; ///< Congestion Window Reduced (RFC 3168).

inline constexpr u8 kOptEnd = 0;
inline constexpr u8 kOptNop = 1;
inline constexpr u8 kOptMss = 2;
inline constexpr u8 kOptWindowScale = 3;
inline constexpr u8 kOptSackPermitted = 4;
inline constexpr u8 kOptSack = 5;
inline constexpr u8 kOptTimestamp = 8;

// End of a hash chain. Links are slot numbers, so no slot may have this one.
inline constexpr u16 kBucketNone = 0xFFFF;
static_assert(kTcbCap <= kBucketNone);

class StackInterfacePinGuard
{
  public:
    explicit StackInterfacePinGuard(u32 iface_index) : m_acquired(NetStackAcquireInterface(iface_index, &m_snapshot)) {}

    ~StackInterfacePinGuard()
    {
        if (m_acquired)
            NetStackReleaseInterface(m_snapshot.binding);
    }

    StackInterfacePinGuard(const StackInterfacePinGuard&) = delete;
    StackInterfacePinGuard& operator=(const StackInterfacePinGuard&) = delete;

    explicit operator bool() const { return m_acquired; }
    const NetInterfaceSnapshot& snapshot() const { return m_snapshot; }

  private:
    NetInterfaceSnapshot m_snapshot{};
    bool m_acquired;
};

// One in-flight segment. Allocated as an array on the TCB heap;
// `len == 0` marks an unused slot.
//
// `sacked` is the RFC-6675 per-segment scoreboard bit: set when an
// inbound SACK block reports the receiver already holds this
// segment's bytes out-of-order. A SACKed segment is never
// retransmitted (the receiver has it) and is treated as "out of the
// network" when NextSeg picks the next hole to fill.
struct SegmentBuf
{
    u32 seq;
    u32 len;
    u8 flags;
    bool sacked;
    u8 _pad[2];
    u64 ticks_sent;
    u8 data[kSegmentBytes];
};

// A run of received bytes above rcv_nxt, half-open [left, right).
struct SeqRange
{
    u32 left;
    u32 right;
};

struct Tcb
{
    bool in_use;
    bool is_listener;
    State state;
    u64 generation; // +1 on every allocation and every free; the low 48 bits are part of the TcbId

    NetInterfaceBinding interface_binding;
    Ipv4Address local_ip;
    Ipv4Address peer_ip;
    u16 local_port;
    u16 peer_port;
    MacAddress local_mac;
    MacAddress peer_mac;
    bool is_ipv6;
    u8 _pad_v6[3];
    Ipv6Address local_ip6;
    Ipv6Address remote_ip6;

    u32 refs;
    bool initializing; // reserved while heap-backed buffers are allocated
    u8 _pad_refs[3];

    // LISTEN-only: backlog ring of TcbIds for accepted children.
    u32 backlog_max;
    u32 backlog_count;
    // LISTEN-only: children still mid-handshake (SYN_RCVD), i.e. those
    // that have consumed a Tcb but have not yet been pushed onto the
    // accept ring above.
    //
    // Without this the backlog gate only ever counted COMPLETED
    // connections awaiting accept(), so the half-open set was bounded
    // by nothing but the GLOBAL kTcbCap: a SYN flood against one
    // listener could exhaust the whole table and starve every other
    // socket on the machine, not merely that listener. Tracked
    // separately from backlog_count (rather than folded into it)
    // because the two have genuinely different lifetimes -- a child
    // moves from this counter to that one when its handshake
    // completes.
    u32 syn_backlog_count;
    u32 backlog_head;
    u32 backlog_tail;
    TcbId backlog_ring[kListenBacklogMax];
    u32 backlog_arrivals; // children ever queued: the poll token (PollTokensRead)
    sched::WaitQueue accept_wq;

    // Child connections track their parent listener so the state
    // machine can push them onto the backlog when SYN_RCVD →
    // ESTABLISHED, and wake any accept().
    TcbId parent_listener;

    // Sequence space.
    u32 iss;
    u32 irs;
    u32 snd_una;
    u32 snd_nxt;
    u32 snd_wnd;
    // RFC 9293 SND.WL1 / SND.WL2: the sequence and acknowledgment
    // numbers which last updated snd_wnd.  Older segments must not
    // shrink a newer advertised receive window.
    u32 snd_wl1;
    u32 snd_wl2;
    u32 rcv_nxt;
    u32 rcv_wnd;

    // Options.
    u8 snd_wscale;
    u8 rcv_wscale;
    bool peer_supports_wscale;
    bool peer_supports_timestamps;
    bool peer_supports_sack;
    u32 ts_recent;
    u64 ts_recent_age_ticks;
    u16 mss_send;

    // RFC 6675 sender-side SACK scoreboard. `sack_high` is the
    // highest sequence number the receiver has SACKed (the edge below
    // which NextSeg looks for holes). The per-segment `sacked` bits
    // live on rtx_queue[]; `sack` is the derived hole list + recovery
    // bookkeeping owned by tcp_sack.cpp (freed on every teardown path
    // via SackScoreboardClear).
    u32 sack_high;
    SackScoreboard sack;

    // ECN (RFC 3168 classic fallback + RFC 9768 Accurate ECN).
    // Negotiated on the SYN handshake (`ecn_ok`, `accecn.mode`); the
    // data plane threads the 2-bit IP-layer ECN codepoint through
    // stack.cpp's IPv4 recv path and SendSegment's TOS/TCP header
    // (EcnApplyTx).
    //
    // ecn_ok       — ECN (either AccECN or classic RFC 3168) is active
    //                on this connection.
    // peer_ce_pending — Classic ECN RX side: an IP-layer CE-marked
    //                   segment arrived; every outgoing ACK carries ECE
    //                   until the peer's CWR retires it (§6.1.3).
    // sent_cwr     — Classic ECN TX side: cwnd was reduced for the most
    //                recent ECE; the next outgoing data segment emits
    //                CWR=1 and clears this (§6.1.5).
    // ecn_react_seq — one cwnd reduction per window of data (§6.1.2):
    //                 further ECN congestion signals are ignored until
    //                 snd_una passes this mark. Seeded to ISS at setup.
    // accecn       — RFC 9768 Accurate ECN mode, handshake feedback,
    //                3-bit ACE + 24-bit byte counters, and option state.
    bool ecn_ok;
    bool peer_ce_pending;
    bool sent_cwr;
    u32 ecn_react_seq;
    AccEcnState accecn;

    // Congestion control (simplified Reno, RFC-5681).
    u32 cwnd;
    u32 ssthresh;
    u32 dup_acks;
    bool in_fast_recovery;

    // CUBIC congestion control (RFC 9438 / Linux tcp_cubic.c port).
    // Window members are in MSS-PACKETS to match the reference
    // fixed-point scaling; converted to/from cwnd (BYTES) at the CA
    // boundary. epoch_start uses the 100Hz tick clock. Growth is
    // floored to NewReno at the call site (max(cubic,reno)) so it can
    // never underperform; `enabled` is the kill switch back to Reno.
    struct CubicState
    {
        u32 last_max_cwnd;    // W_max in packets
        u32 bic_origin_point; // origin (W_max or cwnd), packets
        u32 bic_K;            // time-to-origin (BICTCP_HZ-scaled)
        u32 tcp_cwnd;         // Reno-friendly estimate, packets
        u32 cnt;              // ACKs needed per +1 packet
        u32 cwnd_cnt;         // ACK accumulator toward next +1
        u32 ack_cnt;          // ACKed packets this epoch
        u32 delay_min_ticks;  // min RTT seen (ticks); 0 = unknown
        u64 epoch_start;      // tick at epoch start; 0 = not in epoch
        bool enabled;         // false → fall back to NewReno
    } cubic;

    // Opt-in congestion-control selector. Zero-initialized to CcAlgo::Cubic
    // so existing TCP connections and tests remain 100% unchanged; CcAlgo::Bbr
    // routes ACK/loss updates through integer-only BBR v1 (tcp_bbr.{h,cpp}).
    CcAlgo cc_algo;
    BbrState bbr;

    // RTT estimator (RFC-6298). All in ticks (100 Hz).
    bool rtt_have_sample;
    u32 srtt_ticks;
    u32 rttvar_ticks;
    u32 rto_ticks;
    u8 retries;

    // Timers. 0 = disarmed. Compared against NowTicks() by the
    // timer task.
    u64 rtx_deadline;
    u64 timewait_deadline;
    u64 delack_deadline;
    u64 keepalive_deadline;
    u8 keepalive_unanswered; // probes sent since the peer last sent an acceptable segment
    // Zero-window persist timer (RFC 9293 §3.8.6.1 / RFC 1122
    // §4.2.2.17). Armed by DrainSendBuffer when the peer advertises a
    // zero send window while we still have data queued; fired by the
    // timer task to probe the peer for a window update. Without it, a
    // lost window-reopening ACK strands the sender forever. backoff
    // doubles per probe, capped at kMaxRtoMs.
    u64 persist_deadline;
    u32 persist_backoff_ticks;
    bool delack_pending;
    bool keepalive_on;

    // Options + RX flags.
    bool nodelay;
    bool sws_override; // SWS override timeout fired: release one held segment (DrainSendBuffer)
    u32 max_snd_wnd;   // Max(SND.WND) seen; RFC 9293 3.8.6.2.1 Fs test (DrainSendBuffer)
    // Replies to unacceptable ACKs are counted per round (AnswerUnacceptableAck).
    u64 ack_reply_round_start;
    u32 ack_replies;
    bool peer_fin_seen;
    u32 peer_fin_seq;
    bool tx_closed;

    // Blocking primitives — readers/writers/connectors block on
    // these; the state machine wakes them on data, window updates,
    // and state changes.
    sched::WaitQueue read_wq;
    sched::WaitQueue write_wq;
    sched::WaitQueue connect_wq;
    // Bumped before every wake of the three queues above (SignalTcb), so a waiter can prove that nothing happened
    // between its last look and its park. Never reset, not even when the slot is reused: a waiter still holding the
    // previous owner's value must see a change.
    u64 event_seq;

    // Bucket linkage. kBucketNone for chain tail.
    u16 bucket_next;

    // Heap-backed buffers (allocated by AllocTcbBuffers, freed by
    // FreeTcbBuffers).
    u8* sndbuf; // ring of bytes pushed by the user, awaiting TX.
    u8* rcvbuf; // ring of in-order bytes ready for Recv().
    SegmentBuf* rtx_queue;

    // Capacity of rcvbuf: kRcvBufBytes, or more once GrowRcvBuffer swapped in a bigger ring. 0 without buffers.
    u32 rcvbuf_cap;
    // Growth measurement: bytes the reader took since rcv_round_start, judged once per round trip.
    u64 rcv_round_start;
    u32 rcv_round_bytes;
    bool rcv_growing; // one GrowRcvBuffer is allocating for this TCB with the lock dropped
    // Round trip of the handshake, the receiver's only sample until our own data is acknowledged.
    u32 handshake_rtt_ticks;
    u64 handshake_sent_ticks;

    u32 sndbuf_head;
    u32 sndbuf_tail;
    u32 sndbuf_count;
    u32 rcvbuf_head;
    u32 rcvbuf_tail;
    u32 rcvbuf_count;
    u32 rtx_count;

    // Out-of-order runs, sorted by sequence, disjoint and not adjacent, all inside (rcv_nxt, rcv_nxt + rcv_wnd). Their
    // bytes are already in rcvbuf at rcvbuf_head + (left - rcv_nxt).
    u32 oo_count;
    u32 oo_newest; // left edge of the segment that arrived last; its run leads the SACK option (RFC 2018 4)
    SeqRange oo_ranges[kReassRangesMax];
};

// These are `extern` declarations; the definitions in tcp.cpp are
// `constinit`, so the kernel never relies on dynamic (.init_array)
// initialization for them — the freestanding-kernel hazard this check
// guards against is already eliminated at the definition site. The check
// still flags the header declaration because it can't see the constinit
// definition from here; suppress with that rationale.
// NOLINTBEGIN(bugprone-dynamic-static-initializers)
extern constinit Tcb g_tcbs[kTcbCap];
extern constinit u16 g_buckets[kTcbBuckets];
extern constinit Stats g_stats;
extern constinit bool g_initialised;
extern constinit u16 g_ephemeral_cursor;
// ML-02 (net-0): per-boot secret keying the RFC 6528 ISN generator.
// Seeded once from the CSPRNG (duetos::core::RandomU64) in tcp::Init;
// 0 until then. Keeps the ISN off-path-unpredictable while remaining
// a deterministic function of the 4-tuple so TIME_WAIT old-duplicate
// monotonicity is preserved across reincarnated connections.
extern constinit u64 g_isn_secret;
// Receive-ring bytes above kRcvBufBytes held by all TCBs (atomic: FreeTcbBuffers also runs without g_tcb_lock).
extern constinit u32 g_rcv_growth_bytes;
// Cross-CPU guard for the TCB table. Public entry points and the RX/timer
// paths share this lock; internal state-machine helpers require it held.
extern constinit sync::SpinLock g_tcb_lock;

// Put a freshly reset slot in use and make sure the tcp-timer task runs: it
// parks while no connection exists. Caller holds g_tcb_lock. Every path that
// creates a connection TCB must come through here.
void MarkTcbLive(Tcb& t);
// NOLINTEND(bugprone-dynamic-static-initializers)

// Helpers shared across the TCP TUs. All table/state-machine helpers
// assume the caller holds g_tcb_lock.
u64 NowTicks();
u32 MsToTicks(u32 ms);
bool IpEq(Ipv4Address a, Ipv4Address b);
bool IpZero(Ipv4Address a);
u32 BucketHash(NetInterfaceBinding binding, Ipv4Address local_ip, u16 local_port, Ipv4Address peer_ip, u16 peer_port);
u32 BucketHashV6(NetInterfaceBinding binding, const Ipv6Address& local_ip6, u16 local_port,
                 const Ipv6Address& remote_ip6, u16 peer_port);
// ML-02 (net-0): RFC 6528 keyed ISN. Returns a coarse-clock component
// (NowTicks >> 6, ~640ms granularity) plus a secret-keyed hash of the
// connection 4-tuple. The clock term keeps successive connections on
// the same 4-tuple monotonic enough for TIME_WAIT; the keyed hash
// makes the ISN unpredictable to an off-path attacker. Defined in
// tcp.cpp; called from the active-open and passive-open paths.
u32 GenIsn(Ipv4Address local_ip, u16 local_port, Ipv4Address peer_ip, u16 peer_port);
u32 GenIsnV6(const Ipv6Address& local_ip6, u16 local_port, const Ipv6Address& remote_ip6, u16 peer_port);
TcbId MakeId(u32 idx, u64 generation);
bool DecodeId(TcbId id, u32* out_idx);
Tcb* TcbFromId(TcbId id);
void BucketInsert(u32 idx);
void BucketRemove(u32 idx);
u32 LookupExact(NetInterfaceBinding binding, Ipv4Address local_ip, u16 local_port, Ipv4Address peer_ip, u16 peer_port);
u32 LookupExactV6(NetInterfaceBinding binding, const Ipv6Address& local_ip6, u16 local_port,
                  const Ipv6Address& remote_ip6, u16 peer_port);
u32 LookupListener(NetInterfaceBinding binding, u16 local_port);
u32 LookupListenerV6(NetInterfaceBinding binding, const Ipv6Address& dst_ip6, u16 local_port);
u32 AllocSlot();
u16 AllocEphemeralPort();
void ResetTcbStorage(Tcb& t);
bool AllocTcbBuffers(Tcb& t);
void FreeTcbBuffers(Tcb& t);

// Segment building / sending. Defined in tcp_segment.cpp.
//
// SendSegment owns L2/L3/L4 framing: builds the ethernet + IPv4 +
// TCP header with the correct options for this TCB's state, runs
// it through the firewall via IfaceTx, bumps stats. `payload` /
// `payload_len` may be null/0 for control segments.
bool SendSegment(Tcb& t, u8 flags, u32 seq, u32 ack, const u8* payload, u32 payload_len);

// Drain bytes from sndbuf onto the wire, honouring snd_wnd, cwnd,
// and the rtx_queue depth. Called from Send(), from ACK processing,
// and from the timer (after retransmit completes). `extra_cwnd`
// temporarily widens the effective congestion window for RFC 3042
// Limited Transmit (one new segment per early dup-ACK); 0 = normal.
void DrainSendBuffer(Tcb& t, u32 extra_cwnd = 0);

// Effective send window = min(snd_wnd, cwnd + extra_cwnd), overflow-safe.
// Exposed for the self-test; used by DrainSendBuffer's clamp.
u32 EffectiveSendWindow(const Tcb& t, u32 extra_cwnd);

// PAWS (RFC 7323 §5.3): true if a segment carrying `seg_tsval` should be
// dropped as a stale duplicate — i.e. the connection is synchronized,
// the peer uses timestamps, the segment is not a RST, and seg_tsval is
// older (mod-2^32) than ts_recent. Exposed for the self-test.
bool PawsReject(const Tcb& t, u32 seg_tsval, u8 flags, bool has_timestamp);

// Schedule a retransmit timer. Sets t.rtx_deadline = now + rto_ticks.
// No-op if the rtx_queue is empty.
void ArmRtxTimer(Tcb& t);

// Process an inbound segment. Called from OnSegment after the TCB
// lookup. `peer_mac`/`peer_ip` come from the L2/L3 headers; `ip_ecn`
// is the 2-bit IP-layer ECN codepoint (RFC 3168 / RFC 9768); the rest
// is parsed inline. Drops the TCB on Closed. Sets `*out_woke_accept`
// when a newly-established child was queued onto a parent listener so
// the caller can fire the post-unlock accept-wake hook after dropping
// `g_tcb_lock`.
void DeliverSegment(u32 idx, const MacAddress& peer_mac, Ipv4Address peer_ip, const u8* tcp, u64 tcp_len, u8 ip_ecn,
                    bool* out_woke_accept);

inline void DeliverSegment(u32 idx, const MacAddress& peer_mac, Ipv4Address peer_ip, const u8* tcp, u64 tcp_len,
                           u8 ip_ecn)
{
    DeliverSegment(idx, peer_mac, peer_ip, tcp, tcp_len, ip_ecn, nullptr);
}

// Classic RFC 3168 bool-CE compatibility overload for callers/tests
// that pass `ip_ce = true/false` directly.
inline void DeliverSegment(u32 idx, const MacAddress& peer_mac, Ipv4Address peer_ip, const u8* tcp, u64 tcp_len,
                           bool ip_ce)
{
    DeliverSegment(idx, peer_mac, peer_ip, tcp, tcp_len, ip_ce ? kIpEcnCe : kIpEcnNotEct);
}

// Send a one-shot RST in response to a segment that didn't match
// any TCB. Used as the default reject path.
void SendStandaloneRst(const NetInterfaceSnapshot& interface, const MacAddress& peer_mac, Ipv4Address peer_ip,
                       u16 peer_port, u16 local_port, u32 peer_seq, u32 peer_ack, u8 peer_flags);
void SendStandaloneRstV6(const NetInterfaceSnapshot& interface, const MacAddress& peer_mac, const Ipv6Address& peer_ip6,
                         const Ipv6Address& local_ip6, u16 peer_port, u16 local_port, u32 peer_seq, u32 peer_ack,
                         u8 peer_flags);

// Selftest hooks — exposed for the boot-time self-test in
// tcp_selftest.cpp. Production callers go through OnSegment /
// Send / Recv on the public surface.
bool AckInWindow(u32 ack, u32 snd_una, u32 snd_nxt);

/// RFC 793 §3.9 / RFC 9293 §3.10.7.4 sequence-number acceptability
/// test for synchronized / SYN_RCVD states (`rcv_nxt` / `rcv_wnd`).
bool SegmentSeqAcceptable(const Tcb& t, u32 seq, u32 payload_len, u8 flags);

/// Apply a peer advertised send window if this ACK is at least as fresh as
/// the last accepted window update.  SYN windows are never scaled; every
/// later segment uses the peer-negotiated RFC 7323 scale.  Exposed so the
/// boot self-test pins the zero-window and stale-update invariants.
bool UpdateSendWindow(Tcb& t, u32 seg_seq, u32 seg_ack, u16 raw_window, u8 flags);

/// What to do with an inbound RST, per RFC 9293 §3.10.7.4 and the
/// RFC 5961 §3.2 challenge-ACK hardening.
enum class RstAction : u8
{
    Ignore,       ///< Not acceptable — drop the segment, connection lives.
    ChallengeAck, ///< In-window but not at rcv_nxt — make the peer prove it.
    Accept,       ///< At rcv_nxt (or a credible SYN_SENT ack) — tear down.
};

/// Classify an inbound RST. Split out of DeliverSegment so the three
/// branches can be pinned by the boot self-test — the previous code
/// accepted ANY RST whose 4-tuple matched, which is a one-packet blind
/// reset, and that is not a property to leave untested.
RstAction ClassifyRst(const Tcb& t, u32 seq, u32 ack, u8 flags);
bool DeliverPayload(Tcb& t, u32 seq, const u8* data, u32 len);

// One inbound SACK block (RFC 2018), host byte order, half-open
// [left, right). Used by the sender-side scoreboard.
struct SackBlock
{
    u32 left;
    u32 right;
};

inline constexpr u32 kMaxSackBlocks = 4; ///< RFC 2018: at most 4 blocks per option.

/// Parse the SACK option (kind 5) out of a raw TCP option byte
/// stream into `out` (up to kMaxSackBlocks). Returns the block
/// count. Hostile-input safe: bounds every TLV walk, ignores a
/// malformed / truncated SACK length, and stops at the first EOL.
/// Exposed for the boot self-test.
u32 ParseSackBlocks(const u8* opts, u32 opts_len, SackBlock* out);

/// Apply parsed SACK blocks to the retransmit scoreboard: mark each
/// rtx_queue segment whose byte range is fully covered by a block as
/// `sacked`. Returns true if any segment newly flipped to SACKed.
/// Exposed for the boot self-test.
bool ApplySackScoreboard(Tcb& t, const SackBlock* blocks, u32 count);

/// RFC 3168 TX-side ECN transform: folds ECE (CE-echo obligation)
/// and the one-shot CWR into the outgoing flags, and returns the IP
/// TOS byte (ECT(0) on data segments of ecn_ok connections, not-ECT
/// otherwise). SYN-carrying and RST segments are exempt — their ECN
/// bits are negotiation-owned. Exposed for the boot self-test.
u8 EcnApplyTx(Tcb& t, u8& flags, u32 payload_len);

/// RFC 9768 + RFC 3168 TX-side ECN transform including the 9th TCP
/// header flag bit (`AE` in `byte12_off` bit 0). Packs AccECN SYN,
/// SYN-ACK, 3WHS final ACK, or established `r_cep & 7` ACE flags when
/// AccECN is active; otherwise clears `AE` and delegates to classic
/// RFC 3168 `EcnApplyTx`. Exposed for the boot self-test.
u8 EcnApplyTx(Tcb& t, u8& byte12_off, u8& flags, u32 payload_len);

/// RFC 3168 §6.1.2 inbound-ECE congestion response: one cwnd
/// reduction per window of data, routed through the same CA hooks as
/// the loss path (CUBIC with the Reno fallback) but with no
/// retransmit. Returns true if a reduction happened. Exposed for the
/// boot self-test.
bool EcnOnEce(Tcb& t);

/// Build the TCP option block for an outgoing segment. Same
/// semantics as the internal call site in tcp_segment.cpp. Exposed
/// so the boot self-test can assert SACK / timestamp / ECN-related
/// option encoding without going through the wire path.
u32 BuildOptions(const Tcb& t, u8 flags, u8* opts);

/// Copy into / out of one of a TCB's byte rings. `pos` < cap, len <= cap; at most two memcpy calls.
void RingWrite(u8* ring, u32 cap, u32 pos, const u8* src, u32 len);
void RingRead(const u8* ring, u32 cap, u32 pos, u8* dst, u32 len);
/// (pos + delta) mod cap for pos < cap, delta <= cap.
inline u32 RingAdvance(u32 pos, u32 delta, u32 cap)
{
    const u32 next = pos + delta;
    return next >= cap ? next - cap : next;
}

// Publish an event on `t` and wake everything parked on `wq` (one of t's own queues). Caller holds g_tcb_lock. Every
// wake of read_wq / write_wq / connect_wq goes through here; a bare WaitQueueWakeAll would leave a waiter that has
// looked but not yet parked asleep.
void SignalTcb(Tcb& t, sched::WaitQueue& wq);

// Move a TCB into TIME_WAIT (arms the 2*MSL timer).
void EnterTimeWait(Tcb& t);

// Tear down a TCB. Wakes all waiters, frees buffers, bumps
// generation so any pending TcbId becomes invalid.
void DropTcb(u32 idx);

// Wake any blocked accept() on the parent listener after a child
// hits ESTABLISHED. Idempotent. Returns true iff a child was queued
// onto the parent's accept backlog (so the caller invokes the
// post-unlock AcceptWakeFn callback once g_tcb_lock is dropped).
bool NotifyParentAccept(Tcb& child);

// ---------------------------------------------------------------
// CUBIC congestion control (RFC 9438 / Linux tcp_cubic.c port).
// Implemented in tcp_cubic.cpp; declared here for the call sites
// (tcp_segment.cpp, tcp_timer.cpp) and the self-test. Integer-only.
// ---------------------------------------------------------------
// Compile-time integer constants (no float). BICTCP_HZ=10,
// beta=717/1024≈0.7, bic_scale=41 — all from Linux defaults.
inline constexpr u32 kBictcpHz = 10;
inline constexpr u32 kBictcpBetaScale = 1024;
inline constexpr u32 kCubicBeta = 717; // ≈0.7
inline constexpr u32 kCubicBicScale = 41;
inline constexpr u32 kCubeRttScale = kCubicBicScale * 10;                                  // 410
inline constexpr u64 kCubeFactor = (1ull << (10 + 3 * kBictcpHz)) / (kCubicBicScale * 10); // 2^40/410
inline constexpr u32 kBetaScale = (8 * (kBictcpBetaScale + kCubicBeta) / 3) / (kBictcpBetaScale - kCubicBeta); // 15

// 1-based index of the highest set bit (0 for 0). Linux fls64.
u32 Fls64(u64 a);
// Exact floor(cbrt(a)) — the self-test oracle.
u64 IcbrtExact(u64 a);
// Linux table+Newton cube root (~0.2% err) — used on the live path.
u32 CubicRoot(u64 a);
// Pure CUBIC window target for a scaled time `tt` relative to origin
// `origin_pkts` and time-to-origin `bic_K`. Exposed so the self-test
// can pin the concave/convex shape without a clock.
u32 CubicTarget(u32 origin_pkts, u32 bic_K, u64 tt);
// Per-ACK CA update: recomputes cubic.cnt for the current cwnd (pkts).
void CubicUpdate(Tcb& t, u32 cwnd_pkts, u32 acked_pkts);
// Loss reaction: returns new ssthresh (pkts), updates last_max_cwnd,
// ends the epoch. beta=717/1024 with fast-convergence.
u32 CubicRecalcSsthresh(Tcb& t, u32 cwnd_pkts);

// Opt-in congestion-control selector for a TCB (caller holds g_tcb_lock).
// Defaults to CcAlgo::Cubic; CcAlgo::Bbr initializes t.bbr via BbrInit.
void SetTcbCcAlgo(Tcb& t, CcAlgo algo);

} // namespace internal

} // namespace duetos::net::tcp
