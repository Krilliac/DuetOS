/*
 * DuetOS — TCP v1 segment dispatcher + state machine.
 *
 * Owns:
 *   - SendSegment: builds + transmits an L2/L3/L4 frame for one TCB.
 *   - OnSegment:   the public RX hook called from Ipv4HandleIncoming.
 *   - DeliverSegment: the per-TCB RFC-793 state machine.
 *   - Option encode/decode (MSS, window scale, timestamps).
 *   - Reassembly: out-of-order runs kept in place in the receive ring.
 *   - DrainSendBuffer / Retransmit helpers used by the public API
 *     and the timer task.
 *
 * Everything in here runs under the shared IRQ-save TCB spinlock.
 * Callers that enter the state machine are responsible for holding it.
 */

#include "net/ipv6.h"
#include "net/tcp.h"
#include "net/tcp_internal.h"
#include "net/tcp_send_policy.h"

#include "arch/x86_64/cpu.h"
#include "log/klog.h"
#include "parsers_rust.h"
#include "mm/kheap.h"
#include "net/firewall.h"
#include "sched/sched.h"
#include "util/wrap_arith.h"
#include "time/tick.h"
#include "util/string.h"
#include "util/compiler.h"

namespace duetos::net::tcp
{

namespace internal
{

// Persistent TCB work reaches the stack only through generation-checked
// NetStackTransmit; it never resolves a replacement from an iface index.

// Pseudo-header TCP checksum (RFC-793).
u16 ChecksumTcp(Ipv4Address src, Ipv4Address dst, const u8* tcp, u64 tcp_len)
{
    u32 sum = 0;
    sum += (u32(src.octets[0]) << 8) | u32(src.octets[1]);
    sum += (u32(src.octets[2]) << 8) | u32(src.octets[3]);
    sum += (u32(dst.octets[0]) << 8) | u32(dst.octets[1]);
    sum += (u32(dst.octets[2]) << 8) | u32(dst.octets[3]);
    sum += kIpProtoTcp;
    sum += u32(tcp_len);
    for (u64 i = 0; i + 1 < tcp_len; i += 2)
        sum += (u32(tcp[i]) << 8) | u32(tcp[i + 1]);
    if ((tcp_len & 1) != 0)
        sum += u32(tcp[tcp_len - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return u16(~sum & 0xFFFF);
}

void RingWrite(u8* ring, u32 cap, u32 pos, const u8* src, u32 len)
{
    const u32 first = (len < cap - pos) ? len : cap - pos;
    memcpy(ring + pos, src, first);
    if (len > first)
        memcpy(ring, src + first, len - first);
}

void RingRead(const u8* ring, u32 cap, u32 pos, u8* dst, u32 len)
{
    const u32 first = (len < cap - pos) ? len : cap - pos;
    memcpy(dst, ring + pos, first);
    if (len > first)
        memcpy(dst + first, ring, len - first);
}

// Window field of an outgoing segment. A SYN is never scaled (RFC 7323 2.2). Rounding down may hide up to
// (1 << shift) - 1 bytes of free space, which 2.4 allows; acceptance always uses the exact rcv_wnd.
static u16 WindowField(const Tcb& t, u8 flags)
{
    const u8 shift = ((flags & kFlagSyn) != 0) ? u8(0) : t.rcv_wscale;
    const u32 advertised = t.rcv_wnd >> shift;
    return (advertised > 0xFFFFu) ? u16(0xFFFF) : u16(advertised);
}

static void PutBe32(u8* p, u32 v)
{
    p[0] = u8(v >> 24);
    p[1] = u8(v >> 16);
    p[2] = u8(v >> 8);
    p[3] = u8(v);
}

// Index of the run holding the newest out-of-order segment, or oo_count when that data has been delivered since.
DUETOS_NO_SANITIZE_WRAP static u32 NewestRange(const Tcb& t)
{
    for (u32 i = 0; i < t.oo_count; ++i)
        if (u32(t.oo_newest - t.oo_ranges[i].left) < u32(t.oo_ranges[i].right - t.oo_ranges[i].left))
            return i;
    return t.oo_count;
}

// Build options for an outgoing segment. Returns the option-block
// length (multiple of 4). `flags` decides which options are valid:
// SYN includes MSS + window scale + SACK-permitted + timestamps;
// ESTABLISHED only includes timestamps + SACK blocks (when we have
// out-of-order RX state to report).
// `opt_budget` caps the bytes the optional, droppable options (SACK
// blocks, the AccECN option) may grow the block to, so a full-sized data
// segment still fits its frame. MSS, window scale, SACK-permitted (SYN
// only) and timestamps (mandatory on every segment once negotiated,
// RFC 7323 3.2) are never dropped; callers size the payload so those
// always fit (see SegmentPayloadCap).
static u32 BuildOptionsWithAccEcn(const Tcb& t, u8 flags, u8* opts, u32 opt_budget, bool* out_emitted_accecn)
{
    if (out_emitted_accecn != nullptr)
        *out_emitted_accecn = false;
    u32 i = 0;
    const bool syn = (flags & kFlagSyn) != 0;
    // A SYN+ACK answers: it may only carry the options the peer's SYN offered (RFC 7323 1.3 and 3.2, RFC 2018 2).
    const bool offer = syn && (flags & kFlagAck) == 0;
    if (syn)
    {
        // MSS
        opts[i++] = kOptMss;
        opts[i++] = 4;
        const u16 mss = t.is_ipv6 ? static_cast<u16>(kDefaultMssV6) : static_cast<u16>(kDefaultMss);
        opts[i++] = u8(mss >> 8);
        opts[i++] = u8(mss & 0xFF);
        // Window scale (RFC 7323). It takes effect only once both sides have sent it (rcv_wscale).
        if (offer || t.peer_supports_wscale)
        {
            opts[i++] = kOptNop;
            opts[i++] = kOptWindowScale;
            opts[i++] = 3;
            opts[i++] = kRcvWindowShift;
        }
        // SACK-permitted. v1 emits SACK blocks from the receiver
        // side (out-of-order reassembly queue → option) AND consumes
        // inbound SACK blocks on the sender side (ParseSackBlocks →
        // ApplySackScoreboard → SackNextSeg, RFC 6675): the option is
        // load-bearing in both directions.
        if (offer || t.peer_supports_sack)
        {
            opts[i++] = kOptSackPermitted;
            opts[i++] = 2;
        }
    }
    if (offer || t.peer_supports_timestamps)
    {
        // 12-byte timestamp option, NOP+NOP-padded.
        opts[i++] = kOptNop;
        opts[i++] = kOptNop;
        opts[i++] = kOptTimestamp;
        opts[i++] = 10;
        const u32 tsval = u32(NowTicks() & 0xFFFFFFFFu);
        opts[i++] = u8(tsval >> 24);
        opts[i++] = u8(tsval >> 16);
        opts[i++] = u8(tsval >> 8);
        opts[i++] = u8(tsval);
        const u32 tsecr = t.peer_supports_timestamps ? t.ts_recent : 0;
        opts[i++] = u8(tsecr >> 24);
        opts[i++] = u8(tsecr >> 16);
        opts[i++] = u8(tsecr >> 8);
        opts[i++] = u8(tsecr);
    }
    // SACK blocks (RFC 2018). Only on non-SYN segments to a peer
    // that negotiated SACK-permitted and only when we hold
    // out-of-order data. Each block is 8 bytes (left + right edge);
    // option header is 2 bytes; we emit up to 4 blocks. The run with
    // the segment that arrived last goes first (RFC 2018 §4), then the
    // others from the highest down. Every run leads at least one ACK,
    // because each out-of-order arrival is acknowledged at once.
    constexpr u32 kMaxTcpOptBytes = 40;
    // Word-aligned ceiling for the droppable options below.
    const u32 opt_cap = (opt_budget < kMaxTcpOptBytes) ? (opt_budget & ~3u) : kMaxTcpOptBytes;
    if (!syn && t.peer_supports_sack)
    {
        // Space check: 2 NOP pad + 2 hdr + 8 * emit <= opt_cap - i.
        // With Timestamps (12 bytes) already emitted above and no budget
        // limit, 28 bytes remain, so at most 3 SACK blocks
        // (4 + 24 = 28 -> total 40 bytes) fit.
        const u32 rem = (opt_cap > i + 4u) ? (opt_cap - i - 4u) : 0u;
        const u32 max_blocks = rem / 8u;
        u32 emit = t.oo_count;
        if (emit > 4u)
            emit = 4u;
        if (emit > max_blocks)
            emit = max_blocks;
        if (emit > 0u)
        {
            opts[i++] = kOptNop;
            opts[i++] = kOptNop;
            opts[i++] = kOptSack;
            opts[i++] = u8(2 + 8 * emit);
            const u32 newest = NewestRange(t);
            u32 picked = 0;
            if (newest < t.oo_count)
            {
                PutBe32(opts + i, t.oo_ranges[newest].left);
                PutBe32(opts + i + 4, t.oo_ranges[newest].right);
                i += 8;
                ++picked;
            }
            for (u32 n = t.oo_count; n > 0 && picked < emit; --n)
            {
                const u32 k = n - 1;
                if (k == newest)
                    continue;
                PutBe32(opts + i, t.oo_ranges[k].left);
                PutBe32(opts + i + 4, t.oo_ranges[k].right);
                i += 8;
                ++picked;
            }
        }
    }
    // RFC 9768 §3.2.3 AccECN Option (11 bytes: Kind 172/174, Len 11,
    // three 24-bit big-endian counters). Emitted on SYN-ACK and on
    // non-SYN ACKs whenever a receiver counter changed (option_pending),
    // provided the 11-byte option fits within the 40-byte TCP option cap.
    if (t.accecn.mode == AccEcnMode::Accurate && (flags & kFlagRst) == 0)
    {
        const bool is_synack = syn && ((flags & kFlagAck) != 0);
        const bool is_ack_change = !syn && ((flags & kFlagAck) != 0) && t.accecn.option_pending;
        // Room for the option plus its NOP pad to the next word. When it
        // does not fit, option_pending stays set and the next ACK with
        // room (a pure ACK always has it) carries the counters.
        constexpr u32 kAccEcnPaddedLen = (kAccEcnOptionFullLen + 3u) & ~3u;
        if ((is_synack || is_ack_change) && opt_cap >= i && (opt_cap - i) >= kAccEcnPaddedLen)
        {
            const u32 written = AccEcnBuildOption(t.accecn, t.accecn.emit_order1, opts + i, opt_cap - i);
            if (written > 0u)
            {
                i += written;
                if (out_emitted_accecn != nullptr)
                    *out_emitted_accecn = true;
            }
        }
    }
    // Pad to a 4-byte boundary with NOPs, never exceeding the 40-byte TCP option limit.
    while ((i & 3) != 0 && i < kMaxTcpOptBytes)
        opts[i++] = kOptNop;
    return i;
}

u32 BuildOptions(const Tcb& t, u8 flags, u8* opts)
{
    return BuildOptionsWithAccEcn(t, flags, opts, 40u, nullptr);
}

// Parse inbound options. Updates the TCB's peer_supports_* fields
// on SYN and absorbs the timestamp on every segment that carries
// one. Caller passes `is_syn` because some option semantics differ.
struct ParsedOptions
{
    u16 mss;
    u8 wscale;
    bool has_wscale;
    bool sack_permitted;
    bool has_timestamp;
    u32 tsval;
    u32 tsecr;
    bool has_accecn;
    AccEcnOption accecn_opt;
};

ParsedOptions ParseOptions(const u8* opts, u32 opts_len)
{
    // Byte parsing delegated to `duetos_net_parsers::tcp_parse_options`
    // — TCP option bytes come from peer-controlled segments and
    // every TLV length is attacker-shaped. The Rust walker uses
    // checked arithmetic on every (i + opt_len) boundary, caps
    // iterations at 64 (so a length-0 TLV-spin can't pin the
    // kernel), and clamps wscale to 14 per RFC 7323.
    ::duetos::net::parsers::DuetosTcpParsedOptions rs{};
    (void)::duetos::net::parsers::duetos_parsers_tcp_parse_options(opts, opts_len, &rs);
    ParsedOptions po = {};
    po.mss = rs.mss;
    po.wscale = rs.wscale;
    po.has_wscale = rs.has_wscale;
    po.sack_permitted = rs.sack_permitted;
    po.has_timestamp = rs.has_timestamp;
    po.tsval = rs.tsval;
    po.tsecr = rs.tsecr;
    po.has_accecn = rs.has_accecn;
    po.accecn_opt.order1 = rs.accecn_order1;
    po.accecn_opt.has_e0b = (rs.accecn_fields & ::duetos::net::parsers::kTcpAccEcnFieldE0b) != 0u;
    po.accecn_opt.has_ceb = (rs.accecn_fields & ::duetos::net::parsers::kTcpAccEcnFieldCeb) != 0u;
    po.accecn_opt.has_e1b = (rs.accecn_fields & ::duetos::net::parsers::kTcpAccEcnFieldE1b) != 0u;
    po.accecn_opt.e0b = rs.accecn_e0b;
    po.accecn_opt.ceb = rs.accecn_ceb;
    po.accecn_opt.e1b = rs.accecn_e1b;
    return po;
}

// ------------------------------------------------------------------
// Sender-side SACK (RFC 2018 receipt / RFC 6675 loss recovery).
//
// The parsers_rust ParsedOptions aggregate doesn't carry the SACK
// blocks (only sack_permitted), so we walk the raw option bytes here.
// Every TLV boundary is peer-controlled, so the loop bounds-checks
// each (i + len) edge, caps at the TCP option budget, and clamps the
// block count at kMaxSackBlocks — mirroring the Rust walker's hostile-
// input discipline.
//
// Wired here: scoreboard marking (ApplySackScoreboard) feeds the
// RFC 6675 hole list (SackScoreboardRebuild, tcp_sack.cpp) which the
// 3-dup-ACK / in-recovery legs of DeliverSegment drive through
// SackEnterRecovery / SackRecoveryTransmit. On a true RTO the whole
// scoreboard is flushed (SackOnRto in tcp_timer.cpp — RFC 2018 §8,
// the receiver may renege).
// ------------------------------------------------------------------

u32 ParseSackBlocks(const u8* opts, u32 opts_len, SackBlock* out)
{
    if (opts == nullptr || out == nullptr)
        return 0;
    u32 count = 0;
    for (u32 i = 0; i < opts_len;)
    {
        const u8 kind = opts[i];
        if (kind == kOptEnd)
            break;
        if (kind == kOptNop)
        {
            ++i;
            continue;
        }
        if (i + 1 >= opts_len)
            break;
        const u8 len = opts[i + 1];
        // A TLV length below 2 or running past the stream is malformed;
        // stop the walk rather than trust attacker-shaped arithmetic.
        if (len < 2 || u32(i) + len > opts_len)
            break;
        if (kind == kOptSack)
        {
            // SACK option body is N × 8 bytes of (left,right) edges.
            const u32 body = u32(len) - 2;
            const u32 blocks = body / 8;
            for (u32 b = 0; b < blocks && count < kMaxSackBlocks; ++b)
            {
                const u32 off = i + 2 + b * 8;
                const u32 left = (u32(opts[off]) << 24) | (u32(opts[off + 1]) << 16) | (u32(opts[off + 2]) << 8) |
                                 u32(opts[off + 3]);
                const u32 right = (u32(opts[off + 4]) << 24) | (u32(opts[off + 5]) << 16) | (u32(opts[off + 6]) << 8) |
                                  u32(opts[off + 7]);
                out[count].left = left;
                out[count].right = right;
                ++count;
            }
        }
        i += len;
    }
    return count;
}

// True iff the half-open byte range [seg, seg+seg_len) lies entirely
// within the SACK block [blk_left, blk_right). All compares are
// mod-2^32 (sequence-space) via signed-difference tests so wraparound
// at the 32-bit boundary is handled the same way AckInWindow does.
DUETOS_NO_SANITIZE_WRAP static bool SegCoveredByBlock(u32 seg, u32 seg_len, u32 blk_left, u32 blk_right)
{
    // Empty / zero-width block covers nothing.
    if (static_cast<i32>(blk_right - blk_left) <= 0)
        return false;
    const u32 seg_end = seg + seg_len;
    // seg >= blk_left  AND  seg_end <= blk_right (mod-2^32).
    const bool left_ok = static_cast<i32>(seg - blk_left) >= 0;
    const bool right_ok = static_cast<i32>(blk_right - seg_end) >= 0;
    return left_ok && right_ok;
}

DUETOS_NO_SANITIZE_WRAP bool ApplySackScoreboard(Tcb& t, const SackBlock* blocks, u32 count)
{
    if (t.rtx_queue == nullptr || blocks == nullptr || count == 0)
        return false;
    bool progressed = false;
    for (u32 b = 0; b < count; ++b)
    {
        const u32 left = blocks[b].left;
        const u32 right = blocks[b].right;
        // Ignore a block at or below snd_una (already cumulatively
        // acked) or that doesn't advance past it — nothing to learn.
        if (static_cast<i32>(right - t.snd_una) <= 0)
            continue;
        // Track the highest SACKed edge (RFC 6675 HighData proxy) so
        // NextSeg only fills holes below something the receiver has.
        if (static_cast<i32>(right - t.sack_high) > 0)
            t.sack_high = right;
        for (u32 i = 0; i < kRtxQueueMax; ++i)
        {
            SegmentBuf& sb = t.rtx_queue[i];
            if (sb.len == 0 || sb.sacked)
                continue;
            if (SegCoveredByBlock(sb.seq, sb.len, left, right))
            {
                sb.sacked = true;
                progressed = true;
            }
        }
    }
    return progressed;
}

// ------------------------------------------------------------------
// ECN data plane (RFC 9768 Accurate ECN + RFC 3168 classic fallback).
// Negotiation lives in the handshake paths; these helpers drive the
// TX transform (IP TOS ECN codepoint + TCP AE/CWR/ECE bits) and the
// once-per-window congestion response shared by both AccECN and
// classic ECN.
// ------------------------------------------------------------------

u8 EcnApplyTx(Tcb& t, u8& flags, u32 payload_len)
{
    if (!t.ecn_ok || (flags & (kFlagSyn | kFlagRst)) != 0)
        return 0x00;
    // §6.1.3: a received CE obliges ECE on every outgoing ACK until
    // the peer's CWR retires the obligation (cleared on CWR receipt
    // in DeliverSegment, not here).
    if (t.peer_ce_pending && (flags & kFlagAck) != 0)
        flags |= kFlagEce;
    u8 tos = 0x00;
    if (payload_len > 0)
    {
        // ECT(0) on data segments only — pure ACKs stay not-ECT
        // (§6.1.4).
        tos = kIpEcnEct0;
        if (t.sent_cwr)
        {
            // §6.1.5: the first data segment after a reduction carries
            // CWR exactly once.
            flags |= kFlagCwr;
            t.sent_cwr = false;
        }
    }
    return tos;
}

u8 EcnApplyTx(Tcb& t, u8& byte12_off, u8& flags, u32 payload_len)
{
    if ((flags & kFlagRst) != 0)
    {
        byte12_off &= u8(~kTcpFlagAe);
        return kIpEcnNotEct;
    }
    if ((flags & kFlagSyn) != 0)
    {
        if ((flags & kFlagAck) == 0)
        {
            if (t.accecn.handshake == AccEcnHandshake::SynSent)
                AccEcnPackFlags(byte12_off, flags, AccEcnSynFlags());
            return kIpEcnNotEct;
        }
        // Passive-open SYN-ACK: emit RFC 9768 Table 2 feedback, classic
        // RFC 3168 (0,0,1), or 000 according to negotiated mode.
        if (t.accecn.mode == AccEcnMode::Accurate)
            AccEcnPackFlags(byte12_off, flags, t.accecn.synack_ace);
        else if (t.accecn.mode == AccEcnMode::Classic || t.ecn_ok)
            AccEcnPackFlags(byte12_off, flags, kAceClassicSynAck);
        else
            AccEcnPackFlags(byte12_off, flags, kAceNoEcn);
        return kIpEcnNotEct;
    }
    if (t.accecn.mode == AccEcnMode::Accurate)
    {
        u8 ace = 0;
        if (t.accecn.handshake == AccEcnHandshake::ClientAckPending)
        {
            // RFC 9768 §3.1.2: the 3WHS final ACK carries Table 2 feedback
            // for the SYN-ACK's IP ECN field before switching to r_cep & 7.
            ace = t.accecn.final_ack_ace;
            t.accecn.handshake = AccEcnHandshake::Established;
        }
        else
        {
            ace = u8(t.accecn.r_cep & 0x07u);
        }
        AccEcnPackFlags(byte12_off, flags, ace);
        return (payload_len > 0) ? kIpEcnEct0 : kIpEcnNotEct;
    }
    byte12_off &= u8(~kTcpFlagAe);
    return EcnApplyTx(t, flags, payload_len);
}

DUETOS_NO_SANITIZE_WRAP bool EcnOnEce(Tcb& t)
{
    // One reduction per window of data (§6.1.2): a loss-recovery
    // episode already reduced this window, and ecn_react_seq pins the
    // window edge after an ECN reduction.
    if (t.in_fast_recovery || static_cast<i32>(t.snd_una - t.ecn_react_seq) < 0)
        return false;
    if (t.cc_algo == CcAlgo::Bbr)
    {
        const u32 mss = t.mss_send ? t.mss_send : 1u;
        t.cwnd = BbrOnLoss(t.bbr, t.cwnd, mss);
        t.ssthresh = t.cwnd;
        if (t.accecn.mode != AccEcnMode::Accurate)
            t.sent_cwr = true;
        t.ecn_react_seq = t.snd_nxt;
        return true;
    }
    // Same CA hooks as the loss path: CUBIC beta-reduction when
    // enabled, Reno halving otherwise — but no retransmit (ECE/CE is
    // congestion-equivalent to loss without the drop).
    if (t.cubic.enabled)
    {
        const u32 mss = t.mss_send ? t.mss_send : 1u;
        const u32 ssh_pkts = CubicRecalcSsthresh(t, t.cwnd / mss ? t.cwnd / mss : 1u);
        t.ssthresh = ssh_pkts * mss;
    }
    else
    {
        t.ssthresh = t.cwnd / 2;
    }
    if (t.ssthresh < 2u * t.mss_send)
        t.ssthresh = 2u * t.mss_send;
    t.cwnd = t.ssthresh;
    if (t.accecn.mode != AccEcnMode::Accurate)
        t.sent_cwr = true;       // classic ECN: next data segment announces CWR
    t.ecn_react_seq = t.snd_nxt; // ignore further ECN signals this window
    return true;
}

#if defined(_MSC_VER) && !defined(__clang__)
#define TCP_SEG_NOINLINE __declspec(noinline)
#else
#define TCP_SEG_NOINLINE __attribute__((noinline))
#endif

static TCP_SEG_NOINLINE bool SendSegmentV6(const Tcb& t, u8 flags, u8 byte12_off, u8 ip_tos, u32 seq, u32 ack,
                                           const u8* opt_block, u32 opt_len, const u8* payload, u32 payload_len)
{
    constexpr u32 kMaxIpv6TcpBytes = static_cast<u32>(kEthFrameMaxBytes - 14u - kIpv6HeaderBytes);
    const u32 tcp_header_len = 20u + opt_len;
    if (tcp_header_len > kMaxIpv6TcpBytes || payload_len > kMaxIpv6TcpBytes - tcp_header_len)
        return false;
    const u32 tcp_len = tcp_header_len + payload_len;
    u8 tcp[kMaxIpv6TcpBytes];
    tcp[0] = u8(t.local_port >> 8);
    tcp[1] = u8(t.local_port & 0xFF);
    tcp[2] = u8(t.peer_port >> 8);
    tcp[3] = u8(t.peer_port & 0xFF);
    tcp[4] = u8(seq >> 24);
    tcp[5] = u8(seq >> 16);
    tcp[6] = u8(seq >> 8);
    tcp[7] = u8(seq);
    tcp[8] = u8(ack >> 24);
    tcp[9] = u8(ack >> 16);
    tcp[10] = u8(ack >> 8);
    tcp[11] = u8(ack);
    tcp[12] = byte12_off;
    tcp[13] = flags;
    const u16 win = WindowField(t, flags);
    tcp[14] = u8(win >> 8);
    tcp[15] = u8(win & 0xFF);
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;
    for (u32 i = 0; i < opt_len; ++i)
        tcp[20 + i] = opt_block[i];
    if (payload_len > 0)
        memcpy(tcp + tcp_header_len, payload, payload_len);
    return ::duetos::net::Ipv6SendTcpSegment(t.interface_binding, t.peer_mac, t.local_mac, t.local_ip6, t.remote_ip6,
                                             ip_tos, tcp, tcp_len);
}

bool SendSegment(Tcb& t, u8 flags, u32 seq, u32 ack, const u8* payload, u32 payload_len)
{
    if (payload_len > kSegmentBytes)
        return false;
    // Bytes the TCP header + options may use after this payload inside one
    // Ethernet frame. The droppable options shrink to fit it.
    const u32 ip_header_len = t.is_ipv6 ? static_cast<u32>(kIpv6HeaderBytes) : 20u;
    const u32 max_tcp_bytes = static_cast<u32>(kEthFrameMaxBytes) - 14u - ip_header_len;
    if (payload_len + 20u > max_tcp_bytes)
        return false;
    u8 opt_block[40];
    bool emitted_accecn = false;
    const u32 opt_len = BuildOptionsWithAccEcn(t, flags, opt_block, max_tcp_bytes - 20u - payload_len, &emitted_accecn);
    if (opt_len > sizeof(opt_block))
        return false;
    const u32 tcp_header_len = 20 + opt_len;
    // RFC 9768 / RFC 3168 TX transform: fold AE/CWR/ECE into byte 12/13
    // and select the IP TOS/Traffic-Class ECN codepoint before checksumming.
    u8 byte12_off = u8((tcp_header_len / 4) << 4);
    const u8 ip_tos = EcnApplyTx(t, byte12_off, flags, payload_len);
    if (emitted_accecn && (flags & kFlagSyn) == 0)
        t.accecn.option_pending = false;
    if (t.is_ipv6)
    {
        const bool ok = SendSegmentV6(t, flags, byte12_off, ip_tos, seq, ack, opt_block, opt_len, payload, payload_len);
        if (ok)
        {
            ++g_stats.segs_tx;
            if ((flags & kFlagRst) != 0)
                ++g_stats.rst_tx;
        }
        return ok;
    }
    const u32 frame_len = 14 + 20 + tcp_header_len + payload_len;
    if (frame_len > kEthFrameMaxBytes)
        return false;
    u8 frame[kEthFrameMaxBytes];
    // Ethernet.
    for (u32 i = 0; i < 6; ++i)
        frame[i] = t.peer_mac.octets[i];
    for (u32 i = 0; i < 6; ++i)
        frame[6 + i] = t.local_mac.octets[i];
    frame[12] = 0x08;
    frame[13] = 0x00;
    // IPv4.
    u8* ip = frame + 14;
    ip[0] = 0x45;
    ip[1] = ip_tos; // DSCP 0 + ECN codepoint (ECT(0) on ecn_ok data)
    const u16 ip_total = u16(20 + tcp_header_len + payload_len);
    ip[2] = u8(ip_total >> 8);
    ip[3] = u8(ip_total & 0xFF);
    ip[4] = 0x00;
    ip[5] = 0x00;
    ip[6] = 0x40; // DF
    ip[7] = 0x00;
    ip[8] = 64;
    ip[9] = kIpProtoTcp;
    ip[10] = 0;
    ip[11] = 0;
    for (u32 i = 0; i < 4; ++i)
        ip[12 + i] = t.local_ip.octets[i];
    for (u32 i = 0; i < 4; ++i)
        ip[16 + i] = t.peer_ip.octets[i];
    const u16 ip_ck = Ipv4HeaderChecksum(ip, 20);
    ip[10] = u8(ip_ck >> 8);
    ip[11] = u8(ip_ck & 0xFF);
    // TCP.
    u8* tcp = ip + 20;
    tcp[0] = u8(t.local_port >> 8);
    tcp[1] = u8(t.local_port & 0xFF);
    tcp[2] = u8(t.peer_port >> 8);
    tcp[3] = u8(t.peer_port & 0xFF);
    tcp[4] = u8(seq >> 24);
    tcp[5] = u8(seq >> 16);
    tcp[6] = u8(seq >> 8);
    tcp[7] = u8(seq);
    tcp[8] = u8(ack >> 24);
    tcp[9] = u8(ack >> 16);
    tcp[10] = u8(ack >> 8);
    tcp[11] = u8(ack);
    tcp[12] = byte12_off;
    tcp[13] = flags;
    const u16 win = WindowField(t, flags);
    tcp[14] = u8(win >> 8);
    tcp[15] = u8(win & 0xFF);
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18] = 0;
    tcp[19] = 0;
    for (u32 i = 0; i < opt_len; ++i)
        tcp[20 + i] = opt_block[i];
    if (payload_len > 0)
        memcpy(tcp + tcp_header_len, payload, payload_len);
    const u16 ck = ChecksumTcp(t.local_ip, t.peer_ip, tcp, tcp_header_len + payload_len);
    tcp[16] = u8(ck >> 8);
    tcp[17] = u8(ck & 0xFF);

    const bool ok =
        NetStackIpv4EgressClaim(ip, u64(ip_total)) || NetStackTransmit(t.interface_binding, frame, frame_len);
    if (ok)
    {
        ++g_stats.segs_tx;
        if ((flags & kFlagRst) != 0)
            ++g_stats.rst_tx;
    }
    return ok;
}

void SendStandaloneRst(const NetInterfaceSnapshot& interface, const MacAddress& peer_mac, Ipv4Address peer_ip,
                       u16 peer_port, u16 local_port, u32 peer_seq, u32 peer_ack, u8 peer_flags)
{
    // Build a synthetic TCB just to drive SendSegment. The TCB is
    // a local stack object — does NOT touch the table.
    Tcb t = {};
    t.interface_binding = interface.binding;
    t.local_ip = interface.ip;
    t.local_mac = interface.mac;
    t.peer_ip = peer_ip;
    t.local_port = local_port;
    t.peer_port = peer_port;
    t.peer_mac = peer_mac;
    t.rcv_wnd = 0;
    // RFC-793 §3.4: if ACK was on the incoming segment, RST carries
    // (SEQ=ACK_in, no-ACK). Otherwise RST carries SEQ=0 + ACK=peer_seq +
    // len; we use the second form so the peer's half-open state can
    // tear down without needing to validate our ACK.
    u32 seq;
    u32 ack;
    u8 flags;
    if ((peer_flags & kFlagAck) != 0)
    {
        seq = peer_ack;
        ack = 0;
        flags = kFlagRst;
    }
    else
    {
        seq = 0;
        ack = SeqAdd(peer_seq, 1);
        flags = kFlagRst | kFlagAck;
    }
    SendSegment(t, flags, seq, ack, nullptr, 0);
}

void SendStandaloneRstV6(const NetInterfaceSnapshot& interface, const MacAddress& peer_mac, const Ipv6Address& peer_ip6,
                         const Ipv6Address& local_ip6, u16 peer_port, u16 local_port, u32 peer_seq, u32 peer_ack,
                         u8 peer_flags)
{
    Tcb t = {};
    t.interface_binding = interface.binding;
    t.is_ipv6 = true;
    t.local_ip6 = local_ip6;
    t.remote_ip6 = peer_ip6;
    t.local_mac = interface.mac;
    t.peer_mac = peer_mac;
    t.local_port = local_port;
    t.peer_port = peer_port;
    t.rcv_wnd = 0;
    u32 seq;
    u32 ack;
    u8 flags;
    if ((peer_flags & kFlagAck) != 0)
    {
        seq = peer_ack;
        ack = 0;
        flags = kFlagRst;
    }
    else
    {
        seq = 0;
        ack = SeqAdd(peer_seq, 1);
        flags = kFlagRst | kFlagAck;
    }
    SendSegment(t, flags, seq, ack, nullptr, 0);
}

// Effective send window = min(snd_wnd, cwnd + extra_cwnd). extra_cwnd
// is normally 0; RFC 3042 Limited Transmit passes a small positive
// value to permit one new segment past cwnd on an early dup-ACK. The
// cwnd + extra add is saturated so it can't wrap u32.
u32 EffectiveSendWindow(const Tcb& t, u32 extra_cwnd)
{
    const u32 eff_cwnd = (t.cwnd > 0xFFFFFFFFu - extra_cwnd) ? 0xFFFFFFFFu : (t.cwnd + extra_cwnd);
    return (t.snd_wnd < eff_cwnd) ? t.snd_wnd : eff_cwnd;
}

// RFC 7323 §2.3: a SYN advertises an unscaled receive window.  Once the
// handshake is underway, every non-SYN segment's window is scaled by the
// peer's advertised shift count (including the final ACK of a passive open).
u32 DecodePeerWindow(const Tcb& t, u16 raw_window, u8 flags)
{
    const u8 shift = ((flags & kFlagSyn) == 0 && t.peer_supports_wscale) ? t.snd_wscale : 0;
    return u32(raw_window) << shift;
}

DUETOS_NO_SANITIZE_WRAP bool SeqGt(u32 a, u32 b)
{
    return static_cast<i32>(a - b) > 0;
}

DUETOS_NO_SANITIZE_WRAP bool SeqGeq(u32 a, u32 b)
{
    return static_cast<i32>(a - b) >= 0;
}

bool UpdateSendWindow(Tcb& t, u32 seg_seq, u32 seg_ack, u16 raw_window, u8 flags)
{
    if ((flags & kFlagAck) == 0)
        return false;

    // RFC 9293 §3.10.7.3: accept the advertised window only when the
    // segment is newer than SND.WL1, or comes from the same sequence point
    // and acknowledges at least as much as SND.WL2.  This preserves a real
    // zero window while rejecting stale attempts to close an open one.
    if (!SeqGt(seg_seq, t.snd_wl1) && (seg_seq != t.snd_wl1 || !SeqGeq(seg_ack, t.snd_wl2)))
        return false;

    t.snd_wnd = DecodePeerWindow(t, raw_window, flags);
    t.snd_wl1 = seg_seq;
    t.snd_wl2 = seg_ack;
    return true;
}

// PAWS stale-segment test (RFC 7323 §5.3). See the header declaration.
bool PawsReject(const Tcb& t, u32 seg_tsval, u8 flags, bool has_timestamp)
{
    if (!has_timestamp || !t.peer_supports_timestamps)
        return false;
    if ((flags & kFlagRst) != 0)
        return false; // never PAWS-drop a RST
    // Synchronized states only (Established and later); during the
    // handshake ts_recent isn't yet a meaningful clock reference.
    if (static_cast<u8>(t.state) < static_cast<u8>(State::Established))
        return false;
    // Mod-2^32 compare: seg_tsval older than ts_recent ⇒ stale duplicate.
    return static_cast<i32>(util::WrapSub32(seg_tsval, t.ts_recent)) < 0;
}

// Largest payload one data segment may carry. RFC 9293 3.7.1 /
// RFC 6691: the MSS counts payload only, so the sender subtracts the
// option bytes every segment carries. Timestamps (12 bytes) ride on
// every segment once negotiated (RFC 7323 3.2); the optional SACK
// blocks and AccECN option shrink to the remaining frame room inside
// SendSegment, so this cap alone keeps every frame <= kEthFrameMaxBytes
// (1460 MSS + 12 TS + 20 TCP + 20 IPv4 + 14 Eth = 1526 without it).
// Segments queued for retransmit keep this size, so a retransmit fits too.
static u32 SegmentPayloadCap(const Tcb& t)
{
    constexpr u32 kTimestampOptBytes = 12u;
    const u32 ts_bytes = t.peer_supports_timestamps ? kTimestampOptBytes : 0u;
    const u32 ip_header_len = t.is_ipv6 ? static_cast<u32>(kIpv6HeaderBytes) : 20u;
    const u32 frame_room = static_cast<u32>(kEthFrameMaxBytes) - 14u - ip_header_len - 20u - ts_bytes;
    u32 cap = (t.mss_send > ts_bytes) ? (t.mss_send - ts_bytes) : 1u;
    if (cap > frame_room)
        cap = frame_room;
    if (cap > kSegmentBytes)
        cap = kSegmentBytes;
    return cap;
}

// Push contiguous bytes from sndbuf onto the wire, honoring snd_wnd,
// cwnd, and rtx queue depth. Each chunk gets a SegmentBuf entry +
// rtx_deadline arm. A chunk is committed (sequenced + queued for
// retransmit) before it is handed to SendSegment, so a failed transmit
// is recovered by the retransmit timer like any lost segment.
//
// Also owns the deferred FIN of a local close (RFC 9293 3.10.4 CLOSE:
// "queue this until all preceding SENDs have been segmentized"). Close /
// Release only set tx_closed; the FIN goes out here once sndbuf is empty,
// so it always follows the last queued byte.
void DrainSendBuffer(Tcb& t, u32 extra_cwnd)
{
    if (t.state != State::Established && t.state != State::CloseWait)
        return;
    const u32 seg_cap = SegmentPayloadCap(t);
    // Max(SND.WND) for the Fs test. Tracked here rather than at every snd_wnd writer: every window update re-enters
    // DrainSendBuffer before the value can matter.
    if (t.snd_wnd > t.max_snd_wnd)
        t.max_snd_wnd = t.snd_wnd;
    // Nagle (RFC 9293 3.7.4 SHLD-7) + sender SWS avoidance (3.8.6.2.1 MUST-38), see tcp_send_policy.h. In-kernel
    // TLS / HTTP / DRSH senders opt into NODELAY (SocketSetTcpNodelay) so they never wait on a delayed ACK.
    const bool push = t.nodelay || t.tx_closed;
    bool sws_held = false;
    while (t.sndbuf_count > 0 && t.rtx_count < kRtxQueueMax)
    {
        // How many bytes are still allowed by the receiver window
        // and the congestion window combined?
        const u32 in_flight = SeqSub(t.snd_nxt, t.snd_una);
        const u32 wnd = EffectiveSendWindow(t, extra_cwnd);
        if (in_flight >= wnd)
            break;
        const u32 send_room = wnd - in_flight;
        const SendDecisionInput decision{t.sndbuf_count, send_room, seg_cap,       t.max_snd_wnd,
                                         in_flight,      push,      t.sws_override};
        if (!SenderMaySend(decision))
        {
            sws_held = true;
            break;
        }
        u32 take = t.sndbuf_count;
        if (take > seg_cap)
            take = seg_cap;
        if (take > send_room)
            take = send_room;
        if (take == 0)
            break;
        // Slice into a SegmentBuf for retransmit. Find the first
        // empty slot.
        u32 slot = kRtxQueueMax;
        for (u32 i = 0; i < kRtxQueueMax; ++i)
        {
            if (t.rtx_queue[i].len == 0)
            {
                slot = i;
                break;
            }
        }
        if (slot == kRtxQueueMax)
            break;
        SegmentBuf& sb = t.rtx_queue[slot];
        sb.seq = t.snd_nxt;
        sb.len = take;
        sb.flags = kFlagAck | kFlagPsh;
        sb.sacked = false; // freshly queued — not yet SACKed by the peer.
        sb.ticks_sent = NowTicks();
        RingRead(t.sndbuf, kSndBufBytes, t.sndbuf_tail, sb.data, take);
        t.sndbuf_tail = RingAdvance(t.sndbuf_tail, take, kSndBufBytes);
        t.sndbuf_count -= take;
        ++t.rtx_count;
        t.snd_nxt = SeqAdd(t.snd_nxt, take);
        t.sws_override = false; // the override releases one segment; after it the normal test applies again
        if (!SendSegment(t, sb.flags, sb.seq, t.rcv_nxt, sb.data, sb.len))
            KLOG_DEBUG_V("net/tcp", "data segment transmit failed; left to retransmit timer", sb.seq);
        if (t.rtx_deadline == 0)
            t.rtx_deadline = NowTicks() + t.rto_ticks;
    }
    // Deferred FIN: every queued byte is sequenced, so the FIN can take
    // the next sequence number. The FIN occupies one sequence number, so
    // it also waits for one byte of peer window: with the window shut the
    // persist timer below probes until the peer reopens it, and with the
    // window full of in-flight data the ACKs for that data re-enter here.
    if (t.tx_closed && t.sndbuf_count == 0 && SeqSub(t.snd_nxt, t.snd_una) < t.snd_wnd)
    {
        SendSegment(t, kFlagAck | kFlagFin, t.snd_nxt, t.rcv_nxt, nullptr, 0);
        t.snd_nxt = SeqAdd(t.snd_nxt, 1); // FIN consumes one
        t.state = (t.state == State::Established) ? State::FinWait1 : State::LastAck;
        t.rtx_deadline = NowTicks() + t.rto_ticks;
    }
    // Wake any waiter blocked on space.
    if (kSndBufBytes - t.sndbuf_count >= t.mss_send)
        SignalTcb(t, t.write_wq);

    // Persist / SWS-override timer (RFC 9293 3.8.6.1 and 3.8.6.2.1 (4)). DrainSendBuffer runs on every send
    // opportunity AND after each inbound ACK updates snd_wnd, so it owns arm/disarm. A shut window with queued data
    // (or a waiting FIN) needs zero-window probes, otherwise a lost window-reopening ACK deadlocks the sender. A tail
    // SWS held with nothing in flight gets no ACK to re-enter here, so a lost window update would stall it forever:
    // the same deadline then acts as the override timeout, bounded to kSwsOverrideMs (TimerTick releases one segment
    // when it fires with the window open). Anything else disarms it; the next opened-window ACK lands here and
    // clears the probe so normal transmission resumes. A FIN still waiting in Established / CloseWait counts as
    // queued data.
    const bool fin_waiting = t.tx_closed && (t.state == State::Established || t.state == State::CloseWait);
    const bool zero_window_stall = t.snd_wnd == 0 && (t.sndbuf_count > 0 || fin_waiting);
    const bool sws_stall = sws_held && t.snd_nxt == t.snd_una;
    if (zero_window_stall || sws_stall)
    {
        if (t.persist_deadline == 0)
        {
            const u32 override_ticks = MsToTicks(kSwsOverrideMs);
            t.persist_backoff_ticks =
                (zero_window_stall || t.rto_ticks < override_ticks) ? t.rto_ticks : override_ticks;
            t.persist_deadline = NowTicks() + t.persist_backoff_ticks;
        }
    }
    else
    {
        t.persist_deadline = 0;
        t.persist_backoff_ticks = 0;
    }
}

void ArmRtxTimer(Tcb& t)
{
    if (t.rtx_count == 0)
    {
        t.rtx_deadline = 0;
        return;
    }
    t.rtx_deadline = NowTicks() + t.rto_ticks;
}

void SignalTcb(Tcb& t, sched::WaitQueue& wq)
{
    // Release pairs with the scheduler's acquire load under its own lock: the waiter either sees the new value and does
    // not park, or is already queued and gets the wake.
    __atomic_fetch_add(&t.event_seq, 1, __ATOMIC_RELEASE);
    sched::WaitQueueWakeAll(&wq);
}

void EnterTimeWait(Tcb& t)
{
    t.state = State::TimeWait;
    t.timewait_deadline = NowTicks() + MsToTicks(kTimeWaitMs);
    // Drop the retransmit queue — TIME_WAIT only needs to ACK
    // peer retransmits. The SACK scoreboard goes with it.
    SackScoreboardClear(t);
    t.rtx_count = 0;
    for (u32 i = 0; i < kRtxQueueMax; ++i)
        t.rtx_queue[i].len = 0;
    t.rtx_deadline = 0;
    SignalTcb(t, t.read_wq);
    SignalTcb(t, t.write_wq);
}

bool NotifyParentAccept(Tcb& child)
{
    if (child.parent_listener == 0)
        return false;
    Tcb* parent = TcbFromId(child.parent_listener);
    if (parent == nullptr || !parent->is_listener)
    {
        // Parent listener closed while this child was still half-open.
        // Reset and drop the orphan immediately so it cannot permanently
        // consume a global TCB slot and heap buffers.
        child.parent_listener = 0;
        SendSegment(child, kFlagRst | kFlagAck, child.snd_nxt, child.rcv_nxt, nullptr, 0);
        ++g_stats.rst_tx;
        DropTcb(u32(&child - &g_tcbs[0]));
        return false;
    }
    if (parent->backlog_count >= parent->backlog_max)
    {
        ++g_stats.backlog_drops;
        // The handshake already completed, but there is no durable place
        // for this child. Reject it immediately; leaving an established
        // child with parent_listener set would consume a global TCB slot
        // forever without ever becoming accept()able.
        SendSegment(child, kFlagRst | kFlagAck, child.snd_nxt, child.rcv_nxt, nullptr, 0);
        ++g_stats.rst_tx;
        DropTcb(u32(&child - &g_tcbs[0]));
        return false;
    }
    parent->backlog_ring[parent->backlog_head] = MakeId(u32(&child - &g_tcbs[0]), child.generation);
    parent->backlog_head = (parent->backlog_head + 1) % kListenBacklogMax;
    ++parent->backlog_count;
    ++parent->backlog_arrivals;
    // The child graduates from half-open to accept-queued, so it stops
    // counting against the SYN backlog. The full-queue path above drops
    // the child, and DropTcb releases the half-open accounting there.
    if (parent->syn_backlog_count > 0)
        --parent->syn_backlog_count;
    child.parent_listener = 0; // one-shot push
    return true;
}

void DropTcb(u32 idx)
{
    Tcb& t = g_tcbs[idx];
    if (!t.in_use)
        return;
    if (t.is_listener)
    {
        const TcbId listener_id = MakeId(idx, t.generation);
        // Reset and release every unaccepted established child sitting in
        // this listener's backlog ring before retiring the listener.
        while (t.backlog_count != 0)
        {
            const TcbId child_id = t.backlog_ring[t.backlog_tail];
            t.backlog_tail = (t.backlog_tail + 1) % kListenBacklogMax;
            --t.backlog_count;
            Tcb* ct = TcbFromId(child_id);
            if (ct != nullptr && ct->in_use && !ct->is_listener)
            {
                ct->parent_listener = 0;
                SendSegment(*ct, kFlagRst | kFlagAck, ct->snd_nxt, ct->rcv_nxt, nullptr, 0);
                ++g_stats.rst_tx;
                DropTcb(u32(ct - &g_tcbs[0]));
            }
        }
        // Reset and drop any half-open SYN_RCVD children still pointing at
        // this listener so they cannot linger as orphans.
        for (u32 ci = 0; ci < kTcbCap; ++ci)
        {
            Tcb& ct = g_tcbs[ci];
            if (ct.in_use && !ct.initializing && !ct.is_listener && ct.parent_listener == listener_id)
            {
                ct.parent_listener = 0;
                SendSegment(ct, kFlagRst | kFlagAck, ct.snd_nxt, ct.rcv_nxt, nullptr, 0);
                ++g_stats.rst_tx;
                DropTcb(ci);
            }
        }
        t.syn_backlog_count = 0;
    }
    else
    {
        BucketRemove(idx);
    }
    // Release the listener backlog slot if this Tcb is still a
    // half-open child. A non-zero parent_listener is exactly that
    // condition: NotifyParentAccept clears it on a successful push, so
    // anything still carrying one never graduated to the accept ring.
    //
    // Without this, every SYN that times out, gets RST, or is closed
    // mid-handshake would leak a slot, and the listener would wedge at
    // its backlog limit permanently -- turning the new SYN-flood bound
    // into a denial of service of its own.
    if (!t.is_listener && t.parent_listener != 0)
    {
        Tcb* parent = TcbFromId(t.parent_listener);
        if (parent != nullptr && parent->is_listener && parent->syn_backlog_count > 0)
            --parent->syn_backlog_count;
        t.parent_listener = 0;
    }
    SignalTcb(t, t.read_wq);
    SignalTcb(t, t.write_wq);
    SignalTcb(t, t.connect_wq);
    FreeTcbBuffers(t);
    const u64 gen = t.generation + 1;
    t.cc_algo = CcAlgo::Cubic;
    t.bbr = BbrState{};
    t.in_use = false;
    t.generation = gen;
    t.state = State::Closed;
    ++g_stats.closes;
}

void SetTcbCcAlgo(Tcb& t, CcAlgo algo)
{
    t.cc_algo = algo;
    if (algo == CcAlgo::Bbr)
    {
        const u32 mss = t.mss_send ? t.mss_send : kDefaultMss;
        BbrInit(t.bbr, mss, NowTicks());
    }
    else if (algo == CcAlgo::Cubic)
    {
        t.cubic.enabled = true;
    }
    else
    {
        t.cubic.enabled = false;
    }
}

// -------------------------------------------------------------------
// State machine.
//
// Per-segment processing follows RFC-793 §3.9, simplified for the
// v0 -> v1 transition:
//   - LISTEN: SYN → carve a child TCB, send SYN+ACK.
//   - SYN_RCVD: ACK matching our SYN+ACK → ESTABLISHED.
//   - SYN_SENT: SYN+ACK → ESTABLISHED + ACK.
//   - ESTABLISHED: deliver data, ACK, advance window; peer FIN →
//                  CLOSE_WAIT.
//   - FIN_WAIT_1: ACK of our FIN → FIN_WAIT_2 (or CLOSING / TIME_WAIT
//                 on simultaneous close paths).
//   - FIN_WAIT_2: peer FIN → TIME_WAIT.
//   - CLOSE_WAIT: user Close() → LAST_ACK.
//   - LAST_ACK: peer ACK of our FIN → CLOSED.
//   - TIME_WAIT: stays until 2*MSL.
// -------------------------------------------------------------------

// Compute the SEQ field of an inbound ACK relative to snd_una/snd_nxt.
// Returns false on a duplicate or out-of-window ACK (i.e. caller
// should drop the ACK without advancing state).
DUETOS_NO_SANITIZE_WRAP RstAction ClassifyRst(const Tcb& t, u32 seq, u32 ack, u8 flags)
{
    // SYN_SENT is the documented exception (RFC 9293 §3.10.7.3): there
    // is no receive window yet, so acceptability is judged on the ACK
    // field instead — a reset is only credible from someone who echoed
    // the ISN we just sent.
    if (t.state == State::SynSent)
    {
        if ((flags & kFlagAck) == 0 || ack != t.snd_nxt)
            return RstAction::Ignore;
        return RstAction::Accept;
    }

    // Wraparound-safe window test, the same idiom DeliverPayload uses.
    // Outside the receive window the RST is not acceptable at all.
    if (u32(seq - t.rcv_nxt) > t.rcv_wnd)
        return RstAction::Ignore;

    // In-window but not the next byte we expect: RFC 5961 says do NOT
    // reset. Challenge the sender to prove it can see our sequence
    // space, which an off-path spoofer cannot.
    if (seq != t.rcv_nxt)
        return RstAction::ChallengeAck;

    return RstAction::Accept;
}

DUETOS_NO_SANITIZE_WRAP bool AckInWindow(u32 ack, u32 snd_una, u32 snd_nxt)
{
    // unsigned wrap: ack is "newer" iff (ack - snd_una) <
    // (snd_nxt - snd_una) inclusive on both ends.
    const u32 una_to_ack = ack - snd_una;
    const u32 una_to_nxt = snd_nxt - snd_una;
    return una_to_ack <= una_to_nxt;
}

DUETOS_NO_SANITIZE_WRAP bool SegmentSeqAcceptable(const Tcb& t, u32 seq, u32 payload_len, u8 flags)
{
    // RFC 793 §3.9 / RFC 9293 §3.10.7.4 four-case acceptability test.
    const u32 seg_len = payload_len + (((flags & kFlagSyn) != 0) ? 1u : 0u) + (((flags & kFlagFin) != 0) ? 1u : 0u);
    if (seg_len == 0)
    {
        if (t.rcv_wnd == 0)
            return seq == t.rcv_nxt;
        return u32(seq - t.rcv_nxt) < t.rcv_wnd;
    }
    if (t.rcv_wnd == 0)
        return false;
    if (u32(seq - t.rcv_nxt) < t.rcv_wnd)
        return true;
    const u32 seg_end = seq + seg_len - 1u;
    return u32(seg_end - t.rcv_nxt) < t.rcv_wnd;
}

// Drop segments from the retransmit queue that the peer's ACK has
// covered. Returns the number of new bytes acked (for RTT sample).
// `grow_cwnd = false` suppresses the congestion-avoidance growth —
// used for RFC 6675 partial ACKs, where the episode's cwnd is pinned
// at ssthresh and SetPipe meters transmission instead.
u32 ProcessAck(Tcb& t, u32 ack, bool has_timestamp, u32 tsecr, bool grow_cwnd = true)
{
    if (t.rtx_queue == nullptr)
        return 0;
    u32 acked = 0;
    u32 bbr_rtt_ticks = 0;
    const u64 ack_now = NowTicks();
    for (u32 i = 0; i < kRtxQueueMax; ++i)
    {
        SegmentBuf& sb = t.rtx_queue[i];
        if (sb.len == 0)
            continue;
        const u32 end = SeqAdd(sb.seq, sb.len);
        if (AckInWindow(end, t.snd_una, ack))
        {
            // Fully acked.
            acked += sb.len;
            if (ack_now >= sb.ticks_sent)
            {
                const u32 seg_rtt = u32(ack_now - sb.ticks_sent);
                if (seg_rtt > 0 && (bbr_rtt_ticks == 0 || seg_rtt < bbr_rtt_ticks))
                    bbr_rtt_ticks = seg_rtt;
            }
            // RTT sample — RFC-6298 §3 + Karn's algorithm: only
            // sample segments that were never retransmitted.
            // Approximation: trust the timestamp echo if present.
            if (has_timestamp && tsecr != 0)
            {
                const u64 now = ack_now;
                const u64 sent = u64(tsecr);
                if (now >= sent)
                {
                    const u32 rtt = u32(now - sent);
                    if (rtt > 0 && (bbr_rtt_ticks == 0 || rtt < bbr_rtt_ticks))
                        bbr_rtt_ticks = rtt;
                    // CUBIC needs the minimum observed RTT (delay_min).
                    if (t.cubic.delay_min_ticks == 0 || rtt < t.cubic.delay_min_ticks)
                        t.cubic.delay_min_ticks = rtt;
                    if (!t.rtt_have_sample)
                    {
                        t.srtt_ticks = rtt;
                        t.rttvar_ticks = rtt / 2;
                        t.rtt_have_sample = true;
                    }
                    else
                    {
                        // RFC-6298: SRTT = SRTT + (1/8) * (R - SRTT),
                        // RTTVAR = RTTVAR + (1/4) * (|R-SRTT| - RTTVAR)
                        const u32 diff = (rtt > t.srtt_ticks) ? (rtt - t.srtt_ticks) : (t.srtt_ticks - rtt);
                        t.rttvar_ticks = t.rttvar_ticks - (t.rttvar_ticks >> 2) + (diff >> 2);
                        t.srtt_ticks = t.srtt_ticks - (t.srtt_ticks >> 3) + (rtt >> 3);
                    }
                    t.rto_ticks = t.srtt_ticks + (t.rttvar_ticks << 2);
                    if (t.rto_ticks < MsToTicks(kMinRtoMs))
                        t.rto_ticks = MsToTicks(kMinRtoMs);
                    if (t.rto_ticks > MsToTicks(kMaxRtoMs))
                        t.rto_ticks = MsToTicks(kMaxRtoMs);
                }
            }
            sb.len = 0;
            // rtx_count is maintained across DrainSendBuffer / ProcessAck /
            // SYN-reset paths; guard the decrement so a counter desync from
            // a crafted ACK/SACK interleave can't underflow u32 to ~4e9 and
            // wedge the send path (rtx_count < kRtxQueueMax) / FIN close.
            if (t.rtx_count > 0)
                --t.rtx_count;
        }
    }
    if (acked > 0)
    {
        t.snd_una = ack;
        // Congestion-control: slow-start while cwnd < ssthresh; then
        // congestion avoidance. In CA, CUBIC (RFC 9438) computes the
        // window when enabled, FLOORED to NewReno via max(cubic,reno)
        // so it can never grow slower than the proven Reno path; the
        // kill switch (cubic.enabled) reverts to pure NewReno.
        if (grow_cwnd)
        {
            if (t.cc_algo == CcAlgo::Bbr)
            {
                const u32 mss = t.mss_send ? t.mss_send : kDefaultMss;
                u32 interval_ticks = 0;
                if (t.bbr.last_delivery_ticks != 0 && ack_now > t.bbr.last_delivery_ticks)
                    interval_ticks = u32(ack_now - t.bbr.last_delivery_ticks);
                else if (bbr_rtt_ticks > 0)
                    interval_ticks = bbr_rtt_ticks;
                else
                    interval_ticks = 1u;
                t.bbr.last_delivery_ticks = ack_now;
                const u32 inflight = SeqSub(t.snd_nxt, t.snd_una);
                const BbrRateSample rs{acked, interval_ticks, bbr_rtt_ticks, inflight, mss, t.sndbuf_count == 0, false};
                t.cwnd = BbrOnAck(t.bbr, rs, t.cwnd, ack_now);
            }
            else if (t.cwnd < t.ssthresh)
                t.cwnd += t.mss_send;
            else
            {
                const u32 mss = t.mss_send ? t.mss_send : 1u;
                // NewReno floor candidate (the previous behaviour).
                const u32 reno_cwnd = t.cwnd + (u32(mss) * mss) / (t.cwnd == 0 ? 1 : t.cwnd);
                if (t.cubic.enabled)
                {
                    u32 cwnd_pkts = t.cwnd / mss;
                    if (cwnd_pkts == 0)
                        cwnd_pkts = 1;
                    const u32 acked_pkts = (acked + mss - 1) / mss;
                    CubicUpdate(t, cwnd_pkts, acked_pkts ? acked_pkts : 1);
                    if (++t.cubic.cwnd_cnt >= t.cubic.cnt)
                    {
                        cwnd_pkts += 1;
                        t.cubic.cwnd_cnt = 0;
                    }
                    const u32 cubic_cwnd = cwnd_pkts * mss;
                    t.cwnd = (cubic_cwnd > reno_cwnd) ? cubic_cwnd : reno_cwnd;
                }
                else
                {
                    t.cwnd = reno_cwnd;
                }
            }
            if (t.cwnd > 0x7FFFFFFFu)
                t.cwnd = 0x7FFFFFFFu;
        }
        t.retries = 0;
        t.dup_acks = 0;
    }
    // Wake any writer blocked on snd buf space.
    if (t.rtx_count == 0)
        t.rtx_deadline = 0;
    else
        t.rtx_deadline = NowTicks() + t.rto_ticks;
    return acked;
}

// Record [left, right) as received out of order, merging it with every run it touches. Offsets are taken from rcv_nxt,
// so the comparisons are free of sequence wrap: all runs lie within one receive window. False when kReassRangesMax
// separate runs exist already; the caller then drops the segment and the peer sends it again.
DUETOS_NO_SANITIZE_WRAP static bool AddOoRange(Tcb& t, u32 left, u32 right)
{
    const u32 base = t.rcv_nxt;
    u32 lo = left - base;
    u32 hi = right - base;
    u32 first = 0;
    while (first < t.oo_count && u32(t.oo_ranges[first].right - base) < lo)
        ++first;
    u32 last = first; // one past the runs that merge with the new one
    while (last < t.oo_count && u32(t.oo_ranges[last].left - base) <= hi)
    {
        const u32 run_lo = t.oo_ranges[last].left - base;
        const u32 run_hi = t.oo_ranges[last].right - base;
        lo = (run_lo < lo) ? run_lo : lo;
        hi = (run_hi > hi) ? run_hi : hi;
        ++last;
    }
    if (last == first)
    {
        if (t.oo_count >= kReassRangesMax)
            return false;
        for (u32 i = t.oo_count; i > first; --i)
            t.oo_ranges[i] = t.oo_ranges[i - 1];
        ++t.oo_count;
    }
    else
    {
        const u32 gone = last - first - 1;
        for (u32 i = first + 1; i + gone < t.oo_count; ++i)
            t.oo_ranges[i] = t.oo_ranges[i + gone];
        t.oo_count -= gone;
    }
    t.oo_ranges[first] = SeqRange{base + lo, base + hi};
    return true;
}

// Take one segment's payload. The part inside the receive window goes straight to its place in rcvbuf (rcv_wnd never
// exceeds the free space, so the slot exists); in-order data then advances rcv_nxt over it and over every
// out-of-order run it reaches. Returns true if any byte was kept.
DUETOS_NO_SANITIZE_WRAP bool DeliverPayload(Tcb& t, u32 seq, const u8* data, u32 len)
{
    if (len == 0 || t.rcvbuf == nullptr || t.rcvbuf_count > t.rcvbuf_cap)
        return false;
    const u32 free_bytes = t.rcvbuf_cap - t.rcvbuf_count;
    const u32 window = (t.rcv_wnd < free_bytes) ? t.rcv_wnd : free_bytes;
    u32 off = seq - t.rcv_nxt;
    if (static_cast<i32>(off) < 0)
    {
        // Starts below rcv_nxt: skip what we already have.
        const u32 old = 0u - off;
        if (old >= len)
            return false;
        data += old;
        len -= old;
        off = 0;
    }
    if (off >= window)
    {
        ++g_stats.reass_drops;
        return false;
    }
    if (len > window - off)
        len = window - off;

    if (off != 0)
    {
        if (!AddOoRange(t, t.rcv_nxt + off, t.rcv_nxt + off + len))
        {
            ++g_stats.reass_drops;
            return false;
        }
        RingWrite(t.rcvbuf, t.rcvbuf_cap, RingAdvance(t.rcvbuf_head, off, t.rcvbuf_cap), data, len);
        t.oo_newest = t.rcv_nxt + off;
        ++g_stats.oo_segs;
        return true;
    }

    RingWrite(t.rcvbuf, t.rcvbuf_cap, t.rcvbuf_head, data, len);
    u32 advance = len;
    u32 joined = 0;
    while (joined < t.oo_count && u32(t.oo_ranges[joined].left - t.rcv_nxt) <= advance)
    {
        const u32 run_end = t.oo_ranges[joined].right - t.rcv_nxt;
        advance = (run_end > advance) ? run_end : advance;
        ++joined;
    }
    if (joined != 0)
    {
        for (u32 i = joined; i < t.oo_count; ++i)
            t.oo_ranges[i - joined] = t.oo_ranges[i];
        t.oo_count -= joined;
    }
    t.rcvbuf_head = RingAdvance(t.rcvbuf_head, advance, t.rcvbuf_cap);
    t.rcvbuf_count += advance;
    t.rcv_nxt += advance;
    // Right edge = first unread byte + capacity: it moves only when the reader takes data, never back.
    t.rcv_wnd = t.rcvbuf_cap - t.rcvbuf_count;
    SignalTcb(t, t.read_wq);
    return true;
}

// Any acceptable segment from the peer proves it is alive: re-arm the keep-alive idle deadline and forget
// unanswered probes (RFC 1122 4.2.3.6).
static void NoteKeepAliveActivity(Tcb& t)
{
    if (!t.keepalive_on)
        return;
    t.keepalive_unanswered = 0;
    t.keepalive_deadline = NowTicks() + MsToTicks(kKeepAliveIdleMs);
}

// Active open: settle every option the peer's SYN (or SYN+ACK) carries. Options are decided here once; a later segment
// can no longer switch one on, which would change the size of segments already queued for retransmit.
static void AbsorbPeerSynOptions(Tcb& t, const ParsedOptions& po)
{
    t.peer_supports_timestamps = po.has_timestamp;
    if (po.has_timestamp)
    {
        t.ts_recent = po.tsval;
        t.ts_recent_age_ticks = NowTicks();
    }
    t.peer_supports_wscale = po.has_wscale;
    t.snd_wscale = po.has_wscale ? po.wscale : 0;
    t.rcv_wscale = po.has_wscale ? kRcvWindowShift : u8(0);
    t.peer_supports_sack = po.sack_permitted;
    if (po.mss > 0)
    {
        constexpr u16 kMinPeerMss = 536;
        u16 clamped = (po.mss < t.mss_send) ? po.mss : t.mss_send;
        if (clamped < kMinPeerMss)
            clamped = kMinPeerMss;
        t.mss_send = clamped;
    }
}

// RFC 9293 3.10.7.3 / 3.10.7.4: an ACK that does not acknowledge our SYN belongs to some other incarnation of the
// connection. Tell its sender with <SEQ=SEG.ACK><CTL=RST> and leave our half-open TCB alone.
static void ResetUnacceptableHandshakeAck(Tcb& t, u32 ack)
{
    SendSegment(t, kFlagRst, ack, 0, nullptr, 0);
}

// RFC 5961 §5.2: SND.UNA - MAX.SND.WND <= SEG.ACK <= SND.NXT. An older ACK inside that range is normal for reordered
// data; anything else was not sent by a peer that sees our side of the connection.
DUETOS_NO_SANITIZE_WRAP static bool SegmentAckAcceptable(const Tcb& t, u32 ack)
{
    const u32 behind = (t.snd_wnd > t.max_snd_wnd) ? t.snd_wnd : t.max_snd_wnd;
    return AckInWindow(ack, t.snd_una - behind, t.snd_nxt);
}

// Answer an unacceptable ACK with our own state (RFC 9293 §3.10.7.4), at most kAckRepliesPerRound times per round and
// connection (RFC 5961 §7): two ends that disagree about the sequence space would otherwise answer each other for ever.
static void AnswerUnacceptableAck(Tcb& t)
{
    constexpr u32 kAckRepliesPerRound = 10;
    constexpr u32 kAckReplyRoundMs = 5000;
    const u64 now = NowTicks();
    if (now - t.ack_reply_round_start >= MsToTicks(kAckReplyRoundMs))
    {
        t.ack_reply_round_start = now;
        t.ack_replies = 0;
    }
    if (t.ack_replies >= kAckRepliesPerRound)
    {
        ++g_stats.ack_replies_suppressed;
        return;
    }
    ++t.ack_replies;
    SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
}

// The handshake completed: its round trip is the receiver's first RTT sample, unless a retransmit made it ambiguous
// (Karn), and the first growth round starts now.
static void NoteHandshakeDone(Tcb& t)
{
    const u64 now = NowTicks();
    if (t.retries == 0 && now >= t.handshake_sent_ticks)
        t.handshake_rtt_ticks = u32(now - t.handshake_sent_ticks);
    t.rcv_round_start = now;
}

void DeliverSegment(u32 idx, const MacAddress& peer_mac, Ipv4Address peer_ip, const u8* tcp, u64 tcp_len, u8 ip_ecn,
                    bool* out_woke_accept)
{
    Tcb& t = g_tcbs[idx];
    (void)peer_ip;
    const u16 src_port = (u16(tcp[0]) << 8) | u16(tcp[1]);
    const u16 dst_port = (u16(tcp[2]) << 8) | u16(tcp[3]);
    const u32 seq = (u32(tcp[4]) << 24) | (u32(tcp[5]) << 16) | (u32(tcp[6]) << 8) | u32(tcp[7]);
    const u32 ack = (u32(tcp[8]) << 24) | (u32(tcp[9]) << 16) | (u32(tcp[10]) << 8) | u32(tcp[11]);
    const u8 data_off_bytes = (tcp[12] >> 4) * 4;
    const u8 flags = tcp[13];
    const u8 seg_ace = AccEcnUnpackAce(tcp[12], flags);
    const u8 ecn_code = ip_ecn & 0x03u;
    const u16 win = (u16(tcp[14]) << 8) | u16(tcp[15]);
    (void)src_port;
    (void)dst_port;
    if (data_off_bytes < 20 || data_off_bytes > tcp_len)
    {
        ++g_stats.reass_drops;
        return;
    }
    const u8* opts = tcp + 20;
    const u32 opts_len = data_off_bytes - 20;
    const u8* payload = tcp + data_off_bytes;
    const u32 payload_len = u32(tcp_len - data_off_bytes);
    ParsedOptions po = ParseOptions(opts, opts_len);
    if (po.has_timestamp && t.peer_supports_timestamps)
    {
        // PAWS (RFC 7323 §5.3): a synchronized-state segment whose TSval
        // is older than ts_recent is a stale duplicate (reordered old
        // segment or a ghost from a prior incarnation). Drop it, but
        // send a current ACK so the peer resynchronizes. Checked before
        // ts_recent is advanced so the stale value can't poison it.
        if (PawsReject(t, po.tsval, flags, po.has_timestamp))
        {
            ++g_stats.paws_drops;
            SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
            return;
        }
    }
    // RST processing — RFC 9293 §3.10.7.4 and RFC 5961 §3.2.
    //
    // This used to tear the connection down unconditionally as soon as
    // the 4-tuple matched, ignoring the sequence number entirely. That
    // is the classic blind-reset: anyone who knows or can spray the
    // 4-tuple kills an established connection with a SINGLE packet,
    // because they never have to land inside the receive window. An
    // off-path attacker only needs the ports, and the client port is
    // often guessable or observable.
    //
    // The spec's three-way rule closes it:
    //   * outside the receive window -> not acceptable, ignore silently;
    //   * inside the window but NOT exactly rcv_nxt -> do not reset;
    //     send a challenge ACK, which forces a genuine peer to prove it
    //     can see our sequence space before we act on it;
    //   * exactly rcv_nxt -> acceptable, drop the connection.
    if ((flags & kFlagRst) != 0)
    {
        ++g_stats.rst_rx;
        switch (ClassifyRst(t, seq, ack, flags))
        {
        case RstAction::Ignore:
            ++g_stats.rst_unacceptable;
            return;
        case RstAction::ChallengeAck:
            ++g_stats.rst_challenge_ack;
            SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
            return;
        case RstAction::Accept:
            DropTcb(idx);
            return;
        }
        return;
    }

    // SYN_SENT → ESTABLISHED on SYN+ACK.
    if (t.state == State::SynSent)
    {
        // Our SYN is the only thing in flight, so SND.NXT is the one valid acknowledgement.
        if ((flags & kFlagAck) != 0 && ack != t.snd_nxt)
        {
            ResetUnacceptableHandshakeAck(t, ack);
            return;
        }
        if ((flags & kFlagSyn) != 0 && (flags & kFlagAck) != 0)
        {
            t.peer_mac = peer_mac;
            AbsorbPeerSynOptions(t, po);
            t.irs = seq;
            t.rcv_nxt = SeqAdd(seq, 1);
            // RFC 9768 §3.1.2 Table 2 + RFC 3168 §6.1.1 fallback:
            //   - AccECN SYN-ACK (010/011/100/110) -> AccECN mode
            //   - Classic ECN SYN-ACK (001: ECE=1, CWR=0, AE=0) -> Classic ECN
            //   - Anything else (000, 101, 111) -> ECN Off
            if (t.accecn.handshake == AccEcnHandshake::SynSent)
            {
                const AccEcnMode negotiated = AccEcnCompleteClientHandshake(t.accecn, seg_ace, ecn_code);
                t.ecn_ok = (negotiated != AccEcnMode::Off);
                if (negotiated == AccEcnMode::Accurate && po.has_accecn)
                    AccEcnSeedMirroredOption(t.accecn, po.accecn_opt);
            }
            else
            {
                t.ecn_ok = (flags & kFlagEce) != 0 && (flags & kFlagCwr) == 0 && (tcp[12] & kTcpFlagAe) == 0;
                t.accecn.mode = t.ecn_ok ? AccEcnMode::Classic : AccEcnMode::Off;
                t.accecn.handshake = AccEcnHandshake::Established;
            }
            // Mark our SYN as acked.
            t.snd_una = ack;
            // SYN windows are unscaled (RFC 7323 §2.3).  Seed the
            // freshness pair from this accepted SYN+ACK so later stale
            // ACKs cannot overwrite the peer's advertised window.
            t.snd_wnd = DecodePeerWindow(t, win, flags);
            t.snd_wl1 = seq;
            t.snd_wl2 = ack;
            t.sack_high = ack; // seed the SACK scoreboard at snd_una.
            t.rtx_count = 0;
            for (u32 i = 0; i < kRtxQueueMax; ++i)
                t.rtx_queue[i].len = 0;
            t.rtx_deadline = 0;
            NoteHandshakeDone(t);
            t.state = State::Established;
            SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
            SignalTcb(t, t.connect_wq);
            // Kick any queued data.
            DrainSendBuffer(t);
        }
        else if ((flags & kFlagSyn) != 0 && (flags & kFlagAck) == 0)
        {
            // Simultaneous open. Move to SYN_RCVD.
            t.peer_mac = peer_mac;
            AbsorbPeerSynOptions(t, po);
            t.irs = seq;
            t.rcv_nxt = SeqAdd(seq, 1);
            t.state = State::SynRcvd;
            SendSegment(t, kFlagSyn | kFlagAck, t.iss, t.rcv_nxt, nullptr, 0);
        }
        return;
    }

    if (t.state == State::Closed || t.state == State::Listen)
        return;

    // RFC 793 §3.9 / RFC 9293 §3.10.7.4 Step 1 — sequence-number
    // acceptability gate BEFORE updating timestamps, peer MAC, SACK
    // scoreboard, send window, or ECN congestion state. Otherwise an
    // off-path segment carrying an acceptable ACK (e.g. ack == snd_una)
    // and ECE/CE outside the receive window can collapse cwnd or forge
    // ECE-echo obligations.
    if (!SegmentSeqAcceptable(t, seq, payload_len, flags))
    {
        SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
        return;
    }

    // The same section, step 5, and RFC 5961 §5: a segment whose ACK is missing or unacceptable is dropped here, before
    // it can touch anything. Without this a sender who only hits the receive window could move the peer MAC and
    // TS.Recent, keep a dead peer alive, and feed the reader data or a FIN.
    if ((flags & kFlagAck) == 0)
    {
        ++g_stats.ack_missing;
        return;
    }
    if (t.state == State::SynRcvd)
    {
        if (ack != t.snd_nxt)
        {
            ++g_stats.ack_unacceptable;
            ResetUnacceptableHandshakeAck(t, ack);
            return;
        }
    }
    else if (!SegmentAckAcceptable(t, ack))
    {
        ++g_stats.ack_unacceptable;
        AnswerUnacceptableAck(t);
        return;
    }

    // Keep-alive liveness: any acceptable segment (including the pure-ACK reply to a keep-alive probe, which the dup-ACK
    // leg below would otherwise swallow) proves the peer is alive.
    NoteKeepAliveActivity(t);

    t.peer_mac = peer_mac;
    // RFC 7323 4.3 (2): only a segment at or below the left window edge, with a TSval that does not run backwards, moves
    // TS.Recent. Taking it from an out-of-order segment would make PAWS drop the older segment that fills the gap.
    if (po.has_timestamp && t.peer_supports_timestamps && SeqGeq(t.rcv_nxt, seq) && SeqGeq(po.tsval, t.ts_recent))
    {
        t.ts_recent = po.tsval;
        t.ts_recent_age_ticks = NowTicks();
    }

    // SYN_RCVD: this segment acknowledges our SYN+ACK.
    bool handshake_ack = false;
    if (t.state == State::SynRcvd)
    {
        handshake_ack = true;
        if (t.accecn.mode == AccEcnMode::Accurate)
        {
            if (!AccEcnCompleteServerHandshake(t.accecn, seg_ace, po.has_accecn, po.accecn_opt))
                t.ecn_ok = false;
        }
        else
        {
            t.accecn.handshake = AccEcnHandshake::Established;
        }
        (void)UpdateSendWindow(t, seq, ack, win, flags);
        t.snd_una = ack;
        t.sack_high = ack; // seed the SACK scoreboard at snd_una.
        t.rtx_count = 0;
        for (u32 i = 0; i < kRtxQueueMax; ++i)
            t.rtx_queue[i].len = 0;
        t.rtx_deadline = 0;
        NoteHandshakeDone(t);
        t.state = State::Established;
        if (NotifyParentAccept(t) && out_woke_accept != nullptr)
            *out_woke_accept = true;
        SignalTcb(t, t.connect_wq);
        // Fall through to data processing.
    }

    // ESTABLISHED / FIN_WAIT_1 / FIN_WAIT_2 / CLOSE_WAIT / CLOSING /
    // LAST_ACK / TIME_WAIT: process ACK + ECN + data + FIN.
    {
        if (AckInWindow(ack, t.snd_una, t.snd_nxt))
        {
            // Sender-side SACK scoreboard (RFC 2018 receipt / RFC 6675).
            // Only apply after both sequence acceptability and AckInWindow.
            if (t.peer_supports_sack && t.rtx_count > 0)
            {
                SackBlock blocks[kMaxSackBlocks];
                const u32 nblk = ParseSackBlocks(opts, opts_len, blocks);
                if (nblk > 0 && ApplySackScoreboard(t, blocks, nblk))
                    SackScoreboardRebuild(t);
            }
            // A valid ACK may reopen a previously-zero peer window or free
            // congestion-window space.  Resume queued transmission here;
            // merely waking a writer is insufficient because a caller which
            // already queued bytes has no reason to call Send again.
            (void)UpdateSendWindow(t, seq, ack, win, flags);
            // ECN data plane (RFC 9768 Accurate ECN + RFC 3168 classic
            // fallback) — synchronized states only, AFTER both §3.9
            // sequence-number acceptability and ACK-in-window validation.
            if (t.accecn.mode == AccEcnMode::Accurate && (flags & kFlagSyn) == 0)
            {
                // RX accounting: increment r_cep on CE and 24-bit byte
                // counters on ECT(0)/ECT(1)/CE payload bytes.
                AccEcnOnRxPacket(t.accecn, ecn_code, payload_len);
                // TX feedback consumption: skip on the 3WHS final ACK
                // because its ACE carries Table 2 SYN-ACK feedback rather
                // than the data-phase r_cep counter.
                if (!handshake_ack)
                {
                    const u32 newly_acked_bytes = SeqSub(ack, t.snd_una);
                    const u32 mss = t.mss_send ? t.mss_send : 1u;
                    const u32 newly_acked_pkts = (newly_acked_bytes > 0u) ? ((newly_acked_bytes + mss - 1u) / mss) : 0u;
                    if (AccEcnOnRxAck(t.accecn, seg_ace, po.has_accecn, po.accecn_opt, newly_acked_pkts))
                        (void)EcnOnEce(t);
                }
            }
            else if (t.ecn_ok && (flags & kFlagSyn) == 0)
            {
                // Classic RFC 3168 §6.1.3: an IP-layer CE mark obliges us to
                // echo ECE on every outgoing ACK until the peer's CWR confirms
                // it reacted.
                if (ecn_code == kIpEcnCe)
                    t.peer_ce_pending = true;
                // §6.1.5: the peer's CWR retires our ECE obligation.
                if ((flags & kFlagCwr) != 0)
                    t.peer_ce_pending = false;
                // §6.1.2: inbound ECE is a congestion signal — same CA
                // reduction as loss, no retransmit, at most once per
                // window (gated inside EcnOnEce).
                if ((flags & kFlagEce) != 0)
                    (void)EcnOnEce(t);
            }
            if (ack == t.snd_una && payload_len == 0 && t.rtx_count > 0)
            {
                // Duplicate ACK — accumulate; on third dup, enter fast
                // recovery (RFC 6675 pipe-driven when the scoreboard
                // holds SACK holes, classic NewReno otherwise).
                ++t.dup_acks;
                if (t.dup_acks == 3 && !t.in_fast_recovery)
                {
                    t.in_fast_recovery = true;
                    if (t.cc_algo == CcAlgo::Bbr)
                    {
                        const u32 mss = t.mss_send ? t.mss_send : 1u;
                        t.ssthresh = BbrOnLoss(t.bbr, t.cwnd, mss);
                    }
                    else if (t.cubic.enabled)
                    {
                        // CUBIC loss reaction: ssthresh = cwnd*beta (0.7),
                        // record W_max with fast-convergence, end the epoch.
                        const u32 mss = t.mss_send ? t.mss_send : 1u;
                        const u32 ssh_pkts = CubicRecalcSsthresh(t, t.cwnd / mss ? t.cwnd / mss : 1u);
                        t.ssthresh = ssh_pkts * mss;
                        if (t.ssthresh < 2u * t.mss_send)
                            t.ssthresh = 2u * t.mss_send;
                    }
                    else
                    {
                        t.ssthresh = (t.cwnd / 2 < 2u * t.mss_send) ? 2u * t.mss_send : t.cwnd / 2;
                    }
                    if (t.sack.head != nullptr)
                    {
                        // RFC 6675 §5: pipe-driven recovery. cwnd holds
                        // at ssthresh — SetPipe meters what may leave,
                        // so the NewReno +3·SMSS inflation is not
                        // needed. SackEnterRecovery records
                        // RecoveryPoint/HighRxt, retransmits the first
                        // presumed-lost segment, then fills holes while
                        // cwnd − pipe ≥ SMSS.
                        t.cwnd = t.ssthresh;
                        SackEnterRecovery(t);
                    }
                    else
                    {
                        // NewReno (no SACK information): inflate by the
                        // three dup-ACKed segments and retransmit the
                        // first unacked segment.
                        t.cwnd = t.ssthresh + 3u * t.mss_send;
                        t.sack.recovery_point = t.snd_nxt;
                        t.sack.high_rxt = t.snd_una;
                        for (u32 i = 0; i < kRtxQueueMax; ++i)
                        {
                            SegmentBuf& sb = t.rtx_queue[i];
                            if (sb.len != 0 && !sb.sacked && sb.seq == t.snd_una)
                            {
                                SendSegment(t, sb.flags, sb.seq, t.rcv_nxt, sb.data, sb.len);
                                sb.ticks_sent = NowTicks();
                                ++g_stats.retrans;
                                break;
                            }
                        }
                    }
                }
                else if (t.in_fast_recovery)
                {
                    if (t.sack.head != nullptr)
                    {
                        // RFC 6675 §5 step (4): every ACK during
                        // recovery re-runs the pipe loop — newly SACKed
                        // data lowers pipe and clocks out the next hole
                        // (or new data). No artificial cwnd inflation.
                        SackRecoveryTransmit(t);
                    }
                    else
                    {
                        // NewReno §3.2: inflate cwnd by one SMSS per
                        // dup ACK so the window keeps clocking.
                        t.cwnd += t.mss_send;
                    }
                }
                else if (t.dup_acks < 3)
                {
                    // RFC 3042 Limited Transmit: on the 1st and 2nd dup
                    // ACK (before fast retransmit), send one new segment
                    // if the receiver window allows, WITHOUT changing
                    // cwnd. Widening the effective window by
                    // dup_acks*MSS caps the extra in-flight data at
                    // 2*SMSS per the RFC. Lets small-cwnd flows clock
                    // out losses that would never reach 3 dup ACKs.
                    const u32 before = t.snd_nxt;
                    DrainSendBuffer(t, t.dup_acks * t.mss_send);
                    if (t.snd_nxt != before)
                        ++g_stats.limited_transmits;
                }
            }
            else
            {
                if (t.in_fast_recovery && ack != t.snd_una)
                {
                    // SACK-negotiated connections leave recovery only
                    // at RecoveryPoint (RFC 6675 §5.1); a partial ACK
                    // keeps the episode open, retires covered holes,
                    // and keeps filling the rest — without growing
                    // cwnd. NewReno peers keep the classic exit on the
                    // first advancing ACK.
                    const bool partial_ack = t.peer_supports_sack && ack != t.sack.recovery_point &&
                                             AckInWindow(ack, t.snd_una, t.sack.recovery_point);
                    if (partial_ack)
                    {
                        SackOnCumulativeAck(t, ack);
                        (void)ProcessAck(t, ack, po.has_timestamp, po.tsecr, /*grow_cwnd=*/false);
                        SackRecoveryTransmit(t);
                    }
                    else
                    {
                        t.in_fast_recovery = false;
                        t.cwnd = t.ssthresh;
                        SackOnCumulativeAck(t, ack);
                        (void)ProcessAck(t, ack, po.has_timestamp, po.tsecr);
                    }
                }
                else
                {
                    // Trim any stale scoreboard holes the cumulative
                    // ACK covered (no-op when the peer isn't SACKing).
                    SackOnCumulativeAck(t, ack);
                    (void)ProcessAck(t, ack, po.has_timestamp, po.tsecr);
                }
            }
            // Did this ACK clear our FIN? In FinWait1 / Closing / LastAck
            // our FIN is the last sequence number sent (snd_nxt - 1), so it
            // is acknowledged only by ack == snd_nxt (RFC 9293 3.10.7.4).
            // An empty retransmit queue is NOT enough: the FIN never sits
            // in it, so an ACK of the last data byte would otherwise pass
            // for a FIN ACK and stop the FIN retransmit.
            const bool fin_outstanding =
                t.state == State::FinWait1 || t.state == State::Closing || t.state == State::LastAck;
            if (fin_outstanding && ack == t.snd_nxt)
            {
                // ProcessAck only advances snd_una over queued data; the
                // FIN's sequence number is ours to retire here.
                t.snd_una = ack;
                if (t.state == State::LastAck)
                {
                    DropTcb(idx);
                    return;
                }
                if (t.state == State::Closing || t.peer_fin_seen)
                    EnterTimeWait(t);
                else
                    t.state = State::FinWait2;
            }
            else if (fin_outstanding && t.rtx_count == 0 && t.rtx_deadline == 0)
            {
                // ProcessAck disarms the timer once the data is acked; the
                // FIN is still unacknowledged, so keep its retransmit armed.
                t.rtx_deadline = NowTicks() + t.rto_ticks;
            }
            // RFC 6675's pipe-driven recovery owns its own transmit loop;
            // all other valid ACKs must retry queued data after their ACK /
            // window update has been processed.
            if (!(t.peer_supports_sack && t.in_fast_recovery))
                DrainSendBuffer(t);
        }
    }

    // Out-of-order data, and data that fills a gap, is acknowledged at once (RFC 5681 4.2): the sender's loss recovery
    // runs on those ACKs. Nothing can follow the peer's FIN, so payload after it is ignored (RFC 9293 3.10.7.4).
    bool ack_now = t.oo_count != 0;
    if (payload_len > 0 && !t.peer_fin_seen)
        DeliverPayload(t, seq, payload, payload_len);
    ack_now = ack_now || t.oo_count != 0;

    if ((flags & kFlagFin) != 0 && !t.peer_fin_seen)
    {
        // Only honour FIN if it's at rcv_nxt (in-order). Real stacks
        // queue out-of-order FINs too; v0 keeps it simple.
        const u32 fin_seq = SeqAdd(seq, payload_len);
        if (fin_seq == t.rcv_nxt)
        {
            t.peer_fin_seen = true;
            t.peer_fin_seq = fin_seq;
            t.rcv_nxt = SeqAdd(fin_seq, 1);
            t.oo_count = 0; // anything held beyond the FIN is not part of the stream
            SignalTcb(t, t.read_wq);
            switch (t.state)
            {
            case State::Established:
                t.state = State::CloseWait;
                break;
            case State::FinWait1:
                // Still FinWait1 after the ACK step above means our FIN is
                // unacknowledged: simultaneous close (RFC 9293 3.10.7.4).
                t.state = State::Closing;
                break;
            case State::FinWait2:
                EnterTimeWait(t);
                break;
            default:
                break;
            }
        }
    }

    // Send an ACK if the segment carried data or a FIN. Delayed-ACK
    // optimisation: pure-data ACKs are deferred up to kDelackMs;
    // FIN / fast retransmit / window updates send immediately.
    if (payload_len > 0 || (flags & kFlagFin) != 0)
    {
        const bool accecn_ce_ack = (t.accecn.mode == AccEcnMode::Accurate && ecn_code == kIpEcnCe);
        if ((flags & kFlagFin) != 0 || payload_len >= t.mss_send || accecn_ce_ack || ack_now)
        {
            SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
            t.delack_pending = false;
            t.delack_deadline = 0;
        }
        else
        {
            // Schedule a delayed ACK (or immediate if one is already pending).
            if (t.delack_pending)
            {
                SendSegment(t, kFlagAck, t.snd_nxt, t.rcv_nxt, nullptr, 0);
                t.delack_pending = false;
                t.delack_deadline = 0;
            }
            else
            {
                t.delack_pending = true;
                t.delack_deadline = NowTicks() + MsToTicks(kDelackMs);
            }
        }
    }
    // Wake any sender if peer window opened up.
    if (t.snd_wnd > 0)
        SignalTcb(t, t.write_wq);
}

void HandleListenSyn(u32 listener_idx, const NetInterfaceSnapshot& interface, const MacAddress& peer_mac,
                     Ipv4Address peer_ip, u16 peer_port, u16 local_port, u32 peer_seq, u8 peer_byte12, u8 peer_flags,
                     u8 ip_ecn, const ParsedOptions& po, sync::IrqFlags& lock_flags)
{
    Tcb& parent = g_tcbs[listener_idx];
    // Gate on completed-awaiting-accept AND still-handshaking children.
    //
    // This used to test backlog_count alone, which is only incremented
    // once a handshake COMPLETES. During the SYN phase it is still
    // zero, so every inbound SYN allocated a Tcb with no per-listener
    // bound at all -- the only limit was the global kTcbCap, meaning a
    // flood against one listener exhausted the shared table and starved
    // every other socket on the machine.
    if (parent.backlog_count + parent.syn_backlog_count >= parent.backlog_max)
    {
        ++g_stats.backlog_drops;
        // SYN-flood defense — drop silently. Future: SYN cookies.
        return;
    }
    const u32 idx = AllocSlot();
    if (idx == kTcbCap)
    {
        ++g_stats.backlog_drops;
        return;
    }
    Tcb& child = g_tcbs[idx];
    const u64 gen = child.generation + 1;
    const TcbId parent_id = MakeId(listener_idx, parent.generation);
    ResetTcbStorage(child);
    child.generation = gen;
    MarkTcbLive(child);
    child.initializing = true;
    sync::SpinLockRelease(g_tcb_lock, lock_flags);
    if (!AllocTcbBuffers(child))
    {
        lock_flags = sync::SpinLockAcquire(g_tcb_lock);
        child.in_use = false;
        child.initializing = false;
        ++g_stats.backlog_drops;
        return;
    }
    lock_flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* current_parent = TcbFromId(parent_id);
    if (current_parent == nullptr || !current_parent->is_listener)
    {
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        FreeTcbBuffers(child);
        lock_flags = sync::SpinLockAcquire(g_tcb_lock);
        child.in_use = false;
        child.initializing = false;
        ++g_stats.backlog_drops;
        return;
    }
    Tcb& parent_after_alloc = *current_parent;
    if (parent_after_alloc.backlog_count + parent_after_alloc.syn_backlog_count >= parent_after_alloc.backlog_max)
    {
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        FreeTcbBuffers(child);
        lock_flags = sync::SpinLockAcquire(g_tcb_lock);
        child.in_use = false;
        child.initializing = false;
        ++g_stats.backlog_drops;
        return;
    }
    child.initializing = false;
    child.cc_algo = CcAlgo::Cubic;
    child.bbr = BbrState{};
    child.is_listener = false;
    child.state = State::SynRcvd;
    child.interface_binding = interface.binding;
    child.local_ip = interface.ip;
    child.local_mac = interface.mac;
    child.peer_ip = peer_ip;
    child.local_port = local_port;
    child.peer_port = peer_port;
    child.peer_mac = peer_mac;
    child.refs = 1;
    child.parent_listener = parent_id;
    // This child now occupies one of the listener's backlog slots and
    // holds it until the handshake completes (NotifyParentAccept) or
    // the Tcb is torn down (DropTcb). Both of those release it.
    ++parent_after_alloc.syn_backlog_count;
    // ML-02 (net-0): RFC 6528 keyed ISN — see GenIsn (tcp.cpp).
    child.iss = GenIsn(child.local_ip, child.local_port, child.peer_ip, child.peer_port);
    child.snd_una = child.iss;
    child.snd_nxt = SeqAdd(child.iss, 1);
    child.snd_wl1 = peer_seq;
    child.snd_wl2 = 0;
    child.irs = peer_seq;
    child.rcv_nxt = SeqAdd(peer_seq, 1);
    {
        constexpr u16 kMinPeerMss = 536;
        u16 clamped = (po.mss > 0 && po.mss < kDefaultMss) ? po.mss : kDefaultMss;
        if (clamped < kMinPeerMss)
            clamped = kMinPeerMss;
        child.mss_send = clamped;
    }
    child.peer_supports_wscale = po.has_wscale;
    child.snd_wscale = po.has_wscale ? po.wscale : 0;
    child.rcv_wscale = po.has_wscale ? kRcvWindowShift : u8(0);
    child.peer_supports_timestamps = po.has_timestamp;
    child.peer_supports_sack = po.sack_permitted;
    if (po.has_timestamp)
        child.ts_recent = po.tsval;
    // RFC 9768 §3.1.2 Table 2 + RFC 3168 §6.1.1 passive negotiation:
    //   - (AE=1, CWR=1, ECE=1) -> AccECN with SYN IP-ECN feedback code
    //   - (AE=0, CWR=1, ECE=1) -> Classic RFC 3168 ECN (SYN-ACK ECE=1)
    //   - anything else        -> ECN Off
    const u8 syn_ace = AccEcnUnpackAce(peer_byte12, peer_flags);
    AccEcnInitServerOnSyn(child.accecn, syn_ace, ip_ecn);
    child.ecn_ok = (child.accecn.mode != AccEcnMode::Off);
    child.ecn_react_seq = child.iss; // ECN reactions armed from the first byte
    BucketInsert(idx);
    SendSegment(child, u8(kFlagSyn | kFlagAck), child.iss, child.rcv_nxt, nullptr, 0);
    child.handshake_sent_ticks = NowTicks();
    child.rtx_deadline = NowTicks() + child.rto_ticks;
}

void HandleListenSynV6(u32 listener_idx, const NetInterfaceSnapshot& interface, const MacAddress& peer_mac,
                       const Ipv6Address& peer_ip6, const Ipv6Address& dst_ip6, u16 peer_port, u16 local_port,
                       u32 peer_seq, u8 peer_byte12, u8 peer_flags, u8 ip_ecn, const ParsedOptions& po,
                       sync::IrqFlags& lock_flags)
{
    Tcb& parent = g_tcbs[listener_idx];
    if (parent.backlog_count + parent.syn_backlog_count >= parent.backlog_max)
    {
        ++g_stats.backlog_drops;
        return;
    }
    const u32 idx = AllocSlot();
    if (idx == kTcbCap)
    {
        ++g_stats.backlog_drops;
        return;
    }
    Tcb& child = g_tcbs[idx];
    const u64 gen = child.generation + 1;
    const TcbId parent_id = MakeId(listener_idx, parent.generation);
    ResetTcbStorage(child);
    child.generation = gen;
    MarkTcbLive(child);
    child.initializing = true;
    sync::SpinLockRelease(g_tcb_lock, lock_flags);
    if (!AllocTcbBuffers(child))
    {
        lock_flags = sync::SpinLockAcquire(g_tcb_lock);
        child.in_use = false;
        child.initializing = false;
        ++g_stats.backlog_drops;
        return;
    }
    lock_flags = sync::SpinLockAcquire(g_tcb_lock);
    Tcb* current_parent = TcbFromId(parent_id);
    if (current_parent == nullptr || !current_parent->is_listener || !current_parent->is_ipv6 ||
        LookupExactV6(interface.binding, dst_ip6, local_port, peer_ip6, peer_port) != kTcbCap)
    {
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        FreeTcbBuffers(child);
        lock_flags = sync::SpinLockAcquire(g_tcb_lock);
        child.in_use = false;
        child.initializing = false;
        ++g_stats.backlog_drops;
        return;
    }
    Tcb& parent_after_alloc = *current_parent;
    if (parent_after_alloc.backlog_count + parent_after_alloc.syn_backlog_count >= parent_after_alloc.backlog_max)
    {
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        FreeTcbBuffers(child);
        lock_flags = sync::SpinLockAcquire(g_tcb_lock);
        child.in_use = false;
        child.initializing = false;
        ++g_stats.backlog_drops;
        return;
    }
    child.initializing = false;
    child.cc_algo = CcAlgo::Cubic;
    child.bbr = BbrState{};
    child.is_listener = false;
    child.is_ipv6 = true;
    child.state = State::SynRcvd;
    child.interface_binding = interface.binding;
    child.local_ip6 = dst_ip6;
    child.remote_ip6 = peer_ip6;
    child.local_mac = interface.mac;
    child.peer_mac = peer_mac;
    child.local_port = local_port;
    child.peer_port = peer_port;
    child.refs = 1;
    child.parent_listener = parent_id;
    ++parent_after_alloc.syn_backlog_count;
    child.iss = GenIsnV6(child.local_ip6, child.local_port, child.remote_ip6, child.peer_port);
    child.snd_una = child.iss;
    child.snd_nxt = SeqAdd(child.iss, 1);
    child.snd_wl1 = peer_seq;
    child.snd_wl2 = 0;
    child.irs = peer_seq;
    child.rcv_nxt = SeqAdd(peer_seq, 1);
    {
        constexpr u16 kMinPeerMss = 536;
        u16 clamped = (po.mss > 0 && po.mss < kDefaultMssV6) ? po.mss : static_cast<u16>(kDefaultMssV6);
        if (clamped < kMinPeerMss)
            clamped = kMinPeerMss;
        child.mss_send = clamped;
    }
    child.cwnd = 4u * child.mss_send;
    child.peer_supports_wscale = po.has_wscale;
    child.snd_wscale = po.has_wscale ? po.wscale : 0;
    child.rcv_wscale = po.has_wscale ? kRcvWindowShift : u8(0);
    child.peer_supports_timestamps = po.has_timestamp;
    child.peer_supports_sack = po.sack_permitted;
    if (po.has_timestamp)
        child.ts_recent = po.tsval;
    const u8 syn_ace = AccEcnUnpackAce(peer_byte12, peer_flags);
    AccEcnInitServerOnSyn(child.accecn, syn_ace, ip_ecn);
    child.ecn_ok = (child.accecn.mode != AccEcnMode::Off);
    child.ecn_react_seq = child.iss;
    BucketInsert(idx);
    SendSegment(child, u8(kFlagSyn | kFlagAck), child.iss, child.rcv_nxt, nullptr, 0);
    child.handshake_sent_ticks = NowTicks();
    child.rtx_deadline = NowTicks() + child.rto_ticks;
}

} // namespace internal

namespace
{
constinit AcceptWakeFn g_accept_wake_cb = nullptr;

void InvokeAcceptWakeCallback()
{
    const AcceptWakeFn cb = __atomic_load_n(&g_accept_wake_cb, __ATOMIC_ACQUIRE);
    if (cb != nullptr)
        cb();
}
} // namespace

void SetAcceptWakeCallback(AcceptWakeFn fn)
{
    __atomic_store_n(&g_accept_wake_cb, fn, __ATOMIC_RELEASE);
}

void OnSegment(u32 iface_index, const MacAddress& peer_mac, Ipv4Address peer_ip, Ipv4Address dst_ip, const u8* tcp,
               u64 tcp_len, u8 ip_ecn)
{
    using namespace internal;
    if (tcp == nullptr || tcp_len < 20)
        return;
    const StackInterfacePinGuard interface_guard(iface_index);
    if (!interface_guard)
        return;
    const NetInterfaceSnapshot& interface = interface_guard.snapshot();
    auto lock_flags = sync::SpinLockAcquire(g_tcb_lock);
    ++g_stats.segs_rx;
    // The firewall judged the segment by the destination it carries, so it may only reach what lives at that address.
    if (IpZero(interface.ip) || !IpEq(dst_ip, interface.ip))
    {
        ++g_stats.dst_not_ours;
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        return;
    }
    const u16 src_port = (u16(tcp[0]) << 8) | u16(tcp[1]);
    const u16 dst_port = (u16(tcp[2]) << 8) | u16(tcp[3]);
    const u32 seq = (u32(tcp[4]) << 24) | (u32(tcp[5]) << 16) | (u32(tcp[6]) << 8) | u32(tcp[7]);
    const u32 ack = (u32(tcp[8]) << 24) | (u32(tcp[9]) << 16) | (u32(tcp[10]) << 8) | u32(tcp[11]);
    const u8 data_off_bytes = (tcp[12] >> 4) * 4;
    const u8 flags = tcp[13];
    if (data_off_bytes < 20 || data_off_bytes > tcp_len)
    {
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        return;
    }
    const Ipv4Address local_ip = interface.ip;

    // 127/8 source or destination segments never get here: the IPv4 layer
    // drops them as RFC 1122 3.2.1.3(g) martians (Ipv4HandleIncoming).

    // Look up an existing TCB by exact 5-tuple.
    const u32 idx = LookupExact(interface.binding, local_ip, dst_port, peer_ip, src_port);
    if (idx != kTcbCap)
    {
        bool woke_accept = false;
        DeliverSegment(idx, peer_mac, peer_ip, tcp, tcp_len, ip_ecn, &woke_accept);
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        if (woke_accept)
            InvokeAcceptWakeCallback();
        return;
    }

    // No matching TCB. If it's a SYN aimed at a listener, accept.
    bool refused_bound_listener = false;
    [[maybe_unused]] u8 refused_listener_ip0 = 0; // only read by the DEBUG detail line
    if ((flags & kFlagSyn) != 0 && (flags & kFlagAck) == 0)
    {
        u32 lidx = LookupListener(interface.binding, dst_port);
        // A listener bound to a specific address only serves segments
        // addressed to it. The interface address is the destination this
        // NIC path accepts, so a listener bound elsewhere (a loopback or
        // stale address) must not see wire SYNs: the SYN falls through to
        // the RST below like any closed port.
        if (lidx != kTcbCap && !IpZero(g_tcbs[lidx].local_ip) && !IpEq(g_tcbs[lidx].local_ip, local_ip))
        {
            refused_bound_listener = true;
            refused_listener_ip0 = g_tcbs[lidx].local_ip.octets[0];
            lidx = kTcbCap;
        }
        if (lidx != kTcbCap)
        {
            const u8* opts = tcp + 20;
            const u32 opts_len = data_off_bytes - 20;
            ParsedOptions po = ParseOptions(opts, opts_len);
            HandleListenSyn(lidx, interface, peer_mac, peer_ip, src_port, dst_port, seq, tcp[12], flags, ip_ecn, po,
                            lock_flags);
            sync::SpinLockRelease(g_tcb_lock, lock_flags);
            return;
        }
    }

    // Anything else gets an RST (unless it itself is an RST).
    if ((flags & kFlagRst) == 0)
        SendStandaloneRst(interface, peer_mac, peer_ip, src_port, dst_port, seq, ack, flags);
    sync::SpinLockRelease(g_tcb_lock, lock_flags);
    if (refused_bound_listener)
    {
        KLOG_ONCE_WARN_V("net/tcp", "refused wire SYN for listener bound to another address (port)", dst_port);
        KLOG_DEBUG_V("net/tcp", "address-bound listener mismatch, listener ip[0]", refused_listener_ip0);
    }
}

void OnSegmentV6(u32 iface_index, const MacAddress& peer_mac, const Ipv6Address& peer_ip6, const Ipv6Address& dst_ip6,
                 const u8* tcp, u64 tcp_len, u8 ip_ecn)
{
    using namespace internal;
    if (tcp == nullptr || tcp_len < 20)
        return;
    const StackInterfacePinGuard interface_guard(iface_index);
    if (!interface_guard)
        return;
    const NetInterfaceSnapshot& interface = interface_guard.snapshot();
    auto lock_flags = sync::SpinLockAcquire(g_tcb_lock);
    ++g_stats.segs_rx;
    const u16 src_port = (u16(tcp[0]) << 8) | u16(tcp[1]);
    const u16 dst_port = (u16(tcp[2]) << 8) | u16(tcp[3]);
    const u32 seq = (u32(tcp[4]) << 24) | (u32(tcp[5]) << 16) | (u32(tcp[6]) << 8) | u32(tcp[7]);
    const u32 ack = (u32(tcp[8]) << 24) | (u32(tcp[9]) << 16) | (u32(tcp[10]) << 8) | u32(tcp[11]);
    const u8 data_off_bytes = static_cast<u8>((tcp[12] >> 4) * 4);
    const u8 flags = tcp[13];
    if (data_off_bytes < 20 || static_cast<u64>(data_off_bytes) > tcp_len)
    {
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        return;
    }

    const u32 idx = LookupExactV6(interface.binding, dst_ip6, dst_port, peer_ip6, src_port);
    if (idx != kTcbCap)
    {
        bool woke_accept = false;
        DeliverSegment(idx, peer_mac, Ipv4Address{}, tcp, tcp_len, ip_ecn, &woke_accept);
        sync::SpinLockRelease(g_tcb_lock, lock_flags);
        if (woke_accept)
            InvokeAcceptWakeCallback();
        return;
    }

    if ((flags & kFlagSyn) != 0 && (flags & kFlagAck) == 0)
    {
        const u32 lidx = LookupListenerV6(interface.binding, dst_ip6, dst_port);
        if (lidx != kTcbCap)
        {
            const u8* opts = tcp + 20;
            const u32 opts_len = static_cast<u32>(data_off_bytes - 20);
            ParsedOptions po = ParseOptions(opts, opts_len);
            HandleListenSynV6(lidx, interface, peer_mac, peer_ip6, dst_ip6, src_port, dst_port, seq, tcp[12], flags,
                              ip_ecn, po, lock_flags);
            sync::SpinLockRelease(g_tcb_lock, lock_flags);
            return;
        }
    }

    if ((flags & kFlagRst) == 0)
        SendStandaloneRstV6(interface, peer_mac, peer_ip6, dst_ip6, src_port, dst_port, seq, ack, flags);
    sync::SpinLockRelease(g_tcb_lock, lock_flags);
}

u32 RetireInterface(NetInterfaceBinding binding)
{
    using namespace internal;
    if (!NetInterfaceBindingIsValid(binding))
        return 0;

    auto lock_flags = sync::SpinLockAcquire(g_tcb_lock);
    u32 retired = 0;
    for (u32 i = 0; i < kTcbCap; ++i)
    {
        Tcb& t = g_tcbs[i];
        if (!t.in_use || !NetInterfaceBindingEqual(t.interface_binding, binding))
            continue;
        DropTcb(i);
        ++retired;
    }
    sync::SpinLockRelease(g_tcb_lock, lock_flags);
    // A listener may be among them: its accept() has to look again.
    if (retired != 0)
        InvokeAcceptWakeCallback();
    return retired;
}

} // namespace duetos::net::tcp
