#pragma once

#include "util/types.h"

/*
 * DuetOS — TCP Accurate ECN (AccECN, RFC 9768) pure-logic engine.
 *
 * Freestanding header with zero kernel or libc dependencies so both the
 * kernel TCP state machine (`kernel/net/tcp_segment.cpp`) and hosted
 * CTests (`tests/host/test_tcp_accecn.cpp`) include the exact same code.
 *
 * Implements RFC 9768 alongside seamless RFC 3168 classic ECN fallback:
 *   - 3-bit ACE header field spanning TCP header byte 12 bit 0 (`AE`)
 *     and byte 13 bits 7..6 (`CWR`, `ECE`).
 *   - §3.1.2 Table 2 three-way handshake negotiation & feedback mapping
 *     (AccECN <-> Classic ECN <-> Off).
 *   - §3.2.2.1 receiver packet counter (`r_cep`, seeded to 5) and
 *     §3.2.3.2 24-bit byte counters (`r_e0b=1`, `r_ceb=5`, `r_e1b=1`).
 *   - §3.2.2.5.1 wrap-safe sender delta tracking (`delta_cep` preferring
 *     24-bit AccECN Option CE byte deltas when available, falling back
 *     to `(ace - (s_cep & 7)) & 7` with wrap awareness).
 *   - §3.2.3 AccECN TCP Option (Kind 172 Order 0 / Kind 174 Order 1,
 *     valid lengths 2, 5, 8, 11) builder and bounded parser.
 */

namespace duetos::net::tcp
{

// 2-bit IP ECN codepoints (IPv4 TOS bits 0..1 / IPv6 Traffic Class bits 0..1).
inline constexpr u8 kIpEcnNotEct = 0x00u; ///< 00: Not ECN-Capable Transport
inline constexpr u8 kIpEcnEct1 = 0x01u;   ///< 01: ECT(1)
inline constexpr u8 kIpEcnEct0 = 0x02u;   ///< 10: ECT(0)
inline constexpr u8 kIpEcnCe = 0x03u;     ///< 11: Congestion Experienced

// TCP header ECN bits: AE lives at bit 0 of byte 12 (with Data Offset in bits 7..4);
// CWR (bit 7) and ECE (bit 6) live in byte 13.
inline constexpr u8 kTcpFlagAe = 0x01u;  ///< Accurate ECN flag (RFC 9768, byte 12 bit 0)
inline constexpr u8 kTcpFlagEce = 0x40u; ///< ECN-Echo (byte 13 bit 6)
inline constexpr u8 kTcpFlagCwr = 0x80u; ///< Congestion Window Reduced (byte 13 bit 7)

// RFC 9768 §3.2.3 AccECN TCP Option kinds and geometry.
inline constexpr u8 kOptAccEcn0 = 172u; ///< Order 0: EE0B, ECEB, EE1B
inline constexpr u8 kOptAccEcn1 = 174u; ///< Order 1: EE1B, ECEB, EE0B

inline constexpr u32 kAccEcnOptionEmptyLen = 2u;
inline constexpr u32 kAccEcnOptionOneLen = 5u;
inline constexpr u32 kAccEcnOptionTwoLen = 8u;
inline constexpr u32 kAccEcnOptionFullLen = 11u;
inline constexpr u32 kAccEcnMaxTcpOptBytes = 40u;
inline constexpr u32 kAccEcnOptGuard = 64u;

// 24-bit modulo byte counter constants (RFC 9768 §3.2.3.2).
inline constexpr u32 kAccEcnByteMask = 0x00FFFFFFu;
inline constexpr u32 kAccEcnByteMod = 0x01000000u;
inline constexpr u32 kAccEcnHalfRange = 0x00800000u;

// Initial counter seeds per RFC 9768 §3.2.2.1 & §3.2.3.2.
// Non-zero seeds allow detecting middleboxes that zero option bytes.
inline constexpr u32 kAccEcnInitialCep = 5u;
inline constexpr u32 kAccEcnInitialE0b = 1u;
inline constexpr u32 kAccEcnInitialCeb = 5u;
inline constexpr u32 kAccEcnInitialE1b = 1u;

// RFC 9768 §3.1.2 Table 2 3-bit ACE values (AE << 2 | CWR << 1 | ECE).
inline constexpr u8 kAceNoEcn = 0x00u;          ///< 000: Non-ECN
inline constexpr u8 kAceClassicSynAck = 0x01u;  ///< 001: RFC 3168 classic ECN SYN-ACK
inline constexpr u8 kAceFeedbackNotEct = 0x02u; ///< 010: AccECN feedback for Not-ECT
inline constexpr u8 kAceFeedbackEct1 = 0x03u;   ///< 011: AccECN feedback for ECT(1)
inline constexpr u8 kAceClassicSyn = 0x03u;     ///< 011: RFC 3168 classic ECN SYN
inline constexpr u8 kAceFeedbackEct0 = 0x04u;   ///< 100: AccECN feedback for ECT(0)
inline constexpr u8 kAceFeedbackCe = 0x06u;     ///< 110: AccECN feedback for CE
inline constexpr u8 kAceSynRequest = 0x07u;     ///< 111: AccECN SYN capability request

enum class AccEcnMode : u8
{
    Off = 0,
    Classic,
    Accurate,
};

enum class AccEcnHandshake : u8
{
    None = 0,
    SynSent,
    SynRcvd,
    ClientAckPending,
    Established,
};

struct AccEcnOption
{
    bool order1 = false;
    bool has_e0b = false;
    bool has_ceb = false;
    bool has_e1b = false;
    u32 e0b = 0;
    u32 ceb = 0;
    u32 e1b = 0;
};

struct AccEcnState
{
    AccEcnMode mode = AccEcnMode::Off;
    AccEcnHandshake handshake = AccEcnHandshake::None;
    u8 synack_ace = 0;           ///< Table 2 ACE carried on passive-open SYN-ACK (or received by client)
    u8 final_ack_ace = 0;        ///< Table 2 ACE carried on the 3WHS final ACK
    bool syn_ce_seen = false;    ///< SYN arrived with CE (or peer reported CE on our SYN)
    bool synack_ce_seen = false; ///< SYN-ACK arrived with CE (or peer reported CE on our SYN-ACK)
    bool option_pending = false; ///< Counter changed since last AccECN option emission
    bool emit_order1 = false;    ///< Preferred option order (false = Kind 172, true = Kind 174)

    // Receiver-side counters (RFC 9768 §3.2.2.1 & §3.2.3.2).
    u32 r_cep = kAccEcnInitialCep;
    u32 r_e0b = kAccEcnInitialE0b;
    u32 r_ceb = kAccEcnInitialCeb;
    u32 r_e1b = kAccEcnInitialE1b;

    // Sender-side mirrored counters.
    u32 s_cep = kAccEcnInitialCep;
    u32 s_e0b = kAccEcnInitialE0b;
    u32 s_ceb = kAccEcnInitialCeb;
    u32 s_e1b = kAccEcnInitialE1b;

    // Diagnostics / observables from the most recently processed ACK.
    u32 last_delta_cep = 0;
    u32 last_delta_ceb = 0;
    bool last_wrap_possible = false;
};

/// Reset an `AccEcnState` to RFC 9768 initial counter seeds and Off mode.
inline constexpr void AccEcnReset(AccEcnState& st)
{
    st = AccEcnState{};
}

/// Pack the 3-bit ACE value `(AE, CWR, ECE)` into TCP header byte 12 (bit 0)
/// and byte 13 (bits 7..6), preserving the data offset nibble and all other flags.
inline constexpr void AccEcnPackFlags(u8& byte12_off, u8& byte13_flags, u8 ace3)
{
    byte12_off = u8((byte12_off & u8(~kTcpFlagAe)) | (((ace3 & 0x04u) != 0u) ? kTcpFlagAe : 0u));
    byte13_flags = u8((byte13_flags & u8(~(kTcpFlagCwr | kTcpFlagEce))) | (((ace3 & 0x02u) != 0u) ? kTcpFlagCwr : 0u) |
                      (((ace3 & 0x01u) != 0u) ? kTcpFlagEce : 0u));
}

/// Unpack the 3-bit ACE value `(AE << 2) | (CWR << 1) | ECE` from TCP header
/// bytes 12 and 13.
inline constexpr u8 AccEcnUnpackAce(u8 byte12_off, u8 byte13_flags)
{
    return u8((((byte12_off & kTcpFlagAe) != 0u) ? 0x04u : 0u) | (((byte13_flags & kTcpFlagCwr) != 0u) ? 0x02u : 0u) |
              (((byte13_flags & kTcpFlagEce) != 0u) ? 0x01u : 0u));
}

/// Active-open SYN ACE value: `(AE=1, CWR=1, ECE=1)` per RFC 9768 §3.1.2.
inline constexpr u8 AccEcnSynFlags()
{
    return kAceSynRequest;
}

/// Map a 2-bit IP ECN codepoint to its RFC 9768 §3.1.2 Table 2 handshake feedback ACE.
inline constexpr u8 AccEcnFeedbackForIpEcn(u8 ip_ecn)
{
    switch (ip_ecn & 0x03u)
    {
    case kIpEcnNotEct:
        return kAceFeedbackNotEct; // 010
    case kIpEcnEct1:
        return kAceFeedbackEct1; // 011
    case kIpEcnEct0:
        return kAceFeedbackEct0; // 100
    case kIpEcnCe:
        return kAceFeedbackCe; // 110
    default:
        return kAceFeedbackNotEct;
    }
}

/// True iff `ace3` is one of the four valid RFC 9768 §3.1.2 Table 2 feedback
/// encodings (`010`, `011`, `100`, `110`).
inline constexpr bool AccEcnIsValidHandshakeFeedback(u8 ace3)
{
    const u8 a = ace3 & 0x07u;
    return a == kAceFeedbackNotEct || a == kAceFeedbackEct1 || a == kAceFeedbackEct0 || a == kAceFeedbackCe;
}

/// Classify a passive-open SYN's 3-bit ACE into the negotiated ECN mode.
inline constexpr AccEcnMode AccEcnServerModeForSyn(u8 syn_ace)
{
    const u8 a = syn_ace & 0x07u;
    if (a == kAceSynRequest)
        return AccEcnMode::Accurate;
    if (a == kAceClassicSyn)
        return AccEcnMode::Classic;
    return AccEcnMode::Off;
}

/// RFC 9768 §3.1.2 Table 2 passive-open SYN-ACK ACE computation:
///   - SYN `(1,1,1)` -> AccECN feedback (`010` Not-ECT, `011` ECT(1), `100` ECT(0), `110` CE)
///   - SYN `(0,1,1)` -> Classic RFC 3168 ECN (`001`)
///   - All other SYN ACE values -> `000` (Off)
inline constexpr u8 AccEcnSynAckAce(u8 syn_ace, u8 ip_ecn)
{
    const u8 a = syn_ace & 0x07u;
    if (a == kAceSynRequest)
        return AccEcnFeedbackForIpEcn(ip_ecn);
    if (a == kAceClassicSyn)
        return kAceClassicSynAck;
    return kAceNoEcn;
}

/// Update receiver-side counters on an accepted inbound packet (RFC 9768 §3.2.2.1 & §3.2.3.2).
///
/// - On `ip_ecn == CE` (3): increments `r_cep` (except on pure SYN/SYN-ACK where CE is
///   reported via Table 2 handshake feedback).
/// - For `payload_len > 0` (or pure-SYN when `is_syn` is true): adds counted bytes mod 2^24
///   to `r_e0b`, `r_e1b`, or `r_ceb` according to `ip_ecn` and marks `option_pending`.
inline constexpr void AccEcnOnRxPacket(AccEcnState& st, u8 ip_ecn, u32 payload_len, bool is_syn = false)
{
    if (st.mode != AccEcnMode::Accurate)
        return;

    const u8 ecn = ip_ecn & 0x03u;
    if (!is_syn && ecn == kIpEcnCe)
    {
        // Keep r_cep well-defined even at u32::MAX without unsigned overflow UB.
        st.r_cep = (st.r_cep == 0xFFFFFFFFu) ? 0u : (st.r_cep + 1u);
        st.option_pending = true;
    }

    const u32 counted = (payload_len > 0u) ? payload_len : (is_syn ? 1u : 0u);
    if (counted == 0u)
        return;

    const u32 add24 = counted & kAccEcnByteMask;
    switch (ecn)
    {
    case kIpEcnEct0:
        st.r_e0b = (st.r_e0b + add24) & kAccEcnByteMask;
        st.option_pending = true;
        st.emit_order1 = false;
        break;
    case kIpEcnEct1:
        st.r_e1b = (st.r_e1b + add24) & kAccEcnByteMask;
        st.option_pending = true;
        st.emit_order1 = true;
        break;
    case kIpEcnCe:
        st.r_ceb = (st.r_ceb + add24) & kAccEcnByteMask;
        st.option_pending = true;
        break;
    default:
        break;
    }
}

/// Prepare client state when sending an active-open AccECN SYN.
inline constexpr void AccEcnInitClientSyn(AccEcnState& st)
{
    AccEcnReset(st);
    st.handshake = AccEcnHandshake::SynSent;
}

/// Initialize server state upon receiving a SYN in LISTEN state.
inline constexpr void AccEcnInitServerOnSyn(AccEcnState& st, u8 syn_ace, u8 syn_ip_ecn)
{
    AccEcnReset(st);
    const AccEcnMode m = AccEcnServerModeForSyn(syn_ace);
    st.mode = m;
    st.synack_ace = AccEcnSynAckAce(syn_ace, syn_ip_ecn);
    if (m == AccEcnMode::Accurate)
    {
        st.handshake = AccEcnHandshake::SynRcvd;
        st.syn_ce_seen = ((syn_ip_ecn & 0x03u) == kIpEcnCe);
        st.option_pending = true;
        AccEcnOnRxPacket(st, syn_ip_ecn, 0u, /*is_syn=*/true);
    }
    else if (m == AccEcnMode::Classic)
    {
        st.handshake = AccEcnHandshake::SynRcvd;
    }
}

/// Seed sender-side mirrored byte counters from a peer's handshake AccECN option.
inline constexpr void AccEcnSeedMirroredOption(AccEcnState& st, const AccEcnOption& opt)
{
    if (opt.has_e0b)
        st.s_e0b = opt.e0b & kAccEcnByteMask;
    if (opt.has_ceb)
        st.s_ceb = opt.ceb & kAccEcnByteMask;
    if (opt.has_e1b)
        st.s_e1b = opt.e1b & kAccEcnByteMask;
}

/// Complete active-open client negotiation on receipt of SYN-ACK (RFC 9768 §3.1.2 Table 2).
///
/// Maps Table 2 SYN-ACK ACE (`010`/`011`/`100`/`110`) to `Accurate` mode (and prepares the
/// client's 3WHS final ACK feedback ACE for `synack_ip_ecn`), `001` to `Classic` RFC 3168
/// fallback, and `000` / reserved (`101`, `111`) to `Off`.
inline constexpr AccEcnMode AccEcnCompleteClientHandshake(AccEcnState& st, u8 synack_ace, u8 synack_ip_ecn)
{
    const u8 ace = synack_ace & 0x07u;
    if (AccEcnIsValidHandshakeFeedback(ace))
    {
        st.mode = AccEcnMode::Accurate;
        st.handshake = AccEcnHandshake::ClientAckPending;
        st.synack_ace = ace;
        st.syn_ce_seen = (ace == kAceFeedbackCe);
        st.final_ack_ace = AccEcnFeedbackForIpEcn(synack_ip_ecn);
        st.synack_ce_seen = ((synack_ip_ecn & 0x03u) == kIpEcnCe);
        st.option_pending = true;
        AccEcnOnRxPacket(st, synack_ip_ecn, 0u, /*is_syn=*/true);
    }
    else if (ace == kAceClassicSynAck)
    {
        st.mode = AccEcnMode::Classic;
        st.handshake = AccEcnHandshake::Established;
        st.synack_ace = ace;
        st.option_pending = false;
    }
    else
    {
        st.mode = AccEcnMode::Off;
        st.handshake = AccEcnHandshake::Established;
        st.synack_ace = ace;
        st.option_pending = false;
    }
    return st.mode;
}

/// Complete passive-open server negotiation on receipt of the client's 3WHS final ACK.
/// Returns true if ECN (Accurate or Classic) remains active; returns false if a middlebox
/// bleached the AccECN handshake ACK (falling back to `Off` per RFC 9768 §3.1.3).
inline constexpr bool AccEcnCompleteServerHandshake(AccEcnState& st, u8 ack_ace, bool has_opt, const AccEcnOption& opt)
{
    if (st.mode != AccEcnMode::Accurate)
    {
        st.handshake = AccEcnHandshake::Established;
        return st.mode == AccEcnMode::Classic;
    }

    const u8 ace = ack_ace & 0x07u;
    if (AccEcnIsValidHandshakeFeedback(ace))
    {
        st.handshake = AccEcnHandshake::Established;
        st.final_ack_ace = ace;
        st.synack_ce_seen = (ace == kAceFeedbackCe);
        if (has_opt)
            AccEcnSeedMirroredOption(st, opt);
        return true;
    }

    // Bleached or invalid 3WHS ACK ACE: disable AccECN cleanly.
    st.mode = AccEcnMode::Off;
    st.handshake = AccEcnHandshake::Established;
    st.option_pending = false;
    return false;
}

/// Wrap-safe 24-bit modular delta `(newer - older) & 0xFFFFFF` without unsigned underflow.
inline constexpr u32 AccEcnDelta24(u32 newer, u32 older)
{
    return ((newer & kAccEcnByteMask) + kAccEcnByteMod - (older & kAccEcnByteMask)) & kAccEcnByteMask;
}

/// Wrap-safe 3-bit modular delta `(ace - (s_cep & 7)) & 7` without unsigned underflow.
inline constexpr u32 AccEcnDelta3(u8 ace3, u32 s_cep)
{
    return (u32(ace3 & 0x07u) + 8u - (s_cep & 0x07u)) & 0x07u;
}

/// Process an inbound established-state ACK's 3-bit ACE field and optional AccECN Option
/// (RFC 9768 §3.2.2.5.1).
///
/// Prefers the 24-bit option CE byte delta when `has_opt && opt.has_ceb` is present (catching
/// exact multiples-of-8 ACE wraps and rejecting stale/reordered options); otherwise falls back
/// to the 3-bit ACE delta `(ace3 - (s_cep & 7)) & 7` with wrap tracking.
///
/// Returns true iff `delta_cep > 0` (caller should trigger at-most-once-per-window congestion
/// reaction via `EcnOnEce`).
inline constexpr bool AccEcnOnRxAck(AccEcnState& st, u8 ace3, bool has_opt, const AccEcnOption& opt,
                                    u32 newly_acked_packets)
{
    if (st.mode != AccEcnMode::Accurate)
        return false;

    st.last_delta_cep = 0u;
    st.last_delta_ceb = 0u;
    st.last_wrap_possible = (newly_acked_packets >= 8u);

    const u32 d_ace = AccEcnDelta3(ace3, st.s_cep);

    // Mirror forward-progressing ECT(0)/ECT(1) byte counters when present.
    if (has_opt)
    {
        if (opt.has_e0b)
        {
            const u32 d_e0b = AccEcnDelta24(opt.e0b, st.s_e0b);
            if (d_e0b < kAccEcnHalfRange)
                st.s_e0b = opt.e0b & kAccEcnByteMask;
        }
        if (opt.has_e1b)
        {
            const u32 d_e1b = AccEcnDelta24(opt.e1b, st.s_e1b);
            if (d_e1b < kAccEcnHalfRange)
                st.s_e1b = opt.e1b & kAccEcnByteMask;
        }
    }

    // Prefer the 24-bit CE byte counter from the AccECN Option when available.
    if (has_opt && opt.has_ceb)
    {
        const u32 d_ceb = AccEcnDelta24(opt.ceb, st.s_ceb);
        if (d_ceb >= kAccEcnHalfRange)
        {
            // Counter went backwards (reordered or stale option) — ignore.
            return false;
        }
        st.s_ceb = opt.ceb & kAccEcnByteMask;
        st.last_delta_ceb = d_ceb;
        if (d_ceb > 0u)
        {
            u32 d_cep = d_ace;
            if (d_cep == 0u)
            {
                // 3-bit ACE wrapped an exact multiple of 8 times.
                const u32 wraps = (newly_acked_packets >= 8u) ? (newly_acked_packets / 8u) : 1u;
                d_cep = wraps * 8u;
            }
            st.s_cep = (st.s_cep <= 0xFFFFFFFFu - d_cep) ? (st.s_cep + d_cep) : (d_cep - (0xFFFFFFFFu - st.s_cep) - 1u);
            st.last_delta_cep = d_cep;
            return true;
        }
        // d_ceb == 0: no CE payload bytes arrived. Keep s_cep synced to peer's r_cep
        // (e.g., if a pure ACK was CE-marked) without falsely triggering data reduction.
        if (d_ace > 0u)
        {
            st.s_cep = (st.s_cep <= 0xFFFFFFFFu - d_ace) ? (st.s_cep + d_ace) : (d_ace - (0xFFFFFFFFu - st.s_cep) - 1u);
        }
        return false;
    }

    // No 24-bit CE byte option available: use 3-bit ACE delta.
    if (d_ace > 0u)
    {
        st.s_cep = (st.s_cep <= 0xFFFFFFFFu - d_ace) ? (st.s_cep + d_ace) : (d_ace - (0xFFFFFFFFu - st.s_cep) - 1u);
        st.last_delta_cep = d_ace;
        return true;
    }
    return false;
}

/// Emit an 11-byte AccECN TCP Option (Kind 172 Order 0 or Kind 174 Order 1, Length 11,
/// three 24-bit big-endian counters) into `out` if `cap >= 11`. Returns bytes written
/// (11 on success, 0 if buffer is null or too small).
inline u32 AccEcnBuildOption(const AccEcnState& st, bool order1, u8* out, u32 cap)
{
    if (out == nullptr || cap < kAccEcnOptionFullLen)
        return 0u;

    const u32 f0 = order1 ? (st.r_e1b & kAccEcnByteMask) : (st.r_e0b & kAccEcnByteMask);
    const u32 f1 = st.r_ceb & kAccEcnByteMask;
    const u32 f2 = order1 ? (st.r_e0b & kAccEcnByteMask) : (st.r_e1b & kAccEcnByteMask);

    out[0] = order1 ? kOptAccEcn1 : kOptAccEcn0;
    out[1] = u8(kAccEcnOptionFullLen);
    out[2] = u8((f0 >> 16) & 0xFFu);
    out[3] = u8((f0 >> 8) & 0xFFu);
    out[4] = u8(f0 & 0xFFu);
    out[5] = u8((f1 >> 16) & 0xFFu);
    out[6] = u8((f1 >> 8) & 0xFFu);
    out[7] = u8(f1 & 0xFFu);
    out[8] = u8((f2 >> 16) & 0xFFu);
    out[9] = u8((f2 >> 8) & 0xFFu);
    out[10] = u8(f2 & 0xFFu);
    return kAccEcnOptionFullLen;
}

/// Hostile-input-safe bounded parser for an AccECN TCP Option (Kind 172 or 174,
/// valid lengths 2, 5, 8, 11 per RFC 9768 §3.2.3) inside a raw TCP option stream.
/// Stops cleanly on EOL (0), length < 2, length overrun, or `kAccEcnOptGuard` iterations.
inline bool AccEcnParseOption(const u8* opts, u32 opts_len, AccEcnOption& out)
{
    out = AccEcnOption{};
    if (opts == nullptr || opts_len == 0u)
        return false;

    auto read_be24 = [](const u8* p) -> u32 { return (u32(p[0]) << 16) | (u32(p[1]) << 8) | u32(p[2]); };

    bool found = false;
    u32 i = 0u;
    u32 visited = 0u;
    while (i < opts_len && visited < kAccEcnOptGuard)
    {
        const u8 kind = opts[i];
        if (kind == 0u) // EOL
            break;
        if (kind == 1u) // NOP
        {
            ++i;
            ++visited;
            continue;
        }
        if (i + 1u >= opts_len)
            break;
        const u8 len = opts[i + 1u];
        if (len < 2u || u32(len) > opts_len - i)
            break;

        if ((kind == kOptAccEcn0 || kind == kOptAccEcn1) &&
            (len == kAccEcnOptionEmptyLen || len == kAccEcnOptionOneLen || len == kAccEcnOptionTwoLen ||
             len == kAccEcnOptionFullLen))
        {
            const bool order1 = (kind == kOptAccEcn1);
            out = AccEcnOption{};
            out.order1 = order1;
            if (len >= kAccEcnOptionOneLen)
            {
                const u32 f0 = read_be24(opts + i + 2u);
                if (order1)
                {
                    out.has_e1b = true;
                    out.e1b = f0;
                }
                else
                {
                    out.has_e0b = true;
                    out.e0b = f0;
                }
            }
            if (len >= kAccEcnOptionTwoLen)
            {
                out.has_ceb = true;
                out.ceb = read_be24(opts + i + 5u);
            }
            if (len == kAccEcnOptionFullLen)
            {
                const u32 f2 = read_be24(opts + i + 8u);
                if (order1)
                {
                    out.has_e0b = true;
                    out.e0b = f2;
                }
                else
                {
                    out.has_e1b = true;
                    out.e1b = f2;
                }
            }
            found = true;
        }

        i += u32(len);
        ++visited;
    }
    return found;
}

} // namespace duetos::net::tcp
