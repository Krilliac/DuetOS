#include "net/doq.h"

#include "crypto/wipe.h"

namespace duetos::net::doq
{

namespace
{

inline void CopyBytes(u8* dst, const u8* src, usize n)
{
    for (usize i = 0; i < n; ++i)
        dst[i] = src[i];
}

inline bool CidEquals(const quic::QuicConnectionId& a, const quic::QuicConnectionId& b)
{
    if (a.len != b.len)
        return false;
    for (u8 i = 0; i < a.len; ++i)
    {
        if (a.bytes[i] != b.bytes[i])
            return false;
    }
    return true;
}

inline bool StrContains(const char* haystack, const char* needle)
{
    if (haystack == nullptr || needle == nullptr)
        return false;
    usize nlen = 0;
    while (needle[nlen] != '\0')
        ++nlen;
    if (nlen == 0)
        return true;
    for (usize i = 0; haystack[i] != '\0'; ++i)
    {
        usize j = 0;
        while (j < nlen && haystack[i + j] != '\0' && haystack[i + j] == needle[j])
            ++j;
        if (j == nlen)
            return true;
    }
    return false;
}

inline u8 AsciiLower(u8 c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<u8>(c + ('a' - 'A')) : c;
}

inline u16 LoadBe16Local(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | p[1]);
}

// RFC 7858 §3.3 / RFC 9250 §4.3: validate OPCODE == 0, TC == 0, QDCOUNT == 1, and
// case-insensitive Question (QNAME, QTYPE, QCLASS=IN) match against the sent wire query.
bool ValidateDnsResponseMatchesQuery(const u8* query, usize query_len, const u8* resp, usize resp_len)
{
    if (query == nullptr || resp == nullptr || query_len < 17u || resp_len < 17u)
        return false;
    const u16 flags = LoadBe16Local(resp + 2u);
    const u16 opcode = static_cast<u16>((flags >> 11) & 0x0Fu);
    const bool tc = (flags & 0x0200u) != 0u;
    const u16 qdcount = LoadBe16Local(resp + 4u);
    if (opcode != 0u || tc || qdcount != 1u)
        return false;

    const usize q_name_end = query_len - 4u;
    usize q_pos = 12u;
    usize r_pos = 12u;
    usize r_after_name = 0u;
    bool jumped = false;
    u32 jumps = 0u;

    for (;;)
    {
        if (r_pos >= resp_len)
            return false;
        const u8 rlen = resp[r_pos];
        if ((rlen & 0xC0u) == 0xC0u)
        {
            if (r_pos + 1u >= resp_len || ++jumps > 16u)
                return false;
            const usize ptr = (static_cast<usize>(rlen & 0x3Fu) << 8) | resp[r_pos + 1u];
            // RFC 1035 §4.1.4: compression pointers MUST strictly point backward (prior occurrence).
            if (ptr >= r_pos || ptr < 12u)
                return false;
            if (!jumped)
            {
                r_after_name = r_pos + 2u;
                jumped = true;
            }
            r_pos = ptr;
            continue;
        }
        if ((rlen & 0xC0u) != 0u)
            return false;
        if (q_pos >= q_name_end)
            return false;
        const u8 qlen = query[q_pos];
        if (rlen != qlen)
            return false;
        if (rlen == 0u)
        {
            if (q_pos + 1u != q_name_end)
                return false;
            if (!jumped)
                r_after_name = r_pos + 1u;
            break;
        }
        if (rlen > 63u || r_pos + 1u + rlen > resp_len || q_pos + 1u + qlen > q_name_end)
            return false;
        for (u8 i = 0; i < rlen; ++i)
        {
            if (AsciiLower(resp[r_pos + 1u + i]) != AsciiLower(query[q_pos + 1u + i]))
                return false;
        }
        r_pos += 1u + rlen;
        q_pos += 1u + qlen;
    }

    if (r_after_name + 4u > resp_len)
        return false;
    for (usize i = 0; i < 4u; ++i)
    {
        if (resp[r_after_name + i] != query[q_name_end + i])
            return false;
    }
    return true;
}

inline bool PnWindowAccept(DoqPnWindow* w, u64 pn)
{
    if (!w->has_largest)
    {
        w->has_largest = true;
        w->largest = pn;
        w->mask = 1ULL;
        return true;
    }
    if (pn > w->largest)
    {
        const u64 shift = pn - w->largest;
        w->mask = (shift >= 64ULL) ? 1ULL : ((w->mask << shift) | 1ULL);
        w->largest = pn;
        return true;
    }
    const u64 diff = w->largest - pn;
    if (diff >= 64ULL)
        return false; // outside replay window
    if ((w->mask & (1ULL << diff)) != 0ULL)
        return false; // duplicate packet number replay
    w->mask |= (1ULL << diff);
    return true;
}

inline u64 PnWindowFirstAckRange(const DoqPnWindow& w)
{
    if (!w.has_largest)
        return 0u;
    u64 range = 0u;
    while (range < 63u && range < w.largest && ((w.mask >> (range + 1u)) & 1ULL) != 0ULL)
        ++range;
    return range;
}

template <usize Cap>
bool ReasmInsert(DoqStreamReasm<Cap>* r, u64 offset, const u8* bytes, usize len, bool fin, bool allow_fin)
{
    if (fin && !allow_fin)
        return false;
    if (len > 0 && bytes == nullptr)
        return false;
    // Clip any prefix already compacted past base_offset (used by sliding post-handshake CRYPTO).
    if (offset < r->base_offset)
    {
        const u64 below = r->base_offset - offset;
        if (below >= len)
            return true;
        const usize skip = static_cast<usize>(below);
        offset += below;
        bytes += skip;
        len -= skip;
    }
    const u64 rel = offset - r->base_offset;
    if (rel > Cap || len > Cap - static_cast<usize>(rel))
        return false;

    const usize off = static_cast<usize>(rel);
    const usize end = off + len;
    if (r->fin_seen)
    {
        if (end > r->fin_offset)
            return false; // data past previously established FIN
        if (fin && end != r->fin_offset)
            return false; // conflicting FIN offset
    }
    if (fin && !r->fin_seen)
    {
        if (end < r->high_water)
            return false; // FIN earlier than already received bytes
        r->fin_seen = true;
        r->fin_offset = end;
    }

    for (usize i = 0; i < len; ++i)
    {
        const usize pos = off + i;
        const u8 bit = static_cast<u8>(1u << (pos & 7u));
        if ((r->seen[pos >> 3] & bit) != 0u)
        {
            if (r->data[pos] != bytes[i])
                return false; // conflicting overlap
        }
        else
        {
            r->data[pos] = bytes[i];
            r->seen[pos >> 3] = static_cast<u8>(r->seen[pos >> 3] | bit);
        }
    }
    if (end > r->high_water)
        r->high_water = end;
    return true;
}

template <usize Cap> usize ReasmContiguousEnd(const DoqStreamReasm<Cap>& r)
{
    usize pos = r.delivered;
    while (pos < Cap)
    {
        const u8 bit = static_cast<u8>(1u << (pos & 7u));
        if ((r.seen[pos >> 3] & bit) == 0u)
            break;
        ++pos;
    }
    return pos;
}

template <usize Cap> void ReasmConsumePrefix(DoqStreamReasm<Cap>* r, usize count)
{
    if (count == 0u || count > Cap)
        return;
    const usize keep = (r->high_water > count) ? (r->high_water - count) : 0u;
    for (usize i = 0; i < keep; ++i)
    {
        const usize src = count + i;
        const u8 sbit = static_cast<u8>(1u << (src & 7u));
        const bool present = (r->seen[src >> 3] & sbit) != 0u;
        r->data[i] = present ? r->data[src] : 0u;
        const u8 dbit = static_cast<u8>(1u << (i & 7u));
        if (present)
            r->seen[i >> 3] = static_cast<u8>(r->seen[i >> 3] | dbit);
        else
            r->seen[i >> 3] = static_cast<u8>(r->seen[i >> 3] & ~dbit);
    }
    for (usize i = keep; i < Cap; ++i)
    {
        r->data[i] = 0u;
        r->seen[i >> 3] = static_cast<u8>(r->seen[i >> 3] & ~static_cast<u8>(1u << (i & 7u)));
    }
    r->base_offset += count;
    r->delivered = (r->delivered > count) ? (r->delivered - count) : 0u;
    r->high_water = keep;
}

DoqStatus ClassifyTlsFailure(const tls::Tls13Client& t)
{
    if (t.err != nullptr)
    {
        if (StrContains(t.err, "ALPN"))
            return DoqStatus::AlpnMismatch;
        if (StrContains(t.err, "post-handshake") || StrContains(t.err, "CertificateRequest"))
            return DoqStatus::TlsHandshakeError;
        if (StrContains(t.err, "certificate") || StrContains(t.err, "Certificate") || StrContains(t.err, "leaf"))
            return DoqStatus::CertVerifyError;
    }
    return DoqStatus::TlsHandshakeError;
}

bool SendInitialFlight(DoqSession* s, const quic::QuicConnectionId& dcid, const quic::QuicConnectionId& scid,
                       u64* tx_pn, u64 crypto_offset, const u8* crypto_data, usize crypto_len, bool have_ack,
                       u64 ack_largest, u64 ack_first_range, const DoqDatagramTransport* transport)
{
    if (*tx_pn >= quic::kQuicMaxVarInt)
        return false;

    usize pt_len = 0;
    if (have_ack)
    {
        quic::QuicFrame ack{};
        ack.type = quic::kQuicFrameAck;
        ack.largest_acked = ack_largest;
        ack.ack_delay = 0;
        ack.first_ack_range = ack_first_range;
        ack.ack_range_count = 0;
        usize w = 0;
        if (!quic::QuicEncodeFrame(ack, s->pkt_plain + pt_len, sizeof(s->pkt_plain) - pt_len, &w))
            return false;
        pt_len += w;
    }

    quic::QuicFrame cf{};
    cf.type = quic::kQuicFrameCrypto;
    cf.offset = crypto_offset;
    cf.data = crypto_data;
    cf.data_len = crypto_len;
    usize cw = 0;
    if (!quic::QuicEncodeFrame(cf, s->pkt_plain + pt_len, sizeof(s->pkt_plain) - pt_len, &cw))
        return false;
    pt_len += cw;

    // RFC 9000 sec 14.1: Client Initial datagrams MUST be padded to >= 1200 bytes.
    // Header overhead: 1 (first) + 4 (ver) + 1 (dcid len) + dcid.len + 1 (scid len) +
    // scid.len + 1 (token len = 0) + 2 (payload_len 2-byte varint) + pn_len(2) + tag(16).
    constexpr u8 kPnLen = 2u;
    const usize fixed_overhead = 10u + dcid.len + scid.len + kPnLen + quic::kQuicAeadTagLen;
    if (fixed_overhead + pt_len < kDoqMinInitialDatagramBytes)
    {
        const usize pad = kDoqMinInitialDatagramBytes - (fixed_overhead + pt_len);
        if (pad > sizeof(s->pkt_plain) - pt_len)
            return false;
        for (usize i = 0; i < pad; ++i)
            s->pkt_plain[pt_len + i] = 0u;
        pt_len += pad;
    }

    quic::QuicLongHeader hdr{};
    hdr.type = quic::QuicPacketType::Initial;
    hdr.version = quic::kQuicVersion1;
    hdr.dcid = dcid;
    hdr.scid = scid;
    hdr.token_len = 0;

    usize pkt_len = 0;
    if (!quic::QuicProtectInitialPacket(s->initial_secrets.client, hdr, *tx_pn, kPnLen, s->pkt_plain, pt_len,
                                        s->tx_dgram, sizeof(s->tx_dgram), &pkt_len))
        return false;
    if (pkt_len < kDoqMinInitialDatagramBytes)
        return false;
    ++(*tx_pn);
    return transport->send(transport->ctx, s->tx_dgram, static_cast<u32>(pkt_len)) == static_cast<i64>(pkt_len);
}

bool SendHandshakeFlight(DoqSession* s, const quic::QuicConnectionId& dcid, const quic::QuicConnectionId& scid,
                         u64* tx_pn, const u8* crypto_data, usize crypto_len, bool have_ack, u64 ack_largest,
                         u64 ack_first_range, bool probe_ping, bool* init_keys_discarded,
                         const DoqDatagramTransport* transport)
{
    if (*tx_pn >= quic::kQuicMaxVarInt)
        return false;

    usize pt_len = 0;
    if (have_ack)
    {
        quic::QuicFrame ack{};
        ack.type = quic::kQuicFrameAck;
        ack.largest_acked = ack_largest;
        ack.ack_delay = 0;
        ack.first_ack_range = ack_first_range;
        ack.ack_range_count = 0;
        usize w = 0;
        if (!quic::QuicEncodeFrame(ack, s->pkt_plain + pt_len, sizeof(s->pkt_plain) - pt_len, &w))
            return false;
        pt_len += w;
    }
    if (crypto_len > 0)
    {
        quic::QuicFrame cf{};
        cf.type = quic::kQuicFrameCrypto;
        cf.offset = 0;
        cf.data = crypto_data;
        cf.data_len = crypto_len;
        usize w = 0;
        if (!quic::QuicEncodeFrame(cf, s->pkt_plain + pt_len, sizeof(s->pkt_plain) - pt_len, &w))
            return false;
        pt_len += w;
    }
    if (probe_ping || pt_len == 0u)
    {
        // RFC 9000 §8.1 / RFC 9002 §6.2.4: ensure timeout PTO probes are always ack-eliciting.
        quic::QuicFrame ping{};
        ping.type = quic::kQuicFramePing;
        usize w = 0;
        if (!quic::QuicEncodeFrame(ping, s->pkt_plain + pt_len, sizeof(s->pkt_plain) - pt_len, &w))
            return false;
        pt_len += w;
    }
    // Ensure pn_len(2) + pt_len >= 4 for header protection sample.
    constexpr u8 kPnLen = 2u;
    while (pt_len < 2u)
        s->pkt_plain[pt_len++] = 0u;

    quic::QuicLongHeader hdr{};
    hdr.type = quic::QuicPacketType::Handshake;
    hdr.version = quic::kQuicVersion1;
    hdr.dcid = dcid;
    hdr.scid = scid;

    usize pkt_len = 0;
    if (!quic::QuicProtectHandshakePacket(s->hs_write, hdr, *tx_pn, kPnLen, s->pkt_plain, pt_len, s->tx_dgram,
                                          sizeof(s->tx_dgram), &pkt_len))
        return false;
    ++(*tx_pn);
    const bool sent =
        (transport->send(transport->ctx, s->tx_dgram, static_cast<u32>(pkt_len)) == static_cast<i64>(pkt_len));
    // RFC 9001 §4.9.1: a client MUST discard Initial keys when it first sends a Handshake packet.
    if (sent && init_keys_discarded != nullptr && !(*init_keys_discarded))
    {
        quic::QuicWipeInitialSecrets(&s->initial_secrets);
        *init_keys_discarded = true;
    }
    return sent;
}

bool Send1RttStream0(DoqSession* s, const quic::QuicConnectionId& dcid, u64* tx_pn, const u8* stream_data,
                     usize stream_len, const DoqDatagramTransport* transport)
{
    if (*tx_pn >= quic::kQuicMaxVarInt)
        return false;

    quic::QuicFrame sf{};
    sf.type = quic::kQuicFrameStreamBase;
    sf.stream_id = 0u; // RFC 9250 sec 4.2: client-initiated bidirectional stream 0
    sf.offset = 0u;
    sf.data = stream_data;
    sf.data_len = stream_len;
    sf.stream_has_offset = false;
    sf.stream_has_length = true;
    sf.stream_fin = true;

    usize pt_len = 0;
    if (!quic::QuicEncodeFrame(sf, s->pkt_plain, sizeof(s->pkt_plain), &pt_len))
        return false;
    constexpr u8 kPnLen = 2u;
    // RFC 9250 §5.4 / RFC 8467: pad DoQ query plaintext with QUIC PADDING (0x00) to a
    // 128-byte block multiple, bounded by packet/MTU capacity (also satisfies HP sample floor).
    const usize overhead = 1u + dcid.len + kPnLen + quic::kQuicAeadTagLen;
    const usize max_dgram_pt = (sizeof(s->tx_dgram) > overhead) ? (sizeof(s->tx_dgram) - overhead) : 0u;
    const usize max_pt = (max_dgram_pt < sizeof(s->pkt_plain)) ? max_dgram_pt : sizeof(s->pkt_plain);
    if (pt_len > max_pt)
        return false;
    const usize rem = pt_len % kDoqQueryPaddingBlock;
    usize padded_len = (rem == 0u) ? pt_len : (pt_len + (kDoqQueryPaddingBlock - rem));
    if (padded_len > max_pt)
        padded_len = max_pt;
    while (pt_len < padded_len)
        s->pkt_plain[pt_len++] = 0u;
    while (pt_len < 2u)
        s->pkt_plain[pt_len++] = 0u;

    quic::QuicShortHeader hdr{};
    hdr.dcid = dcid;
    hdr.spin_bit = false;
    hdr.key_phase = false;

    usize pkt_len = 0;
    if (!quic::QuicProtectShortPacket(s->app_write, hdr, *tx_pn, kPnLen, s->pkt_plain, pt_len, s->tx_dgram,
                                      sizeof(s->tx_dgram), &pkt_len))
        return false;
    ++(*tx_pn);
    return transport->send(transport->ctx, s->tx_dgram, static_cast<u32>(pkt_len)) == static_cast<i64>(pkt_len);
}

void SendBestEffortPathResponse(DoqSession* s, const quic::QuicConnectionId& dcid, u64* tx_pn, const u8 path_data[8],
                                const DoqDatagramTransport* transport)
{
    if (*tx_pn >= quic::kQuicMaxVarInt)
        return;
    quic::QuicFrame pr{};
    pr.type = quic::kQuicFramePathResponse;
    CopyBytes(pr.path_data, path_data, 8u);
    usize pt_len = 0;
    if (!quic::QuicEncodeFrame(pr, s->pkt_plain, sizeof(s->pkt_plain), &pt_len))
        return;
    constexpr u8 kPnLen = 2u;
    while (pt_len < 2u)
        s->pkt_plain[pt_len++] = 0u;
    quic::QuicShortHeader hdr{};
    hdr.dcid = dcid;
    hdr.spin_bit = false;
    hdr.key_phase = false;
    usize pkt_len = 0;
    if (!quic::QuicProtectShortPacket(s->app_write, hdr, *tx_pn, kPnLen, s->pkt_plain, pt_len, s->tx_dgram,
                                      sizeof(s->tx_dgram), &pkt_len))
        return;
    ++(*tx_pn);
    (void)transport->send(transport->ctx, s->tx_dgram, static_cast<u32>(pkt_len));
}

void SendBestEffortClose(DoqSession* s, const quic::QuicConnectionId& dcid, u64* tx_pn, u64 app_error,
                         const DoqDatagramTransport* transport)
{
    if (*tx_pn >= quic::kQuicMaxVarInt)
        return;
    quic::QuicFrame cc{};
    cc.type = quic::kQuicFrameConnectionCloseApp;
    cc.is_app_close = true;
    cc.error_code = app_error;
    cc.reason = nullptr;
    cc.reason_len = 0;

    usize pt_len = 0;
    if (!quic::QuicEncodeFrame(cc, s->pkt_plain, sizeof(s->pkt_plain), &pt_len))
        return;
    constexpr u8 kPnLen = 2u;
    while (pt_len < 2u)
        s->pkt_plain[pt_len++] = 0u;

    quic::QuicShortHeader hdr{};
    hdr.dcid = dcid;
    hdr.spin_bit = false;
    hdr.key_phase = false;

    usize pkt_len = 0;
    if (!quic::QuicProtectShortPacket(s->app_write, hdr, *tx_pn, kPnLen, s->pkt_plain, pt_len, s->tx_dgram,
                                      sizeof(s->tx_dgram), &pkt_len))
        return;
    ++(*tx_pn);
    (void)transport->send(transport->ctx, s->tx_dgram, static_cast<u32>(pkt_len));
}

bool ValidatePeerTransportParams(const tls::Tls13Client& tls_client, const quic::QuicConnectionId& orig_dcid,
                                 bool has_peer_scid, const quic::QuicConnectionId& peer_scid, usize query_stream_len)
{
    if (!tls_client.quic_peer_tp_received || tls_client.quic_peer_tp_len == 0u || !has_peer_scid)
        return false;
    quic::QuicTransportParams peer_tp{};
    if (!quic::QuicDecodeTransportParams(tls_client.quic_peer_tp, tls_client.quic_peer_tp_len, &peer_tp))
        return false;
    // RFC 9000 sec 7.3: server MUST echo client's original DCID and its own initial SCID.
    if (!peer_tp.has_original_dcid || !CidEquals(peer_tp.original_dcid, orig_dcid))
        return false;
    if (!peer_tp.has_initial_scid || !CidEquals(peer_tp.initial_scid, peer_scid))
        return false;
    if (peer_tp.has_retry_scid)
        return false; // Retry was not performed
    // RFC 9000 sec 4 / RFC 9250 sec 4.2: peer must permit at least STREAM 0 and our query bytes.
    if (!peer_tp.has_initial_max_streams_bidi || peer_tp.initial_max_streams_bidi < 1u)
        return false;
    if (!peer_tp.has_initial_max_data || peer_tp.initial_max_data < query_stream_len)
        return false;
    if (!peer_tp.has_initial_max_stream_data_bidi_remote ||
        peer_tp.initial_max_stream_data_bidi_remote < query_stream_len)
        return false;
    return true;
}

} // namespace

void DoqSessionWipe(DoqSession* session)
{
    if (session == nullptr)
        return;
    tls::Tls13ClientWipe(&session->tls);
    quic::QuicWipeInitialSecrets(&session->initial_secrets);
    quic::QuicWipePacketKeys(&session->hs_write);
    quic::QuicWipePacketKeys(&session->hs_read);
    quic::QuicWipePacketKeys(&session->app_write);
    quic::QuicWipePacketKeys(&session->app_read);
    crypto::VolatileZero(session, sizeof(DoqSession));
}

bool DoqEncodeStreamMessage(const u8* dns_wire, usize dns_len, u8* out, usize cap, usize* out_len)
{
    if (dns_wire == nullptr || out == nullptr || out_len == nullptr)
        return false;
    if (dns_len < 12u || dns_len > doh::kDohMaxDnsMessageBytes || dns_len > 0xFFFFu)
        return false;
    if (cap < 2u + dns_len)
        return false;
    out[0] = static_cast<u8>((dns_len >> 8) & 0xFFu);
    out[1] = static_cast<u8>(dns_len & 0xFFu);
    CopyBytes(out + 2u, dns_wire, dns_len);
    *out_len = 2u + dns_len;
    return true;
}

bool DoqDecodeStreamMessage(const u8* stream_buf, usize stream_len, const u8** out_dns, usize* out_dns_len)
{
    if (stream_buf == nullptr || out_dns == nullptr || out_dns_len == nullptr)
        return false;
    if (stream_len < 2u + 12u)
        return false;
    const usize msg_len = (static_cast<usize>(stream_buf[0]) << 8) | static_cast<usize>(stream_buf[1]);
    if (msg_len < 12u || msg_len > doh::kDohMaxDnsMessageBytes)
        return false;
    if (2u + msg_len != stream_len)
        return false;
    *out_dns = stream_buf + 2u;
    *out_dns_len = msg_len;
    return true;
}

DoqStatus DoqResolve(DoqSession* session, const DoqConfig& cfg, const char* hostname, doh::DohRecordType qtype,
                     const DoqDatagramTransport* transport, doh::DohDnsResponse* out)
{
    if (session == nullptr)
        return DoqStatus::InvalidArgument;

    // Install SessionGuard immediately so the "unconditionally wiped on return"
    // contract holds across every validation and protocol error path.
    struct SessionGuard
    {
        DoqSession* s;
        ~SessionGuard() { DoqSessionWipe(s); }
    } session_guard{session};
    DoqSessionWipe(session);

    if (hostname == nullptr || transport == nullptr || transport->send == nullptr || transport->recv == nullptr ||
        out == nullptr || !DoqIsValidSniHost(cfg.sni_host))
        return DoqStatus::InvalidArgument;
    if (cfg.cert_verify == nullptr)
        return DoqStatus::CertVerifyError; // fail closed when no X.509 verifier is provided

    *out = doh::DohDnsResponse{};

    // 1. Build RFC 9250 DNS query (txid MUST be 0 per RFC 9250 sec 4.2.1) + 2-byte length prefix.
    usize query_stream_len = 0;
    {
        u8 dns_query[doh::kDohMaxQueryBytes] = {};
        usize dns_query_len = 0;
        if (!doh::DohBuildDnsQuery(hostname, qtype, /*txid=*/0u, dns_query, sizeof(dns_query), &dns_query_len))
            return DoqStatus::EncodeError;
        if (!DoqEncodeStreamMessage(dns_query, dns_query_len, session->query_stream, sizeof(session->query_stream),
                                    &query_stream_len))
            return DoqStatus::EncodeError;
    }

    // 2. Establish Connection IDs and Initial packet protection keys (RFC 9001 sec 5.2).
    quic::QuicConnectionId orig_dcid{};
    orig_dcid.len = kDoqCidLen;
    CopyBytes(orig_dcid.bytes, cfg.entropy.initial_dcid, kDoqCidLen);

    quic::QuicConnectionId client_scid{};
    client_scid.len = kDoqCidLen;
    CopyBytes(client_scid.bytes, cfg.entropy.client_scid, kDoqCidLen);

    quic::QuicConnectionId peer_scid{};
    bool has_peer_scid = false;

    if (!quic::QuicDeriveInitialSecrets(orig_dcid.bytes, orig_dcid.len, &session->initial_secrets))
        return DoqStatus::QuicProtocolError;

    // 3. Encode client QUIC transport parameters (RFC 9000 sec 18.2).
    u8 local_tp[tls::kTls13MaxQuicTpBytes] = {};
    usize local_tp_len = 0;
    {
        quic::QuicTransportParams tp{};
        tp.has_max_idle_timeout = true;
        tp.max_idle_timeout = 5000u;
        tp.has_max_udp_payload_size = true;
        tp.max_udp_payload_size = 1452u;
        tp.has_initial_max_data = true;
        tp.initial_max_data = 16384u;
        tp.has_initial_max_stream_data_bidi_local = true;
        tp.initial_max_stream_data_bidi_local = kDoqStreamBufCap;
        tp.has_initial_max_stream_data_bidi_remote = true;
        tp.initial_max_stream_data_bidi_remote = 4096u;
        tp.has_initial_max_stream_data_uni = true;
        tp.initial_max_stream_data_uni = 1024u;
        tp.has_initial_max_streams_bidi = true;
        // RFC 9250 §4.3.3: DoQ servers MUST NOT initiate bidirectional streams.
        tp.initial_max_streams_bidi = 0u;
        tp.has_initial_max_streams_uni = true;
        tp.initial_max_streams_uni = 0u;
        tp.disable_active_migration = true;
        tp.has_initial_scid = true;
        tp.initial_scid = client_scid;
        if (!quic::QuicEncodeTransportParams(tp, local_tp, sizeof(local_tp), &local_tp_len) ||
            local_tp_len > tls::kTls13MaxQuicTpBytes)
            return DoqStatus::EncodeError;
    }

    // 4. Start TLS 1.3 handshake in QUIC CRYPTO-frame mode (SNI + ALPN "doq" + transport params).
    u32 ch_len = tls::Tls13ClientStartQuic(
        &session->tls, cfg.entropy.client_random, cfg.entropy.x25519_private, cfg.sni_host, kDoqAlpn, local_tp,
        static_cast<u16>(local_tp_len), cfg.cert_verify, cfg.cert_verify_ctx, session->ch_msg, sizeof(session->ch_msg));
    if (ch_len == 0u)
        return DoqStatus::TlsHandshakeError;

    u64 tx_init_pn = 0;
    u64 tx_hs_pn = 0;
    u64 tx_app_pn = 0;
    u64 client_init_crypto_off = 0;

    DoqPnWindow rx_init_win{};
    DoqPnWindow rx_hs_win{};
    DoqPnWindow rx_app_win{};

    bool init_keys_discarded = false;
    bool hs_keys_ready = false;
    bool hs_read_discarded = false;
    bool app_keys_ready = false;
    bool peer_tp_validated = false;
    u32 client_fin_len = 0;

    // 5. Transmit Client Initial (padded >= 1200 bytes).
    if (!SendInitialFlight(session, orig_dcid, client_scid, &tx_init_pn, client_init_crypto_off, session->ch_msg,
                           ch_len, false, 0, 0, transport))
        return DoqStatus::TransportError;

    const u32 max_dgrams = (cfg.max_datagrams == 0u) ? kDoqDefaultMaxDatagrams : cfg.max_datagrams;
    u32 retries_left = cfg.max_retries;

    for (u32 dgram_iter = 0; dgram_iter < max_dgrams; ++dgram_iter)
    {
        const i64 n = transport->recv(transport->ctx, session->rx_dgram, sizeof(session->rx_dgram));
        if (n < 0)
            return DoqStatus::TransportError;
        if (n == 0)
        {
            if (retries_left == 0u)
                return DoqStatus::Timeout;
            --retries_left;
            if (!hs_keys_ready && !init_keys_discarded)
            {
                const quic::QuicConnectionId& target_dcid = has_peer_scid ? peer_scid : orig_dcid;
                if (!SendInitialFlight(session, target_dcid, client_scid, &tx_init_pn, client_init_crypto_off,
                                       session->ch_msg, ch_len, rx_init_win.has_largest, rx_init_win.largest,
                                       PnWindowFirstAckRange(rx_init_win), transport))
                    return DoqStatus::TransportError;
            }
            else if (hs_keys_ready && !app_keys_ready)
            {
                // RFC 9000 §8.1 / RFC 9002 §6.2.4: emit an ack-eliciting Handshake PTO probe
                // (ACK + PING) so multi-packet server certificate flights do not stall.
                if (!SendHandshakeFlight(session, peer_scid, client_scid, &tx_hs_pn, nullptr, 0u, rx_hs_win.has_largest,
                                         rx_hs_win.largest, PnWindowFirstAckRange(rx_hs_win), /*probe_ping=*/true,
                                         &init_keys_discarded, transport))
                    return DoqStatus::TransportError;
            }
            else if (app_keys_ready)
            {
                if (!hs_read_discarded && client_fin_len > 0u)
                {
                    if (!SendHandshakeFlight(session, peer_scid, client_scid, &tx_hs_pn, session->client_fin_msg,
                                             client_fin_len, rx_hs_win.has_largest, rx_hs_win.largest,
                                             PnWindowFirstAckRange(rx_hs_win), /*probe_ping=*/false,
                                             &init_keys_discarded, transport))
                        return DoqStatus::TransportError;
                }
                if (!Send1RttStream0(session, peer_scid, &tx_app_pn, session->query_stream, query_stream_len,
                                     transport))
                    return DoqStatus::TransportError;
            }
            continue;
        }
        if (static_cast<usize>(n) > sizeof(session->rx_dgram))
            return DoqStatus::TransportError;

        const usize dgram_len = static_cast<usize>(n);
        usize off = 0;
        u32 packets_in_dgram = 0;
        bool need_hs_ack = false;
        bool sent_hs_this_dgram = false;

        while (off < dgram_len)
        {
            if (++packets_in_dgram > kDoqMaxCoalescedPackets)
                return DoqStatus::QuicProtocolError;

            const u8* pkt = session->rx_dgram + off;
            const usize rem = dgram_len - off;
            const bool is_long = ((pkt[0] & 0x80u) != 0u);

            if (is_long)
            {
                quic::QuicLongHeader peek{};
                usize hdr_len = 0;
                if (!quic::QuicParseLongHeader(pkt, rem, &peek, &hdr_len))
                    return DoqStatus::QuicProtocolError;
                if (peek.version != quic::kQuicVersion1)
                    return DoqStatus::QuicProtocolError; // Version Negotiation / unsupported version: fail closed
                if (peek.type != quic::QuicPacketType::Initial && peek.type != quic::QuicPacketType::Handshake)
                    return DoqStatus::QuicProtocolError; // Retry / 0-RTT unsupported: fail closed

                if (peek.payload_length > rem - peek.pn_offset)
                    return DoqStatus::QuicProtocolError;
                const usize pkt_total = peek.pn_offset + static_cast<usize>(peek.payload_length);

                if (!CidEquals(peek.dcid, client_scid))
                {
                    off += pkt_total;
                    continue; // RFC 9000 §12.2: discard stray packet not addressed to our SCID
                }

                if (peek.type == quic::QuicPacketType::Initial)
                {
                    if (init_keys_discarded)
                    {
                        off += pkt_total;
                        continue; // RFC 9001 sec 4.9: ignore late Initial after discarding Initial keys
                    }
                    // RFC 9000 §17.2.2: Server Initial packets MUST carry a zero-length Token field.
                    if (peek.token_len != 0u)
                        return DoqStatus::QuicProtocolError;
                    if (has_peer_scid && !CidEquals(peek.scid, peer_scid))
                    {
                        off += pkt_total;
                        continue;
                    }

                    quic::QuicLongHeader hdr{};
                    u64 pn = 0;
                    usize pt_len = 0;
                    bool proto_violation = false;
                    if (!quic::QuicUnprotectInitialPacket(session->initial_secrets.server, pkt, pkt_total,
                                                          rx_init_win.has_largest ? rx_init_win.largest : 0u, &hdr, &pn,
                                                          session->pkt_plain, sizeof(session->pkt_plain), &pt_len,
                                                          &proto_violation))
                    {
                        if (proto_violation)
                            return DoqStatus::QuicProtocolError; // RFC 9000 §17.2: authenticated nonzero reserved bits
                        off += pkt_total;
                        continue; // RFC 9000 §12.2 / RFC 9001 §5.5: discard undecryptable packet
                    }
                    if (!PnWindowAccept(&rx_init_win, pn))
                    {
                        // RFC 9000 §12.3: silently discard duplicate/replayed packet numbers.
                        off += pkt_total;
                        continue;
                    }
                    if (!has_peer_scid)
                    {
                        peer_scid = hdr.scid;
                        has_peer_scid = true;
                    }

                    // Decode Initial frames (RFC 9000 Table 3: PADDING, PING, ACK, CRYPTO, CONNECTION_CLOSE[0x1c]).
                    if (pt_len == 0u)
                        return DoqStatus::QuicProtocolError;
                    usize foff = 0;
                    bool got_crypto = false;
                    while (foff < pt_len)
                    {
                        quic::QuicFrame fr{};
                        usize fc = 0;
                        if (!quic::QuicDecodeFrame(session->pkt_plain + foff, pt_len - foff, &fr, &fc) || fc == 0u)
                            return DoqStatus::QuicProtocolError;
                        foff += fc;
                        if (fr.type == quic::kQuicFramePadding || fr.type == quic::kQuicFramePing)
                            continue;
                        if (fr.type == quic::kQuicFrameAck || fr.type == quic::kQuicFrameAckEcn)
                        {
                            // RFC 9000 §13.1: ACK for an unsent packet number is a PROTOCOL_VIOLATION.
                            if (tx_init_pn == 0u || fr.largest_acked >= tx_init_pn)
                                return DoqStatus::QuicProtocolError;
                            continue;
                        }
                        if (fr.type == quic::kQuicFrameConnectionCloseTransport)
                            return DoqStatus::ConnectionClosed;
                        if (fr.type == quic::kQuicFrameCrypto)
                        {
                            if (!ReasmInsert(&session->init_crypto, fr.offset, fr.data, fr.data_len, false, false))
                                return DoqStatus::QuicProtocolError;
                            got_crypto = true;
                            continue;
                        }
                        return DoqStatus::QuicProtocolError; // forbidden frame type at Initial level
                    }

                    if (got_crypto && hs_keys_ready)
                    {
                        // RFC 9001 §4.1.3: consistent retransmission of [0..delivered) is fine; extra bytes fail.
                        if (session->init_crypto.high_water > session->init_crypto.delivered)
                            return DoqStatus::QuicProtocolError;
                    }
                    if (got_crypto && !hs_keys_ready)
                    {
                        const usize contig = ReasmContiguousEnd(session->init_crypto);
                        if (contig > session->init_crypto.delivered)
                        {
                            const usize feed_len = contig - session->init_crypto.delivered;
                            u32 out_len = 0;
                            const tls::Tls13Result tres = tls::Tls13ClientFeedQuicCrypto(
                                &session->tls, tls::Tls13QuicLevel::Initial,
                                session->init_crypto.data + session->init_crypto.delivered, static_cast<u32>(feed_len),
                                session->tls_flight, sizeof(session->tls_flight), &out_len);
                            session->init_crypto.delivered = contig;
                            if (tres == tls::Tls13Result::Failed)
                                return ClassifyTlsFailure(session->tls);
                            if (out_len > 0u)
                            {
                                // HelloRetryRequest produced ClientHello2: send at next CRYPTO offset.
                                if (out_len > sizeof(session->ch_msg))
                                    return DoqStatus::TlsHandshakeError;
                                client_init_crypto_off += ch_len;
                                CopyBytes(session->ch_msg, session->tls_flight, out_len);
                                ch_len = out_len;
                                if (!SendInitialFlight(session, peer_scid, client_scid, &tx_init_pn,
                                                       client_init_crypto_off, session->ch_msg, ch_len,
                                                       rx_init_win.has_largest, rx_init_win.largest,
                                                       PnWindowFirstAckRange(rx_init_win), transport))
                                    return DoqStatus::TransportError;
                            }
                            if (!hs_keys_ready && session->tls.state == tls::Tls13State::WaitEncryptedExtensions)
                            {
                                // RFC 9001 §4.1.3: reject out-of-order buffered Initial CRYPTO bytes past ServerHello.
                                if (session->init_crypto.high_water != session->init_crypto.delivered)
                                    return DoqStatus::QuicProtocolError;
                                u8 cli_hs[tls::kTls13HashBytes] = {};
                                u8 srv_hs[tls::kTls13HashBytes] = {};
                                crypto::ScopeWipe wipe_chs{cli_hs, sizeof(cli_hs)};
                                crypto::ScopeWipe wipe_shs{srv_hs, sizeof(srv_hs)};
                                if (!tls::Tls13ClientGetQuicHandshakeSecrets(&session->tls, cli_hs, srv_hs) ||
                                    !quic::QuicDerivePacketKeys(cli_hs, &session->hs_write) ||
                                    !quic::QuicDerivePacketKeys(srv_hs, &session->hs_read))
                                    return DoqStatus::TlsHandshakeError;
                                hs_keys_ready = true;
                            }
                        }
                    }
                    off += pkt_total;
                    continue;
                }

                // Handshake packet
                if (!hs_keys_ready || !has_peer_scid)
                {
                    // RFC 9000 §12.2 / RFC 9001 §5.7: discard Handshake packets arriving before Initial
                    // keys establish Handshake keys (standalone UDP reorder or coalesced).
                    off += pkt_total;
                    continue;
                }
                if (hs_read_discarded)
                {
                    off += pkt_total;
                    continue; // ignore late retransmitted Handshake packet after 1-RTT confirmed
                }
                if (!CidEquals(peek.scid, peer_scid))
                {
                    off += pkt_total;
                    continue;
                }

                quic::QuicLongHeader hdr{};
                u64 pn = 0;
                usize pt_len = 0;
                bool proto_violation = false;
                if (!quic::QuicUnprotectHandshakePacket(
                        session->hs_read, pkt, pkt_total, rx_hs_win.has_largest ? rx_hs_win.largest : 0u, &hdr, &pn,
                        session->pkt_plain, sizeof(session->pkt_plain), &pt_len, &proto_violation))
                {
                    if (proto_violation)
                        return DoqStatus::QuicProtocolError; // RFC 9000 §17.2: authenticated nonzero reserved bits
                    off += pkt_total;
                    continue; // RFC 9000 §12.2 / RFC 9001 §5.5: discard undecryptable packet
                }
                if (!PnWindowAccept(&rx_hs_win, pn))
                {
                    // RFC 9000 §12.3: silently discard duplicate/replayed packet numbers.
                    off += pkt_total;
                    continue;
                }

                if (pt_len == 0u)
                    return DoqStatus::QuicProtocolError;
                usize foff = 0;
                bool got_crypto = false;
                bool hs_ack_eliciting = false;
                while (foff < pt_len)
                {
                    quic::QuicFrame fr{};
                    usize fc = 0;
                    if (!quic::QuicDecodeFrame(session->pkt_plain + foff, pt_len - foff, &fr, &fc) || fc == 0u)
                        return DoqStatus::QuicProtocolError;
                    foff += fc;
                    if (fr.type == quic::kQuicFramePadding)
                        continue;
                    if (fr.type == quic::kQuicFramePing)
                    {
                        hs_ack_eliciting = true;
                        continue;
                    }
                    if (fr.type == quic::kQuicFrameAck || fr.type == quic::kQuicFrameAckEcn)
                    {
                        // RFC 9000 §13.1: ACK for an unsent Handshake PN is a PROTOCOL_VIOLATION.
                        if (tx_hs_pn == 0u || fr.largest_acked >= tx_hs_pn)
                            return DoqStatus::QuicProtocolError;
                        continue;
                    }
                    if (fr.type == quic::kQuicFrameConnectionCloseTransport)
                        return DoqStatus::ConnectionClosed;
                    if (fr.type == quic::kQuicFrameCrypto)
                    {
                        if (!ReasmInsert(&session->hs_crypto, fr.offset, fr.data, fr.data_len, false, false))
                            return DoqStatus::QuicProtocolError;
                        got_crypto = true;
                        hs_ack_eliciting = true;
                        continue;
                    }
                    return DoqStatus::QuicProtocolError; // forbidden frame type at Handshake level
                }

                if (got_crypto && app_keys_ready)
                {
                    // Consistent PTO retransmission of already-consumed [0..delivered) is allowed
                    // (conflicting bytes failed in ReasmInsert); reject any extra bytes past Server Finished.
                    if (session->hs_crypto.high_water > session->hs_crypto.delivered)
                        return DoqStatus::QuicProtocolError;
                }
                if (got_crypto && !app_keys_ready)
                {
                    const usize contig = ReasmContiguousEnd(session->hs_crypto);
                    if (contig > session->hs_crypto.delivered)
                    {
                        const usize feed_len = contig - session->hs_crypto.delivered;
                        u32 out_len = 0;
                        const tls::Tls13Result tres = tls::Tls13ClientFeedQuicCrypto(
                            &session->tls, tls::Tls13QuicLevel::Handshake,
                            session->hs_crypto.data + session->hs_crypto.delivered, static_cast<u32>(feed_len),
                            session->tls_flight, sizeof(session->tls_flight), &out_len);
                        session->hs_crypto.delivered = contig;
                        if (tres == tls::Tls13Result::Failed)
                            return ClassifyTlsFailure(session->tls);

                        // Validate peer QUIC transport parameters as soon as EncryptedExtensions is parsed.
                        if (session->tls.quic_peer_tp_received && !peer_tp_validated)
                        {
                            if (!ValidatePeerTransportParams(session->tls, orig_dcid, has_peer_scid, peer_scid,
                                                             query_stream_len))
                                return DoqStatus::QuicProtocolError;
                            peer_tp_validated = true;
                        }

                        if (tres == tls::Tls13Result::Established)
                        {
                            // RFC 9001 §4.1.3: reject out-of-order buffered Handshake CRYPTO bytes past Finished.
                            if (session->hs_crypto.high_water != session->hs_crypto.delivered)
                                return DoqStatus::QuicProtocolError;
                            if (!peer_tp_validated || !session->tls.quic_alpn_verified || !session->tls.cert_verified ||
                                !session->tls.session.active || out_len == 0u ||
                                out_len > sizeof(session->client_fin_msg))
                                return DoqStatus::TlsHandshakeError;

                            CopyBytes(session->client_fin_msg, session->tls_flight, out_len);
                            client_fin_len = out_len;

                            if (!quic::QuicDerivePacketKeys(session->tls.session.write_secret, &session->app_write) ||
                                !quic::QuicDerivePacketKeys(session->tls.session.read_secret, &session->app_read))
                                return DoqStatus::TlsHandshakeError;
                            app_keys_ready = true;

                            // Send Client Handshake (ACK + Client Finished, discarding Initial keys per
                            // RFC 9001 §4.9.1), then 1-RTT STREAM 0. Handshake keys + client_fin_msg stay
                            // live until handshake confirmation (RFC 9001 §4.1.2 / §4.9.2).
                            if (!SendHandshakeFlight(session, peer_scid, client_scid, &tx_hs_pn,
                                                     session->client_fin_msg, client_fin_len, rx_hs_win.has_largest,
                                                     rx_hs_win.largest, PnWindowFirstAckRange(rx_hs_win),
                                                     /*probe_ping=*/false, &init_keys_discarded, transport))
                                return DoqStatus::TransportError;
                            sent_hs_this_dgram = true;

                            if (!Send1RttStream0(session, peer_scid, &tx_app_pn, session->query_stream,
                                                 query_stream_len, transport))
                                return DoqStatus::TransportError;
                        }
                    }
                }
                if (hs_ack_eliciting && !sent_hs_this_dgram)
                    need_hs_ack = true; // ack-eliciting Handshake packet (partial cert, PING, or post-Fin PTO)
                off += pkt_total;
                continue;
            }

            // 1-RTT Short Header packet (always consumes the remainder of the UDP datagram).
            if (!app_keys_ready)
            {
                // RFC 9000 §12.2 / RFC 9001 §5.7: discard early 1-RTT packet before Handshake completes.
                off = dgram_len;
                continue;
            }

            quic::QuicShortHeader shdr{};
            u64 pn = 0;
            usize pt_len = 0;
            bool proto_violation = false;
            if (!quic::QuicUnprotectShortPacket(
                    session->app_read, client_scid.len, pkt, rem, rx_app_win.has_largest ? rx_app_win.largest : 0u,
                    &shdr, &pn, session->pkt_plain, sizeof(session->pkt_plain), &pt_len, &proto_violation))
            {
                if (proto_violation)
                    return DoqStatus::QuicProtocolError; // RFC 9000 §17.3.1: authenticated nonzero reserved bits
                off = dgram_len;
                continue; // RFC 9000 §12.2 / RFC 9001 §5.5: discard undecryptable packet
            }
            if (!CidEquals(shdr.dcid, client_scid))
            {
                off = dgram_len;
                continue;
            }
            if (shdr.key_phase)
                return DoqStatus::QuicProtocolError; // unsupported authenticated key phase update
            if (!PnWindowAccept(&rx_app_win, pn))
            {
                // RFC 9000 §12.3: silently discard duplicate/replayed packet numbers.
                off = dgram_len;
                continue;
            }

            if (pt_len == 0u)
                return DoqStatus::QuicProtocolError;
            usize foff = 0;
            bool confirms_hs = false;
            bool got_app_crypto = false;
            bool got_path_challenge = false;
            u8 path_challenge_data[8] = {};
            while (foff < pt_len)
            {
                quic::QuicFrame fr{};
                usize fc = 0;
                if (!quic::QuicDecodeFrame(session->pkt_plain + foff, pt_len - foff, &fr, &fc) || fc == 0u)
                    return DoqStatus::QuicProtocolError;
                foff += fc;

                if (fr.type == quic::kQuicFramePadding || fr.type == quic::kQuicFramePing ||
                    fr.type == quic::kQuicFrameMaxData || fr.type == quic::kQuicFrameMaxStreamsBidi ||
                    fr.type == quic::kQuicFrameMaxStreamsUni || fr.type == quic::kQuicFrameDataBlocked ||
                    fr.type == quic::kQuicFrameStreamsBlockedBidi || fr.type == quic::kQuicFrameStreamsBlockedUni ||
                    fr.type == quic::kQuicFrameNewToken || fr.type == quic::kQuicFrameNewConnectionId ||
                    fr.type == quic::kQuicFrameRetireConnectionId || fr.type == quic::kQuicFramePathResponse)
                    continue;
                if (fr.type == quic::kQuicFramePathChallenge)
                {
                    got_path_challenge = true;
                    CopyBytes(path_challenge_data, fr.path_data, 8u);
                    continue;
                }
                if (fr.type == quic::kQuicFrameMaxStreamData || fr.type == quic::kQuicFrameStreamDataBlocked)
                {
                    if (fr.stream_id != 0u)
                        return DoqStatus::QuicProtocolError; // RFC 9250 §4.2 / §4.3.3: only STREAM 0 exists
                    continue;
                }
                if (fr.type == quic::kQuicFrameHandshakeDone)
                {
                    confirms_hs = true;
                    continue;
                }
                if (fr.type == quic::kQuicFrameAck || fr.type == quic::kQuicFrameAckEcn)
                {
                    // RFC 9000 §13.1: ACK for an unsent 1-RTT PN is a PROTOCOL_VIOLATION.
                    if (tx_app_pn == 0u || fr.largest_acked >= tx_app_pn)
                        return DoqStatus::QuicProtocolError;
                    // RFC 9001 §4.1.2: ACK of a client 1-RTT packet confirms the handshake.
                    confirms_hs = true;
                    continue;
                }
                if (fr.type == quic::kQuicFrameResetStream || fr.type == quic::kQuicFrameStopSending)
                {
                    if (fr.stream_id != 0u)
                        return DoqStatus::QuicProtocolError; // unknown/unopened stream
                    return DoqStatus::ConnectionClosed;
                }
                if (fr.type == quic::kQuicFrameConnectionCloseTransport ||
                    fr.type == quic::kQuicFrameConnectionCloseApp)
                    return DoqStatus::ConnectionClosed;
                if (fr.type == quic::kQuicFrameCrypto)
                {
                    if (!ReasmInsert(&session->app_crypto, fr.offset, fr.data, fr.data_len, false, false))
                        return DoqStatus::QuicProtocolError;
                    got_app_crypto = true;
                    continue;
                }
                if (fr.type >= quic::kQuicFrameStreamBase && fr.type <= quic::kQuicFrameStreamMax)
                {
                    if (fr.stream_id != 0u)
                        return DoqStatus::QuicProtocolError; // RFC 9250 sec 4.2: only STREAM 0 is opened
                    if (!ReasmInsert(&session->stream0, fr.offset, fr.data, fr.data_len, fr.stream_fin, true))
                        return DoqStatus::FramingError;
                    continue;
                }
                return DoqStatus::QuicProtocolError;
            }

            if (got_app_crypto)
            {
                const usize contig = ReasmContiguousEnd(session->app_crypto);
                if (contig > session->app_crypto.delivered)
                {
                    const usize feed_len = contig - session->app_crypto.delivered;
                    u32 out_len = 0;
                    const tls::Tls13Result tres = tls::Tls13ClientFeedQuicCrypto(
                        &session->tls, tls::Tls13QuicLevel::Application,
                        session->app_crypto.data + session->app_crypto.delivered, static_cast<u32>(feed_len),
                        session->tls_flight, sizeof(session->tls_flight), &out_len);
                    session->app_crypto.delivered = contig;
                    if (tres == tls::Tls13Result::Failed)
                        return ClassifyTlsFailure(session->tls);
                    // Slide window past delivered post-handshake CRYPTO so multi-ticket servers
                    // (> 4096 B cumulative across sequential tickets) never exhaust kDoqAppCryptoCap.
                    ReasmConsumePrefix(&session->app_crypto, contig);
                }
            }

            // RFC 9001 §4.1.2 / §4.9.2: discard Handshake keys + client_fin_msg strictly on
            // handshake confirmation (HANDSHAKE_DONE or ACK of a sent client 1-RTT packet).
            if (confirms_hs && !hs_read_discarded)
            {
                quic::QuicWipePacketKeys(&session->hs_read);
                quic::QuicWipePacketKeys(&session->hs_write);
                crypto::VolatileZero(session->client_fin_msg, sizeof(session->client_fin_msg));
                client_fin_len = 0u;
                hs_read_discarded = true;
            }

            off = dgram_len; // Short Header always terminates the datagram

            if (session->stream0.fin_seen && ReasmContiguousEnd(session->stream0) == session->stream0.fin_offset)
            {
                const u8* dns_wire = nullptr;
                usize dns_wire_len = 0;
                if (!DoqDecodeStreamMessage(session->stream0.data, session->stream0.fin_offset, &dns_wire,
                                            &dns_wire_len))
                    return DoqStatus::FramingError;

                doh::DohDnsResponse parsed{};
                if (!doh::DohParseDnsResponse(dns_wire, dns_wire_len, &parsed))
                    return DoqStatus::DnsDecodeError;
                // RFC 9250 sec 4.2.1: Message ID MUST be 0.
                if (parsed.txid != 0u)
                    return DoqStatus::FramingError;
                // RFC 7858 §3.3 / RFC 9250 §4.3: validate OPCODE=0, TC=0, QDCOUNT=1, and Question match.
                if (!ValidateDnsResponseMatchesQuery(session->query_stream + 2u, query_stream_len - 2u, dns_wire,
                                                     dns_wire_len))
                    return DoqStatus::DnsDecodeError;

                SendBestEffortClose(session, peer_scid, &tx_app_pn, kDoqErrorNoError, transport);
                *out = parsed;
                return DoqStatus::Ok;
            }

            if (got_path_challenge)
                SendBestEffortPathResponse(session, peer_scid, &tx_app_pn, path_challenge_data, transport);
        }

        if (need_hs_ack && hs_keys_ready && !hs_read_discarded && rx_hs_win.has_largest)
        {
            if (!SendHandshakeFlight(session, peer_scid, client_scid, &tx_hs_pn, nullptr, 0u, true, rx_hs_win.largest,
                                     PnWindowFirstAckRange(rx_hs_win), /*probe_ping=*/false, &init_keys_discarded,
                                     transport))
                return DoqStatus::TransportError;
        }
    }

    return DoqStatus::Timeout;
}

} // namespace duetos::net::doq
