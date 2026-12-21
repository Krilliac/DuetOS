#pragma once

#include "net/doh.h"
#include "net/quic.h"
#include "net/tls13.h"
#include "util/types.h"

/*
 * DuetOS - DNS-over-QUIC (DoQ, RFC 9250) client over QUIC v1 (RFC 9000 / RFC 9001).
 *
 * Production caller of kernel/net/quic.{h,cpp} and kernel/net/tls13.{h,cpp}'s QUIC
 * CRYPTO-frame seam, wired behind kernel/net/name_resolver.{h,cpp} and
 * kernel/net/name_resolver_kernel.cpp (off by default, strict fail-closed by default,
 * zero listening sockets).
 *
 * Wire protocol implemented:
 *   - RFC 9000 sec 14.1: Client Initial UDP datagrams padded to >= 1200 bytes.
 *   - RFC 9001 sec 4/sec 5/sec 8: Full TLS 1.3 handshake carried in QUIC CRYPTO frames
 *     (Initial -> Handshake -> 1-RTT), AES-128-GCM payload AEAD + AES-128-ECB header
 *     protection, mandatory ALPN "doq" (RFC 9250 sec 4.1), mandatory X.509 certificate
 *     verification callback (fails closed if null), CertificateVerify signature check,
 *     and constant-time Finished verification.
 *   - RFC 9000 sec 7.3: Validation of server transport parameters (original_dcid,
 *     initial_scid, no unsolicited retry_scid, bidirectional stream / flow limits).
 *   - RFC 9250 sec 4.2: Single DNS query with Message ID 0 framed with a 2-byte
 *     big-endian length prefix on client-initiated bidirectional STREAM 0 (FIN),
 *     reading the 2-byte length-prefixed DNS response on STREAM 0 (FIN) and
 *     verifying response Message ID == 0 and exact framing.
 *
 * Memory & security contract:
 *   - Zero dynamic allocation inside this module: callers supply a `DoqSession*`
 *     allocated off-stack (~65 KiB; heap-allocated in kernel via KMalloc).
 *   - All keys, secrets, and buffers in `DoqSession` are unconditionally wiped with
 *     `VolatileZero` before `DoqResolve` returns (success or failure).
 *   - Per-PN-space 64-packet anti-replay windows updated strictly after AEAD auth.
 */

namespace duetos::net::doq
{

inline constexpr u16 kDoqDefaultPort = 853u;
inline constexpr char kDoqAlpn[] = "doq";
inline constexpr usize kDoqMinInitialDatagramBytes = 1200u;
inline constexpr usize kDoqMaxDatagramBytes = 1500u;
inline constexpr usize kDoqInitialCryptoCap = 4096u;
inline constexpr usize kDoqHandshakeCryptoCap = 16384u;
inline constexpr usize kDoqAppCryptoCap = 4096u;
inline constexpr usize kDoqStreamBufCap = 2u + doh::kDohMaxDnsMessageBytes;
inline constexpr usize kDoqQueryPaddingBlock = 128u; // RFC 9250 §5.4 / RFC 8467
inline constexpr u32 kDoqCidLen = 8u;
inline constexpr u32 kDoqMaxCoalescedPackets = 8u;
inline constexpr u32 kDoqDefaultMaxRetries = 2u;
inline constexpr u32 kDoqDefaultMaxDatagrams = 48u;
inline constexpr u64 kDoqErrorNoError = 0x0u;

enum class DoqStatus : u8
{
    Ok = 0,
    InvalidArgument,
    EncodeError,
    TransportError,
    Timeout,
    QuicProtocolError,
    TlsHandshakeError,
    AlpnMismatch,
    CertVerifyError,
    ConnectionClosed,
    FramingError,
    DnsDecodeError,
};

/// Datagram transport abstraction: sends and receives complete UDP datagrams to/from
/// one fixed DoQ server endpoint.
///   send: returns `len` on success or <0 on error.
///   recv: returns >0 (bytes received, complete datagram <= `cap`), 0 on poll timeout
///         (triggers bounded retry / deadline check), or <0 on fatal/truncated error.
struct DoqDatagramTransport
{
    i64 (*send)(void* ctx, const u8* data, u32 len);
    i64 (*recv)(void* ctx, u8* buf, u32 cap);
    void* ctx;
};

/// Cryptographic randomness required for one DoQ connection (supplied from CSPRNG
/// in production, or deterministic values in host tests).
struct DoqEntropy
{
    u8 client_random[tls::kClientRandomBytes] = {};
    u8 x25519_private[tls::kTls13X25519Bytes] = {};
    u8 initial_dcid[kDoqCidLen] = {};
    u8 client_scid[kDoqCidLen] = {};
};

struct DoqConfig
{
    const char* sni_host = nullptr;               ///< Required TLS SNI & X.509 hostname
    tls::Tls13CertVerifyFn cert_verify = nullptr; ///< Required X.509 verifier (null fails closed)
    void* cert_verify_ctx = nullptr;
    DoqEntropy entropy = {};
    u32 max_retries = kDoqDefaultMaxRetries;
    u32 max_datagrams = kDoqDefaultMaxDatagrams;
};

/// Bounded out-of-order byte-stream reassembler for QUIC CRYPTO / STREAM frames.
/// Supports optional sliding window compaction via `base_offset` for post-handshake CRYPTO.
template <usize Cap> struct DoqStreamReasm
{
    u8 data[Cap] = {};
    u8 seen[(Cap + 7u) / 8u] = {};
    u64 base_offset = 0;
    usize delivered = 0;
    usize high_water = 0;
    bool fin_seen = false;
    usize fin_offset = 0;
};

/// Per-packet-number-space 64-packet anti-replay window.
struct DoqPnWindow
{
    bool has_largest = false;
    u64 largest = 0;
    u64 mask = 0;
};

/// Caller-owned working state for one DoQ exchange (~65 KiB - allocate off-stack).
/// Wiped unconditionally by `DoqResolve` before returning.
struct DoqSession
{
    tls::Tls13Client tls;
    quic::QuicInitialSecrets initial_secrets;
    quic::QuicPacketKeys hs_write;
    quic::QuicPacketKeys hs_read;
    quic::QuicPacketKeys app_write;
    quic::QuicPacketKeys app_read;
    DoqStreamReasm<kDoqInitialCryptoCap> init_crypto;
    DoqStreamReasm<kDoqHandshakeCryptoCap> hs_crypto;
    DoqStreamReasm<kDoqAppCryptoCap> app_crypto;
    DoqStreamReasm<kDoqStreamBufCap> stream0;
    u8 rx_dgram[kDoqMaxDatagramBytes];
    u8 tx_dgram[kDoqMaxDatagramBytes];
    u8 pkt_plain[kDoqMaxDatagramBytes];
    u8 tls_flight[2048];
    u8 query_stream[2u + doh::kDohMaxQueryBytes];
    u8 ch_msg[1024];
    u8 client_fin_msg[2048];
};

/// RFC 1035 / RFC 1123 / RFC 6066 §3 TLS SNI HostName validator shared by DoQ policy and client:
/// requires 1..253 ASCII bytes, 1..63-byte LDH labels (no leading/trailing hyphen or dot, no empty
/// labels), and rejects IPv4/IPv6 literals (including leading-zero dotted-quads like `01.02.03.04`).
inline bool DoqIsValidSniHost(const char* s)
{
    if (s == nullptr || s[0] == '\0')
        return false;
    usize total_len = 0;
    usize label_len = 0;
    bool last_label_all_digits = true;
    for (; s[total_len] != '\0'; ++total_len)
    {
        if (total_len >= 253u)
            return false;
        const u8 ch = static_cast<u8>(s[total_len]);
        if (ch == '.')
        {
            if (label_len == 0u || s[total_len - 1u] == '-')
                return false;
            label_len = 0u;
            last_label_all_digits = true;
            continue;
        }
        const bool is_alpha = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
        const bool is_digit = (ch >= '0' && ch <= '9');
        const bool is_hyphen = (ch == '-');
        if (!is_alpha && !is_digit && !is_hyphen)
            return false;
        if (label_len == 0u && is_hyphen)
            return false;
        if (++label_len > 63u)
            return false;
        if (!is_digit)
            last_label_all_digits = false;
    }
    if (label_len == 0u || s[total_len - 1u] == '-')
        return false;
    // Reject all-numeric TLD (rejects all IPv4 dotted-quads including leading-zero `01.02.03.04`).
    if (last_label_all_digits)
        return false;
    return true;
}

/// Wipe every byte of `session` (keys, TLS state, reassembly buffers, scratch).
void DoqSessionWipe(DoqSession* session);

/// RFC 9250 sec 4.2 framing: prepend 2-byte big-endian length to a wire DNS message.
bool DoqEncodeStreamMessage(const u8* dns_wire, usize dns_len, u8* out, usize cap, usize* out_len);

/// RFC 9250 sec 4.2 framing: validate and strip the 2-byte big-endian length prefix.
/// Enforces exact stream fit (no truncation, no trailing bytes) and RFC 1035 bounds.
bool DoqDecodeStreamMessage(const u8* stream_buf, usize stream_len, const u8** out_dns, usize* out_dns_len);

/// Execute one authenticated RFC 9250 DNS-over-QUIC query over `transport`.
/// Fails closed on any missing verifier, ALPN mismatch, X.509 error, AEAD/HP failure,
/// encryption-level violation, transport-parameter CID mismatch, framing error, or timeout.
DoqStatus DoqResolve(DoqSession* session, const DoqConfig& cfg, const char* hostname, doh::DohRecordType qtype,
                     const DoqDatagramTransport* transport, doh::DohDnsResponse* out);

} // namespace duetos::net::doq
