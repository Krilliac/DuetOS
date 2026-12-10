#pragma once

#include "net/http.h"
#include "util/types.h"

/*
 * DuetOS — DNS-over-HTTPS (DoH, RFC 8484) client codec and transport helper.
 *
 * Scope:
 *   - RFC 4648 §5 URL-safe Base64 (base64url, unpadded) encode & strict decode
 *   - RFC 1035 / RFC 8484 wire-format DNS A (1) and AAAA (28) query builder
 *   - Bounds-checked wire-format DNS response parser (compression pointer-loop
 *     guard, max_jumps = 16, zero OOB on crafted packets) extracting A/AAAA
 *   - RFC 8484 GET (`/dns-query?dns=<base64url>`) and POST (`/dns-query` with
 *     `Content-Type: application/dns-message`, `Accept: application/dns-message`)
 *     request/response driver over caller-supplied `duetos::net::http::HttpTransport`
 *   - Zero heap allocation; fixed bounded buffers on stack/caller structs.
 */

namespace duetos::net::doh
{

inline constexpr usize kDohMaxDnsMessageBytes = 2048u;
inline constexpr usize kDohMaxQueryBytes = 512u;
inline constexpr usize kDohMaxHttpBufBytes = 3072u;
inline constexpr u32 kDohMaxRecords = 8u;
inline constexpr u32 kDohMaxCompressionJumps = 16u;

inline constexpr char kDohMediaType[] = "application/dns-message";

enum class DohRecordType : u16
{
    A = 1u,
    AAAA = 28u,
};

enum class DohMethod : u8
{
    Post = 0,
    Get = 1,
};

enum class DohStatus : u8
{
    Ok = 0,
    InvalidArgument,
    EncodeError,
    TransportWriteError,
    TransportReadError,
    HttpProtocolError,
    HttpStatusError,
    BadContentType,
    ResponseTooLarge,
    DnsDecodeError,
};

struct DohRequestConfig
{
    const char* host = "dns.google";
    const char* path = "/dns-query";
    DohMethod method = DohMethod::Post;
    u16 txid = 0u; // RFC 8484 §4.1 recommends 0 to maximize HTTP cacheability
};

struct DohDnsResponse
{
    u16 txid = 0;
    u16 flags = 0;
    u8 rcode = 0;
    u8 ipv4_addrs[kDohMaxRecords][4] = {};
    u32 ipv4_ttls[kDohMaxRecords] = {};
    u32 ipv4_count = 0;
    u8 ipv6_addrs[kDohMaxRecords][16] = {};
    u32 ipv6_ttls[kDohMaxRecords] = {};
    u32 ipv6_count = 0;
    u32 min_ttl = 0;
};

// ---------------------------------------------------------------------------
// RFC 4648 §5 Base64url (unpadded)
// ---------------------------------------------------------------------------

/// Exact unpadded base64url character count (excluding NUL terminator) for `input_len` bytes.
constexpr usize DohBase64UrlEncodedLen(usize input_len)
{
    return (input_len / 3u) * 4u + ((input_len % 3u) == 0u ? 0u : ((input_len % 3u) + 1u));
}

/// Encode `in[0..in_len)` to unpadded RFC 4648 §5 base64url in `out[0..out_cap)`.
/// Always NUL-terminates (`out_cap` must be >= `DohBase64UrlEncodedLen(in_len) + 1`).
bool DohBase64UrlEncode(const u8* in, usize in_len, char* out, usize out_cap, usize* out_len);

/// Strictly decode unpadded RFC 4648 §5 base64url `in[0..in_len)` into `out[0..out_cap)`.
/// Rejects padding '=', standard '+'/'/', whitespace, invalid length (`% 4 == 1`),
/// and non-zero canonical trailing bits.
bool DohBase64UrlDecode(const char* in, usize in_len, u8* out, usize out_cap, usize* out_len);

// ---------------------------------------------------------------------------
// RFC 8484 Wire-Format DNS Query Builder & Response Parser
// ---------------------------------------------------------------------------

/// Build a wire-format RFC 1035 DNS query for `hostname` (`A` or `AAAA`).
bool DohBuildDnsQuery(const char* hostname, DohRecordType qtype, u16 txid, u8* out, usize cap, usize* out_len);

/// Parse a wire-format DNS response packet, extracting IN A and IN AAAA records.
/// Guards against cyclic/out-of-bounds label compression pointers.
bool DohParseDnsResponse(const u8* pkt, usize pkt_len, DohDnsResponse* out);

// ---------------------------------------------------------------------------
// RFC 8484 HTTP/1.1 GET & POST over HttpTransport
// ---------------------------------------------------------------------------

/// Format an RFC 8484 HTTP/1.1 GET (`/dns-query?dns=...`) or POST (`/dns-query`)
/// request carrying `dns_wire[0..dns_wire_len)`.
bool DohFormatHttpRequest(const DohRequestConfig& cfg, const u8* dns_wire, usize dns_wire_len, u8* out, usize cap,
                          usize* out_len);

/// Execute a full DoH query/response exchange over `transport` (`HttpTransport` callback).
/// Sends GET or POST per `cfg.method`, validates HTTP 200 + `application/dns-message`,
/// handles Content-Length and Transfer-Encoding: chunked, and decodes the DNS reply.
DohStatus DohResolve(const DohRequestConfig& cfg, const char* hostname, DohRecordType qtype,
                     duetos::net::http::HttpTransport* transport, DohDnsResponse* out, u16* out_http_status = nullptr);

} // namespace duetos::net::doh
