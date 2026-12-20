#pragma once

#include "util/types.h"

/*
 * DuetOS — Multicast DNS (mDNS, RFC 6762) & DNS-SD (RFC 6763) wire codec
 *          and local responder registry.
 *
 * Scope:
 *   - Multicast group constants: 224.0.0.251:5353 (IPv4) / ff02::fb:5353 (IPv6)
 *   - Bounds-checked DNS wire name codec with strict compression pointer-loop
 *     guard (max_jumps = 16, visited-offset cycle detection, header/OOB guard)
 *   - Resource Record encode/decode: A, AAAA, PTR, SRV, TXT
 *   - RFC 6762 cache-flush bit (0x8000 in RR CLASS) & QU bit (0x8000 in QCLASS)
 *   - Zero-heap responder registry (`duetos.local` + fixed service table)
 *     generating compliant multicast replies for host & DNS-SD queries
 */

namespace duetos::net::mdns
{

// RFC 6762 §5.1 / §11 multicast addresses and UDP port.
inline constexpr u8 kMdnsIpv4Multicast[4] = {224u, 0u, 0u, 251u};
inline constexpr u8 kMdnsIpv6Multicast[16] = {
    0xffu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xfbu,
};
inline constexpr u16 kMdnsPort = 5353u;

// RFC 6762 flags and class bits.
inline constexpr u16 kMdnsFlagResponse = 0x8000u;                                     // QR = 1
inline constexpr u16 kMdnsFlagAuthoritative = 0x0400u;                                // AA = 1
inline constexpr u16 kMdnsResponseFlags = kMdnsFlagResponse | kMdnsFlagAuthoritative; // 0x8400
inline constexpr u16 kMdnsCacheFlushBit = 0x8000u;      // RR CLASS top bit (RFC 6762 §10.2)
inline constexpr u16 kMdnsUnicastResponseBit = 0x8000u; // Question QCLASS QU bit (RFC 6762 §5.4)

// DNS record types & classes.
inline constexpr u16 kDnsTypeA = 1u;
inline constexpr u16 kDnsTypePtr = 12u;
inline constexpr u16 kDnsTypeTxt = 16u;
inline constexpr u16 kDnsTypeAaaa = 28u;
inline constexpr u16 kDnsTypeSrv = 33u;
inline constexpr u16 kDnsTypeAny = 255u;
inline constexpr u16 kDnsClassIn = 1u;

// Safety bounds.
inline constexpr usize kMdnsHeaderBytes = 12u;
inline constexpr usize kMdnsMaxNameLen = 255u;
inline constexpr usize kMdnsMaxLabelLen = 63u;
inline constexpr u32 kMdnsMaxCompressionJumps = 16u;
inline constexpr usize kMdnsMaxTxtLen = 128u;
inline constexpr u32 kMdnsMaxQuestions = 4u;
inline constexpr u32 kMdnsMaxAnswers = 8u;
inline constexpr u32 kMdnsMaxAdditionals = 8u;
inline constexpr u32 kMdnsMaxServices = 8u;
inline constexpr u32 kMdnsDefaultHostTtl = 120u;     // RFC 6762 §10 (2 minutes)
inline constexpr u32 kMdnsDefaultServiceTtl = 4500u; // RFC 6762 §10 (75 minutes)

struct MdnsHeader
{
    u16 id = 0;
    u16 flags = 0;
    u16 qdcount = 0;
    u16 ancount = 0;
    u16 nscount = 0;
    u16 arcount = 0;
};

struct MdnsQuestion
{
    char name[kMdnsMaxNameLen + 1u] = {};
    u16 qtype = 0;
    u16 qclass = kDnsClassIn; // lower 15 bits (QU bit stripped)
    bool unicast_response = false;
};

struct MdnsRecord
{
    char name[kMdnsMaxNameLen + 1u] = {};
    u16 type = 0;
    u16 rclass = kDnsClassIn; // lower 15 bits (cache-flush bit stripped)
    bool cache_flush = false;
    u32 ttl = 0;

    // A (type == kDnsTypeA)
    u8 ipv4[4] = {};

    // AAAA (type == kDnsTypeAaaa)
    u8 ipv6[16] = {};

    // PTR (type == kDnsTypePtr) and SRV target (type == kDnsTypeSrv)
    char target[kMdnsMaxNameLen + 1u] = {};

    // SRV (type == kDnsTypeSrv)
    u16 srv_priority = 0;
    u16 srv_weight = 0;
    u16 srv_port = 0;

    // TXT (type == kDnsTypeTxt): raw RFC 1035 <len><bytes>... wire data
    u8 txt[kMdnsMaxTxtLen] = {};
    u16 txt_len = 0;
};

struct MdnsPacket
{
    MdnsHeader header = {};
    MdnsQuestion questions[kMdnsMaxQuestions] = {};
    u32 question_count = 0;
    MdnsRecord answers[kMdnsMaxAnswers] = {};
    u32 answer_count = 0;
    MdnsRecord additionals[kMdnsMaxAdditionals] = {};
    u32 additional_count = 0;
};

/// Case-insensitive check whether `name` resides in the `.local` domain.
bool MdnsIsLocalDomain(const char* name);

/// Case-insensitive DNS domain name comparison (ignores optional single trailing '.').
bool MdnsNamesEqual(const char* a, const char* b);

/// Encode a dotted domain name (e.g., "duetos.local") into DNS wire labels.
bool MdnsEncodeName(const char* name, u8* out, usize cap, usize* out_written);

/// Decode a DNS wire name starting at `offset` within `pkt[0..pkt_len)`.
/// Enforces bounded compression pointer guard (max_jumps = 16, visited cycle check,
/// header/OOB bounds check, max expanded wire length 255).
/// `*out_next_offset` is the wire offset immediately following this name field.
bool MdnsDecodeName(const u8* pkt, usize pkt_len, usize offset, char* out_name, usize out_cap, usize* out_next_offset);

/// Encode a full mDNS packet (header + questions + answers + additionals).
bool MdnsEncodePacket(const MdnsPacket& pkt, u8* out, usize cap, usize* out_written);

/// Decode a full mDNS packet (header + questions + answers + additionals).
/// Safely skips authority records while validating their wire bounds.
bool MdnsDecodePacket(const u8* buf, usize len, MdnsPacket* out);

/// Convenience builder for a single-question mDNS query packet.
bool MdnsBuildQuery(const char* name, u16 qtype, bool unicast_response, u8* out, usize cap, usize* out_written);

// ---------------------------------------------------------------------------
// mDNS Responder Registry (`duetos.local` + DNS-SD services)
// ---------------------------------------------------------------------------

struct MdnsServiceEntry
{
    char service_type[64] = {};   // e.g. "_http._tcp.local"
    char instance_name[128] = {}; // e.g. "DuetOS._http._tcp.local"
    u16 port = 0;
    u16 priority = 0;
    u16 weight = 0;
    u8 txt[kMdnsMaxTxtLen] = {};
    u16 txt_len = 0;
    u32 ttl = kMdnsDefaultServiceTtl;
    bool active = false;
};

class MdnsResponder
{
  public:
    /// Initialize responder with hostname (defaults to "duetos.local" if null),
    /// optional IPv4 address, and optional IPv6 address.
    bool Init(const char* hostname, const u8* ipv4, const u8* ipv6);

    /// Register a DNS-SD service (PTR -> SRV + TXT). Returns false if table full or invalid.
    bool RegisterService(const char* service_type, const char* instance_name, u16 port, const u8* txt, u16 txt_len,
                         u16 priority = 0, u16 weight = 0, u32 ttl = kMdnsDefaultServiceTtl);

    /// Remove a previously registered service by instance_name.
    bool UnregisterService(const char* instance_name);

    /// Process an incoming mDNS query packet. If one or more questions match the
    /// local hostname or registered services, encodes the response into `reply_buf`
    /// and returns true with `*out_reply_len > 0`. Returns false if malformed or no match.
    bool HandleQuery(const u8* query_pkt, usize query_len, u8* reply_buf, usize reply_cap, usize* out_reply_len) const;

    /// Same as HandleQuery, but aware of the query source port. A source port other than
    /// kMdnsPort is a legacy unicast query (RFC 6762 6.7): the reply echoes the query ID and
    /// question section and caps every TTL at 10 seconds.
    bool HandleQueryFrom(const u8* query_pkt, usize query_len, u16 src_port, u8* reply_buf, usize reply_cap,
                         usize* out_reply_len) const;

    const char* Hostname() const { return m_hostname; }
    u32 ServiceCount() const;

  private:
    char m_hostname[kMdnsMaxNameLen + 1u] = {};
    bool m_has_ipv4 = false;
    u8 m_ipv4[4] = {};
    bool m_has_ipv6 = false;
    u8 m_ipv6[16] = {};
    MdnsServiceEntry m_services[kMdnsMaxServices] = {};
};

} // namespace duetos::net::mdns
