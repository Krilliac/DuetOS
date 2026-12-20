#include "net/mdns.h"

namespace duetos::net::mdns
{

namespace
{

inline u16 LoadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8) | static_cast<u16>(p[1]));
}

inline u32 LoadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24) | (static_cast<u32>(p[1]) << 16) | (static_cast<u32>(p[2]) << 8) |
           static_cast<u32>(p[3]);
}

inline void StoreBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

inline void StoreBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

inline char ToLowerAscii(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline usize LocalStrLen(const char* s)
{
    if (s == nullptr)
        return 0;
    usize n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

inline bool CopyCString(char* dst, usize cap, const char* src)
{
    if (dst == nullptr || cap == 0 || src == nullptr)
        return false;
    usize i = 0;
    while (src[i] != '\0')
    {
        if (i + 1u >= cap)
            return false;
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
    return true;
}

inline void ZeroBytes(void* ptr, usize n)
{
    auto* p = static_cast<u8*>(ptr);
    for (usize i = 0; i < n; ++i)
        p[i] = 0u;
}

inline void CopyBytes(u8* dst, const u8* src, usize n)
{
    for (usize i = 0; i < n; ++i)
        dst[i] = src[i];
}

// Validate a TXT record's RDATA: sequence of <len><bytes>... segments.
bool ValidateTxtRdata(const u8* data, usize len)
{
    if (len > kMdnsMaxTxtLen)
        return false;
    usize off = 0;
    while (off < len)
    {
        const u8 seg_len = data[off++];
        if (seg_len > len - off)
            return false;
        off += seg_len;
    }
    return true;
}

bool EncodeRecord(const MdnsRecord& rec, u8* out, usize cap, usize* out_written)
{
    usize off = 0;
    usize w = 0;
    if (!MdnsEncodeName(rec.name, out + off, cap - off, &w))
        return false;
    off += w;

    if (cap - off < 10u)
        return false;

    const u16 wire_class = static_cast<u16>((rec.rclass & 0x7FFFu) | (rec.cache_flush ? kMdnsCacheFlushBit : 0u));
    StoreBe16(out + off, rec.type);
    off += 2u;
    StoreBe16(out + off, wire_class);
    off += 2u;
    StoreBe32(out + off, rec.ttl);
    off += 4u;

    const usize rdlen_off = off;
    off += 2u; // placeholder for RDLENGTH

    const usize rdata_start = off;
    switch (rec.type)
    {
    case kDnsTypeA:
        if (cap - off < 4u)
            return false;
        CopyBytes(out + off, rec.ipv4, 4u);
        off += 4u;
        break;

    case kDnsTypeAaaa:
        if (cap - off < 16u)
            return false;
        CopyBytes(out + off, rec.ipv6, 16u);
        off += 16u;
        break;

    case kDnsTypePtr:
        if (!MdnsEncodeName(rec.target, out + off, cap - off, &w))
            return false;
        off += w;
        break;

    case kDnsTypeSrv:
        if (cap - off < 6u)
            return false;
        StoreBe16(out + off, rec.srv_priority);
        off += 2u;
        StoreBe16(out + off, rec.srv_weight);
        off += 2u;
        StoreBe16(out + off, rec.srv_port);
        off += 2u;
        if (!MdnsEncodeName(rec.target, out + off, cap - off, &w))
            return false;
        off += w;
        break;

    case kDnsTypeTxt:
        if (rec.txt_len > kMdnsMaxTxtLen || rec.txt_len > cap - off)
            return false;
        if (rec.txt_len == 0)
        {
            // RFC 6763 §6.1: an empty TXT record MUST contain a single zero byte.
            if (cap - off < 1u)
                return false;
            out[off++] = 0u;
        }
        else
        {
            if (!ValidateTxtRdata(rec.txt, rec.txt_len))
                return false;
            CopyBytes(out + off, rec.txt, rec.txt_len);
            off += rec.txt_len;
        }
        break;

    default:
        return false;
    }

    const usize rdlen = off - rdata_start;
    if (rdlen > 0xFFFFu)
        return false;
    StoreBe16(out + rdlen_off, static_cast<u16>(rdlen));
    *out_written = off;
    return true;
}

bool DecodeRecord(const u8* pkt, usize pkt_len, usize offset, MdnsRecord* out, usize* out_next_offset)
{
    ZeroBytes(out, sizeof(MdnsRecord));
    out->rclass = kDnsClassIn;
    usize off = 0;
    if (!MdnsDecodeName(pkt, pkt_len, offset, out->name, sizeof(out->name), &off))
        return false;
    if (pkt_len - off < 10u)
        return false;

    out->type = LoadBe16(pkt + off);
    off += 2u;
    const u16 raw_class = LoadBe16(pkt + off);
    off += 2u;
    out->cache_flush = ((raw_class & kMdnsCacheFlushBit) != 0);
    out->rclass = static_cast<u16>(raw_class & 0x7FFFu);
    out->ttl = LoadBe32(pkt + off);
    off += 4u;
    const u16 rdlength = LoadBe16(pkt + off);
    off += 2u;

    if (rdlength > pkt_len - off)
        return false;

    const usize rdata_end = off + rdlength;

    switch (out->type)
    {
    case kDnsTypeA:
        if (rdlength != 4u)
            return false;
        CopyBytes(out->ipv4, pkt + off, 4u);
        break;

    case kDnsTypeAaaa:
        if (rdlength != 16u)
            return false;
        CopyBytes(out->ipv6, pkt + off, 16u);
        break;

    case kDnsTypePtr:
    {
        usize name_end = 0;
        if (!MdnsDecodeName(pkt, pkt_len, off, out->target, sizeof(out->target), &name_end))
            return false;
        if (name_end != rdata_end)
            return false;
        break;
    }

    case kDnsTypeSrv:
    {
        if (rdlength < 7u)
            return false;
        out->srv_priority = LoadBe16(pkt + off);
        out->srv_weight = LoadBe16(pkt + off + 2u);
        out->srv_port = LoadBe16(pkt + off + 4u);
        usize name_end = 0;
        if (!MdnsDecodeName(pkt, pkt_len, off + 6u, out->target, sizeof(out->target), &name_end))
            return false;
        if (name_end != rdata_end)
            return false;
        break;
    }

    case kDnsTypeTxt:
        if (rdlength > kMdnsMaxTxtLen)
            return false;
        if (!ValidateTxtRdata(pkt + off, rdlength))
            return false;
        if (rdlength > 0)
            CopyBytes(out->txt, pkt + off, rdlength);
        out->txt_len = rdlength;
        break;

    default:
        // Unknown RR type: bounds already verified (`rdlength <= pkt_len - off`); skip payload.
        break;
    }

    *out_next_offset = rdata_end;
    return true;
}

bool SkipRecord(const u8* pkt, usize pkt_len, usize offset, usize* out_next_offset)
{
    char scratch[kMdnsMaxNameLen + 1u];
    usize off = 0;
    if (!MdnsDecodeName(pkt, pkt_len, offset, scratch, sizeof(scratch), &off))
        return false;
    if (pkt_len - off < 10u)
        return false;
    const u16 rdlength = LoadBe16(pkt + off + 8u);
    off += 10u;
    if (rdlength > pkt_len - off)
        return false;
    *out_next_offset = off + rdlength;
    return true;
}

} // namespace

bool MdnsNamesEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    usize la = LocalStrLen(a);
    usize lb = LocalStrLen(b);
    if (la > 0 && a[la - 1u] == '.')
        --la;
    if (lb > 0 && b[lb - 1u] == '.')
        --lb;
    if (la != lb)
        return false;
    for (usize i = 0; i < la; ++i)
    {
        if (ToLowerAscii(a[i]) != ToLowerAscii(b[i]))
            return false;
    }
    return true;
}

bool MdnsIsLocalDomain(const char* name)
{
    if (name == nullptr)
        return false;
    usize len = LocalStrLen(name);
    if (len > 0 && name[len - 1u] == '.')
        --len;
    // Must end with ".local" and have at least one non-empty label before it.
    constexpr usize kSuffixLen = 6u; // ".local"
    if (len <= kSuffixLen)
        return false;
    const char* tail = name + (len - kSuffixLen);
    static constexpr char kLocalSuffix[kSuffixLen + 1u] = ".local";
    for (usize i = 0; i < kSuffixLen; ++i)
    {
        if (ToLowerAscii(tail[i]) != kLocalSuffix[i])
            return false;
    }
    return true;
}

bool MdnsEncodeName(const char* name, u8* out, usize cap, usize* out_written)
{
    if (name == nullptr || out == nullptr || out_written == nullptr || cap == 0)
        return false;

    usize len = LocalStrLen(name);
    if (len == 0)
    {
        out[0] = 0u;
        *out_written = 1u;
        return true;
    }
    if (len == 1u && name[0] == '.')
    {
        out[0] = 0u;
        *out_written = 1u;
        return true;
    }
    // Strip single trailing dot if present.
    if (name[len - 1u] == '.')
        --len;
    if (len == 0)
        return false;

    usize out_off = 0;
    usize i = 0;
    while (i < len)
    {
        const usize label_start = i;
        while (i < len && name[i] != '.')
            ++i;
        const usize label_len = i - label_start;
        if (label_len == 0 || label_len > kMdnsMaxLabelLen)
            return false;
        if (out_off + 1u + label_len + 1u > kMdnsMaxNameLen)
            return false;
        if (out_off + 1u + label_len + 1u > cap)
            return false;

        out[out_off++] = static_cast<u8>(label_len);
        for (usize j = 0; j < label_len; ++j)
            out[out_off++] = static_cast<u8>(name[label_start + j]);

        if (i < len && name[i] == '.')
        {
            ++i;
            if (i == len)
                return false; // double trailing dot ("foo..")
        }
    }

    if (out_off >= cap)
        return false;
    out[out_off++] = 0u;
    *out_written = out_off;
    return true;
}

bool MdnsDecodeName(const u8* pkt, usize pkt_len, usize offset, char* out_name, usize out_cap, usize* out_next_offset)
{
    if (pkt == nullptr || out_name == nullptr || out_next_offset == nullptr || out_cap == 0 || offset >= pkt_len)
        return false;

    usize cur = offset;
    usize out_pos = 0;
    usize wire_len = 0; // total expanded RFC 1035 wire length (<= 255)
    usize end_offset = 0;
    bool jumped = false;
    u32 jumps = 0;

    // Track visited pointer positions and targets to reject any compression cycle immediately.
    usize visited_pos[kMdnsMaxCompressionJumps] = {};
    usize visited_target[kMdnsMaxCompressionJumps] = {};

    while (true)
    {
        if (cur >= pkt_len)
            return false;

        const u8 b = pkt[cur];
        const u8 tag = static_cast<u8>(b & 0xC0u);

        if (b == 0u)
        {
            ++wire_len;
            if (wire_len > kMdnsMaxNameLen)
                return false;
            if (!jumped)
                end_offset = cur + 1u;
            break;
        }

        if (tag == 0xC0u)
        {
            // Compression pointer (RFC 1035 §4.1.4) with bounded loop guard.
            if (jumps >= kMdnsMaxCompressionJumps)
                return false;
            if (cur + 1u >= pkt_len)
                return false;

            const usize target = (static_cast<usize>(b & 0x3Fu) << 8) | static_cast<usize>(pkt[cur + 1u]);

            // Reject jumps into the 12-byte DNS header, out-of-bounds, or self-pointer.
            if (target < kMdnsHeaderBytes || target >= pkt_len || target == cur)
                return false;

            // Reject any cycle (jumping to a previously visited pointer site or target).
            for (u32 j = 0; j < jumps; ++j)
            {
                if (visited_pos[j] == target || visited_target[j] == target || visited_pos[j] == cur)
                    return false;
            }

            visited_pos[jumps] = cur;
            visited_target[jumps] = target;
            ++jumps;

            if (!jumped)
            {
                end_offset = cur + 2u;
                jumped = true;
            }
            cur = target;
            continue;
        }

        if (tag != 0u)
        {
            // Reserved/extended label types (0x40 / 0x80) are invalid here.
            return false;
        }

        const usize label_len = static_cast<usize>(b);
        if (label_len > kMdnsMaxLabelLen || label_len > pkt_len - (cur + 1u))
            return false;

        wire_len += 1u + label_len;
        if (wire_len >= kMdnsMaxNameLen)
            return false; // still needs terminating zero byte

        if (out_pos > 0)
        {
            if (out_pos + 1u >= out_cap)
                return false;
            out_name[out_pos++] = '.';
        }
        if (label_len >= out_cap - out_pos)
            return false;

        for (usize j = 0; j < label_len; ++j)
        {
            const u8 ch = pkt[cur + 1u + j];
            if (ch == 0u)
                return false; // embedded NUL inside DNS label
            out_name[out_pos++] = static_cast<char>(ch);
        }
        cur += 1u + label_len;
    }

    if (out_pos >= out_cap)
        return false;
    out_name[out_pos] = '\0';
    *out_next_offset = end_offset;
    return true;
}

bool MdnsEncodePacket(const MdnsPacket& pkt, u8* out, usize cap, usize* out_written)
{
    if (out == nullptr || out_written == nullptr || cap < kMdnsHeaderBytes)
        return false;
    if (pkt.question_count > kMdnsMaxQuestions || pkt.answer_count > kMdnsMaxAnswers ||
        pkt.additional_count > kMdnsMaxAdditionals)
        return false;

    StoreBe16(out + 0u, pkt.header.id);
    StoreBe16(out + 2u, pkt.header.flags);
    StoreBe16(out + 4u, static_cast<u16>(pkt.question_count));
    StoreBe16(out + 6u, static_cast<u16>(pkt.answer_count));
    StoreBe16(out + 8u, 0u); // NSCOUNT = 0
    StoreBe16(out + 10u, static_cast<u16>(pkt.additional_count));

    usize off = kMdnsHeaderBytes;
    usize w = 0;

    for (u32 i = 0; i < pkt.question_count; ++i)
    {
        if (!MdnsEncodeName(pkt.questions[i].name, out + off, cap - off, &w))
            return false;
        off += w;
        if (cap - off < 4u)
            return false;
        StoreBe16(out + off, pkt.questions[i].qtype);
        off += 2u;
        const u16 qclass = static_cast<u16>((pkt.questions[i].qclass & 0x7FFFu) |
                                            (pkt.questions[i].unicast_response ? kMdnsUnicastResponseBit : 0u));
        StoreBe16(out + off, qclass);
        off += 2u;
    }

    for (u32 i = 0; i < pkt.answer_count; ++i)
    {
        if (!EncodeRecord(pkt.answers[i], out + off, cap - off, &w))
            return false;
        off += w;
    }

    for (u32 i = 0; i < pkt.additional_count; ++i)
    {
        if (!EncodeRecord(pkt.additionals[i], out + off, cap - off, &w))
            return false;
        off += w;
    }

    *out_written = off;
    return true;
}

bool MdnsDecodePacket(const u8* buf, usize len, MdnsPacket* out)
{
    if (buf == nullptr || out == nullptr || len < kMdnsHeaderBytes)
        return false;

    ZeroBytes(out, sizeof(MdnsPacket));
    out->header.id = LoadBe16(buf + 0u);
    out->header.flags = LoadBe16(buf + 2u);
    out->header.qdcount = LoadBe16(buf + 4u);
    out->header.ancount = LoadBe16(buf + 6u);
    out->header.nscount = LoadBe16(buf + 8u);
    out->header.arcount = LoadBe16(buf + 10u);

    if (out->header.qdcount > kMdnsMaxQuestions || out->header.ancount > kMdnsMaxAnswers ||
        out->header.arcount > kMdnsMaxAdditionals)
        return false;

    usize off = kMdnsHeaderBytes;

    for (u16 i = 0; i < out->header.qdcount; ++i)
    {
        MdnsQuestion& q = out->questions[out->question_count];
        usize next = 0;
        if (!MdnsDecodeName(buf, len, off, q.name, sizeof(q.name), &next))
            return false;
        off = next;
        if (len - off < 4u)
            return false;
        q.qtype = LoadBe16(buf + off);
        const u16 raw_qclass = LoadBe16(buf + off + 2u);
        q.unicast_response = ((raw_qclass & kMdnsUnicastResponseBit) != 0);
        q.qclass = static_cast<u16>(raw_qclass & 0x7FFFu);
        off += 4u;
        ++out->question_count;
    }

    for (u16 i = 0; i < out->header.ancount; ++i)
    {
        usize next = 0;
        if (!DecodeRecord(buf, len, off, &out->answers[out->answer_count], &next))
            return false;
        off = next;
        ++out->answer_count;
    }

    // Validate and skip any authority records (NSCOUNT).
    for (u16 i = 0; i < out->header.nscount; ++i)
    {
        usize next = 0;
        if (!SkipRecord(buf, len, off, &next))
            return false;
        off = next;
    }

    for (u16 i = 0; i < out->header.arcount; ++i)
    {
        usize next = 0;
        if (!DecodeRecord(buf, len, off, &out->additionals[out->additional_count], &next))
            return false;
        off = next;
        ++out->additional_count;
    }

    return true;
}

bool MdnsBuildQuery(const char* name, u16 qtype, bool unicast_response, u8* out, usize cap, usize* out_written)
{
    if (name == nullptr || out == nullptr || out_written == nullptr || cap < kMdnsHeaderBytes + 5u)
        return false;
    StoreBe16(out + 0u, 0u); // ID = 0
    StoreBe16(out + 2u, 0u); // Flags = 0 (standard query)
    StoreBe16(out + 4u, 1u); // QDCOUNT = 1
    StoreBe16(out + 6u, 0u);
    StoreBe16(out + 8u, 0u);
    StoreBe16(out + 10u, 0u);

    usize name_len = 0;
    if (!MdnsEncodeName(name, out + kMdnsHeaderBytes, cap - kMdnsHeaderBytes, &name_len))
        return false;
    usize off = kMdnsHeaderBytes + name_len;
    if (cap - off < 4u)
        return false;
    StoreBe16(out + off, qtype);
    off += 2u;
    const u16 qclass = static_cast<u16>(kDnsClassIn | (unicast_response ? kMdnsUnicastResponseBit : 0u));
    StoreBe16(out + off, qclass);
    off += 2u;
    *out_written = off;
    return true;
}

// ---------------------------------------------------------------------------
// MdnsResponder
// ---------------------------------------------------------------------------

bool MdnsResponder::Init(const char* hostname, const u8* ipv4, const u8* ipv6)
{
    const char* name = (hostname != nullptr && hostname[0] != '\0') ? hostname : "duetos.local";
    if (!MdnsIsLocalDomain(name))
        return false;
    if (!CopyCString(m_hostname, sizeof(m_hostname), name))
        return false;

    m_has_ipv4 = (ipv4 != nullptr);
    if (m_has_ipv4)
        CopyBytes(m_ipv4, ipv4, 4u);

    m_has_ipv6 = (ipv6 != nullptr);
    if (m_has_ipv6)
        CopyBytes(m_ipv6, ipv6, 16u);

    for (u32 i = 0; i < kMdnsMaxServices; ++i)
        m_services[i] = MdnsServiceEntry{};
    return true;
}

bool MdnsResponder::RegisterService(const char* service_type, const char* instance_name, u16 port, const u8* txt,
                                    u16 txt_len, u16 priority, u16 weight, u32 ttl)
{
    if (service_type == nullptr || instance_name == nullptr || port == 0)
        return false;
    if (!MdnsIsLocalDomain(service_type) || !MdnsIsLocalDomain(instance_name))
        return false;
    if (txt_len > kMdnsMaxTxtLen || (txt_len > 0 && (txt == nullptr || !ValidateTxtRdata(txt, txt_len))))
        return false;

    // Update existing slot if same instance_name, else allocate a free slot.
    u32 slot = kMdnsMaxServices;
    for (u32 i = 0; i < kMdnsMaxServices; ++i)
    {
        if (m_services[i].active && MdnsNamesEqual(m_services[i].instance_name, instance_name))
        {
            slot = i;
            break;
        }
        if (!m_services[i].active && slot == kMdnsMaxServices)
            slot = i;
    }
    if (slot == kMdnsMaxServices)
        return false;

    MdnsServiceEntry entry{};
    if (!CopyCString(entry.service_type, sizeof(entry.service_type), service_type))
        return false;
    if (!CopyCString(entry.instance_name, sizeof(entry.instance_name), instance_name))
        return false;
    entry.port = port;
    entry.priority = priority;
    entry.weight = weight;
    entry.ttl = (ttl == 0) ? kMdnsDefaultServiceTtl : ttl;
    entry.txt_len = txt_len;
    if (txt_len > 0)
        CopyBytes(entry.txt, txt, txt_len);
    entry.active = true;

    m_services[slot] = entry;
    return true;
}

bool MdnsResponder::UnregisterService(const char* instance_name)
{
    if (instance_name == nullptr)
        return false;
    for (u32 i = 0; i < kMdnsMaxServices; ++i)
    {
        if (m_services[i].active && MdnsNamesEqual(m_services[i].instance_name, instance_name))
        {
            m_services[i] = MdnsServiceEntry{};
            return true;
        }
    }
    return false;
}

u32 MdnsResponder::ServiceCount() const
{
    u32 n = 0;
    for (u32 i = 0; i < kMdnsMaxServices; ++i)
    {
        if (m_services[i].active)
            ++n;
    }
    return n;
}

bool MdnsResponder::HandleQuery(const u8* query_pkt, usize query_len, u8* reply_buf, usize reply_cap,
                                usize* out_reply_len) const
{
    return HandleQueryFrom(query_pkt, query_len, kMdnsPort, reply_buf, reply_cap, out_reply_len);
}

bool MdnsResponder::HandleQueryFrom(const u8* query_pkt, usize query_len, u16 src_port, u8* reply_buf, usize reply_cap,
                                    usize* out_reply_len) const
{
    if (query_pkt == nullptr || reply_buf == nullptr || out_reply_len == nullptr || m_hostname[0] == '\0' ||
        query_len < kMdnsHeaderBytes || reply_cap < kMdnsHeaderBytes)
        return false;
    *out_reply_len = 0;

    const u16 flags = LoadBe16(query_pkt + 2u);
    if ((flags & kMdnsFlagResponse) != 0)
        return false; // Ignore responses; only answer queries.
    const u16 qdcount = LoadBe16(query_pkt + 4u);
    if (qdcount == 0 || qdcount > kMdnsMaxQuestions)
        return false;

    // Decode questions into a compact stack array (4 * ~264B = ~1 KiB).
    MdnsQuestion questions[kMdnsMaxQuestions];
    usize qoff = kMdnsHeaderBytes;
    for (u16 qi = 0; qi < qdcount; ++qi)
    {
        usize next = 0;
        if (!MdnsDecodeName(query_pkt, query_len, qoff, questions[qi].name, sizeof(questions[qi].name), &next))
            return false;
        qoff = next;
        if (query_len - qoff < 4u)
            return false;
        questions[qi].qtype = LoadBe16(query_pkt + qoff);
        const u16 raw_qc = LoadBe16(query_pkt + qoff + 2u);
        questions[qi].unicast_response = ((raw_qc & kMdnsUnicastResponseBit) != 0);
        questions[qi].qclass = static_cast<u16>(raw_qc & 0x7FFFu);
        qoff += 4u;
    }

    // Track which answers/additionals to emit with tiny bitmasks (zero large structs on stack!).
    bool ans_host_a = false;
    bool ans_host_aaaa = false;
    bool add_host_a = false;
    bool add_host_aaaa = false;
    u8 ans_meta_svc_mask = 0u;
    u8 ans_ptr_mask = 0u;
    u8 ans_srv_mask = 0u;
    u8 ans_txt_mask = 0u;
    u8 add_srv_mask = 0u;
    u8 add_txt_mask = 0u;

    for (u16 qi = 0; qi < qdcount; ++qi)
    {
        const MdnsQuestion& q = questions[qi];
        if (q.qclass != kDnsClassIn && q.qclass != kDnsTypeAny)
            continue;
        if (!MdnsIsLocalDomain(q.name))
            continue;

        if (MdnsNamesEqual(q.name, m_hostname))
        {
            if (m_has_ipv4 && (q.qtype == kDnsTypeA || q.qtype == kDnsTypeAny))
                ans_host_a = true;
            if (m_has_ipv6 && (q.qtype == kDnsTypeAaaa || q.qtype == kDnsTypeAny))
                ans_host_aaaa = true;
        }

        if ((q.qtype == kDnsTypePtr || q.qtype == kDnsTypeAny) &&
            MdnsNamesEqual(q.name, "_services._dns-sd._udp.local"))
        {
            for (u32 si = 0; si < kMdnsMaxServices; ++si)
            {
                if (m_services[si].active)
                    ans_meta_svc_mask = static_cast<u8>(ans_meta_svc_mask | static_cast<u8>(1u << si));
            }
        }

        for (u32 si = 0; si < kMdnsMaxServices; ++si)
        {
            const MdnsServiceEntry& svc = m_services[si];
            if (!svc.active)
                continue;
            const u8 bit = static_cast<u8>(1u << si);

            if ((q.qtype == kDnsTypePtr || q.qtype == kDnsTypeAny) && MdnsNamesEqual(q.name, svc.service_type))
            {
                ans_ptr_mask = static_cast<u8>(ans_ptr_mask | bit);
                add_srv_mask = static_cast<u8>(add_srv_mask | bit);
                add_txt_mask = static_cast<u8>(add_txt_mask | bit);
                if (m_has_ipv4)
                    add_host_a = true;
                if (m_has_ipv6)
                    add_host_aaaa = true;
            }

            if (MdnsNamesEqual(q.name, svc.instance_name))
            {
                if (q.qtype == kDnsTypeSrv || q.qtype == kDnsTypeAny)
                {
                    ans_srv_mask = static_cast<u8>(ans_srv_mask | bit);
                    if (m_has_ipv4)
                        add_host_a = true;
                    if (m_has_ipv6)
                        add_host_aaaa = true;
                }
                if (q.qtype == kDnsTypeTxt || q.qtype == kDnsTypeAny)
                {
                    ans_txt_mask = static_cast<u8>(ans_txt_mask | bit);
                }
            }
        }
    }

    // Stream encoded records directly into reply_buf using a single reusable MdnsRecord scratch.
    // RFC 6762 6.7: a query from a source port other than 5353 is a legacy
    // unicast query. The reply must echo the query ID and the question
    // section, and every TTL is capped at 10 seconds.
    const bool legacy_unicast = (src_port != kMdnsPort);
    usize off = kMdnsHeaderBytes;
    if (legacy_unicast)
    {
        // Re-encode each question from its decoded form instead of copying the
        // query bytes: a compression pointer in the query may point outside
        // the question section, and the QU bit (QCLASS top bit) has no meaning
        // in a response, so the echoed class is the plain 15-bit class.
        for (u16 qi = 0; qi < qdcount; ++qi)
        {
            usize w = 0;
            if (!MdnsEncodeName(questions[qi].name, reply_buf + off, reply_cap - off, &w))
                return false;
            off += w;
            if (reply_cap - off < 4u)
                return false;
            StoreBe16(reply_buf + off, questions[qi].qtype);
            StoreBe16(reply_buf + off + 2u, questions[qi].qclass);
            off += 4u;
        }
    }
    u16 ancount = 0;
    u16 arcount = 0;
    MdnsRecord rec{};

    auto emit_rec = [&](u16& counter) -> bool
    {
        if (legacy_unicast)
        {
            // RFC 6762 6.7: no cache-flush bit and a TTL of at most 10 seconds
            // in a legacy unicast reply; a conventional resolver would read the
            // top class bit as an unknown class.
            // RED: cache-flush left set
            if (rec.ttl > 10u)
                rec.ttl = 10u;
        }
        usize w = 0;
        if (!EncodeRecord(rec, reply_buf + off, reply_cap - off, &w))
            return false;
        off += w;
        ++counter;
        return true;
    };

    auto emit_host_a = [&](u16& counter) -> bool
    {
        ZeroBytes(&rec, sizeof(rec));
        CopyCString(rec.name, sizeof(rec.name), m_hostname);
        rec.type = kDnsTypeA;
        rec.rclass = kDnsClassIn;
        rec.cache_flush = true;
        rec.ttl = kMdnsDefaultHostTtl;
        CopyBytes(rec.ipv4, m_ipv4, 4u);
        return emit_rec(counter);
    };

    auto emit_host_aaaa = [&](u16& counter) -> bool
    {
        ZeroBytes(&rec, sizeof(rec));
        CopyCString(rec.name, sizeof(rec.name), m_hostname);
        rec.type = kDnsTypeAaaa;
        rec.rclass = kDnsClassIn;
        rec.cache_flush = true;
        rec.ttl = kMdnsDefaultHostTtl;
        CopyBytes(rec.ipv6, m_ipv6, 16u);
        return emit_rec(counter);
    };

    auto emit_srv = [&](const MdnsServiceEntry& svc, u16& counter) -> bool
    {
        ZeroBytes(&rec, sizeof(rec));
        CopyCString(rec.name, sizeof(rec.name), svc.instance_name);
        rec.type = kDnsTypeSrv;
        rec.rclass = kDnsClassIn;
        rec.cache_flush = true;
        rec.ttl = svc.ttl;
        rec.srv_priority = svc.priority;
        rec.srv_weight = svc.weight;
        rec.srv_port = svc.port;
        CopyCString(rec.target, sizeof(rec.target), m_hostname);
        return emit_rec(counter);
    };

    auto emit_txt = [&](const MdnsServiceEntry& svc, u16& counter) -> bool
    {
        ZeroBytes(&rec, sizeof(rec));
        CopyCString(rec.name, sizeof(rec.name), svc.instance_name);
        rec.type = kDnsTypeTxt;
        rec.rclass = kDnsClassIn;
        rec.cache_flush = true;
        rec.ttl = svc.ttl;
        rec.txt_len = svc.txt_len;
        if (svc.txt_len > 0)
            CopyBytes(rec.txt, svc.txt, svc.txt_len);
        return emit_rec(counter);
    };

    // Answers section.
    if (ans_host_a && !emit_host_a(ancount))
        return false;
    if (ans_host_aaaa && !emit_host_aaaa(ancount))
        return false;

    for (u32 si = 0; si < kMdnsMaxServices; ++si)
    {
        if ((ans_meta_svc_mask & static_cast<u8>(1u << si)) == 0)
            continue;
        // Deduplicate identical service_type entries.
        bool dup = false;
        for (u32 pj = 0; pj < si; ++pj)
        {
            if ((ans_meta_svc_mask & static_cast<u8>(1u << pj)) != 0 &&
                MdnsNamesEqual(m_services[pj].service_type, m_services[si].service_type))
            {
                dup = true;
                break;
            }
        }
        if (dup)
            continue;
        ZeroBytes(&rec, sizeof(rec));
        CopyCString(rec.name, sizeof(rec.name), "_services._dns-sd._udp.local");
        rec.type = kDnsTypePtr;
        rec.rclass = kDnsClassIn;
        rec.cache_flush = false;
        rec.ttl = m_services[si].ttl;
        CopyCString(rec.target, sizeof(rec.target), m_services[si].service_type);
        if (!emit_rec(ancount))
            return false;
    }

    for (u32 si = 0; si < kMdnsMaxServices; ++si)
    {
        const u8 bit = static_cast<u8>(1u << si);
        if ((ans_ptr_mask & bit) != 0)
        {
            ZeroBytes(&rec, sizeof(rec));
            CopyCString(rec.name, sizeof(rec.name), m_services[si].service_type);
            rec.type = kDnsTypePtr;
            rec.rclass = kDnsClassIn;
            rec.cache_flush = false; // Shared record per RFC 6762 §10.2
            rec.ttl = m_services[si].ttl;
            CopyCString(rec.target, sizeof(rec.target), m_services[si].instance_name);
            if (!emit_rec(ancount))
                return false;
        }
        if ((ans_srv_mask & bit) != 0 && !emit_srv(m_services[si], ancount))
            return false;
        if ((ans_txt_mask & bit) != 0 && !emit_txt(m_services[si], ancount))
            return false;
    }

    if (ancount == 0)
        return false;

    // Additional records section (avoid repeating records already emitted as answers,
    // and cap at kMdnsMaxAdditionals so MdnsDecodePacket can always parse the reply).
    for (u32 si = 0; si < kMdnsMaxServices && arcount < kMdnsMaxAdditionals; ++si)
    {
        const u8 bit = static_cast<u8>(1u << si);
        if ((add_srv_mask & bit) != 0 && (ans_srv_mask & bit) == 0 && arcount < kMdnsMaxAdditionals &&
            !emit_srv(m_services[si], arcount))
            return false;
        if ((add_txt_mask & bit) != 0 && (ans_txt_mask & bit) == 0 && arcount < kMdnsMaxAdditionals &&
            !emit_txt(m_services[si], arcount))
            return false;
    }
    if (add_host_a && !ans_host_a && arcount < kMdnsMaxAdditionals && !emit_host_a(arcount))
        return false;
    if (add_host_aaaa && !ans_host_aaaa && arcount < kMdnsMaxAdditionals && !emit_host_aaaa(arcount))
        return false;

    // Fill 12-byte mDNS response header (QR=1, AA=1). Multicast replies carry
    // ID=0 and no questions; legacy-unicast replies echo both (RFC 6762 6.7).
    StoreBe16(reply_buf + 0u, legacy_unicast ? LoadBe16(query_pkt + 0u) : static_cast<u16>(0u));
    StoreBe16(reply_buf + 2u, kMdnsResponseFlags);
    StoreBe16(reply_buf + 4u, legacy_unicast ? qdcount : static_cast<u16>(0u));
    StoreBe16(reply_buf + 6u, ancount);
    StoreBe16(reply_buf + 8u, 0u);
    StoreBe16(reply_buf + 10u, arcount);

    *out_reply_len = off;
    return true;
}

} // namespace duetos::net::mdns
