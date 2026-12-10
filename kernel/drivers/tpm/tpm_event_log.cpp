#include "drivers/tpm/tpm_event_log.h"

#include "crypto/wipe.h"

namespace duetos::drivers::tpm
{

namespace
{

constexpr u32 kLegacyHeaderBytes = 32u;    // pcrIndex + eventType + SHA-1 digest[20] + eventSize
constexpr u32 kSpecIdFixedBytes = 28u;     // signature..numberOfAlgorithms
constexpr u32 kEvent2HeaderBytes = 12u;    // pcrIndex + eventType + digest count
constexpr u32 kMaxDigestBytes = 64u;       // SHA-512 is the largest TPM 2.0 bank
constexpr u32 kStartupLocalityBytes = 17u; // "StartupLocality\0" + locality

constexpr u8 kSpecIdSignature[kTcgSpecIdSignatureBytes] = {'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ',
                                                           'E', 'v', 'e', 'n', 't', '0', '3', '\0'};
constexpr u8 kStartupLocalitySignature[16] = {'S', 't', 'a', 'r', 't', 'u', 'p', 'L',
                                              'o', 'c', 'a', 'l', 'i', 't', 'y', '\0'};

u16 Le16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8u));
}

u32 Le32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

bool BytesEqual(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0u; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

bool AllBytesAre(const u8* p, u32 n, u8 v)
{
    for (u32 i = 0u; i < n; ++i)
    {
        if (p[i] != v)
        {
            return false;
        }
    }
    return true;
}

struct AlgSize
{
    u16 alg;
    u16 size;
};

} // namespace

const char* TcgLogStatusName(TcgLogStatus status)
{
    switch (status)
    {
    case TcgLogStatus::Ok:
        return "ok";
    case TcgLogStatus::InvalidArgument:
        return "invalid-argument";
    case TcgLogStatus::NotCryptoAgile:
        return "not-crypto-agile";
    case TcgLogStatus::NoSha256Bank:
        return "no-sha256-bank";
    case TcgLogStatus::Truncated:
        return "truncated";
    case TcgLogStatus::Malformed:
        return "malformed";
    case TcgLogStatus::TooManyEvents:
        return "too-many-events";
    case TcgLogStatus::InvalidPcrIndex:
        return "invalid-pcr-index";
    }
    return "<unknown>";
}

TcgLogStatus TpmParseTcg2EventLog(const u8* log, u32 len, TpmEventLogEntry* out, u32 out_cap, TcgLogParseInfo* out_info)
{
    if (out_info != nullptr)
    {
        *out_info = TcgLogParseInfo{};
    }
    if (log == nullptr || out_info == nullptr || (out == nullptr && out_cap != 0u))
    {
        return TcgLogStatus::InvalidArgument;
    }

    u32 written = 0u;
    auto fail = [&](TcgLogStatus st) -> TcgLogStatus
    {
        if (written != 0u)
        {
            crypto::VolatileZero(out, static_cast<u64>(written) * sizeof(TpmEventLogEntry));
        }
        *out_info = TcgLogParseInfo{};
        return st;
    };

    // --- First event: legacy TCG_PCR_EVENT carrying the Spec ID event. ---
    if (len < kLegacyHeaderBytes)
    {
        return fail(TcgLogStatus::NotCryptoAgile);
    }
    if (Le32(log) != 0u || Le32(log + 4u) != kTcgEvNoAction || !AllBytesAre(log + 8u, 20u, 0u))
    {
        return fail(TcgLogStatus::NotCryptoAgile);
    }
    const u32 spec_size = Le32(log + 28u);
    if (spec_size > len - kLegacyHeaderBytes)
    {
        return fail(TcgLogStatus::Truncated);
    }
    const u8* spec = log + kLegacyHeaderBytes;
    if (spec_size < kSpecIdFixedBytes || !BytesEqual(spec, kSpecIdSignature, kTcgSpecIdSignatureBytes))
    {
        return fail(TcgLogStatus::NotCryptoAgile);
    }
    const u8 version_major = spec[21];
    const u8 uintn_size = spec[23];
    if (version_major != 2u || (uintn_size != 1u && uintn_size != 2u))
    {
        return fail(TcgLogStatus::NotCryptoAgile);
    }
    const u32 alg_count = Le32(spec + 24u);
    if (alg_count == 0u || alg_count > kTcgMaxSpecAlgorithms)
    {
        return fail(TcgLogStatus::Malformed);
    }
    // alg_count <= 16, so this sum cannot overflow.
    const u32 alg_table_end = kSpecIdFixedBytes + alg_count * 4u;
    if (spec_size < alg_table_end + 1u)
    {
        return fail(TcgLogStatus::Malformed);
    }
    AlgSize algs[kTcgMaxSpecAlgorithms] = {};
    bool have_sha256 = false;
    for (u32 i = 0u; i < alg_count; ++i)
    {
        const u8* a = spec + kSpecIdFixedBytes + i * 4u;
        algs[i].alg = Le16(a);
        algs[i].size = Le16(a + 2u);
        if (algs[i].size == 0u || algs[i].size > kMaxDigestBytes)
        {
            return fail(TcgLogStatus::Malformed);
        }
        for (u32 j = 0u; j < i; ++j)
        {
            if (algs[j].alg == algs[i].alg)
            {
                return fail(TcgLogStatus::Malformed);
            }
        }
        if (algs[i].alg == kTcgAlgSha256)
        {
            if (algs[i].size != kTpmMeasureDigestBytes)
            {
                return fail(TcgLogStatus::Malformed);
            }
            have_sha256 = true;
        }
    }
    const u32 vendor_size = spec[alg_table_end];
    if (alg_table_end + 1u + vendor_size != spec_size)
    {
        return fail(TcgLogStatus::Malformed);
    }
    if (!have_sha256)
    {
        return fail(TcgLogStatus::NoSha256Bank);
    }

    TcgLogParseInfo info{};
    info.algorithm_count = alg_count;
    info.no_action_events = 1u;

    // --- Crypto-agile TCG_PCR_EVENT2 records. `off` <= len throughout. ---
    u32 off = kLegacyHeaderBytes + spec_size;
    while (len - off >= 8u)
    {
        const u32 pcr = Le32(log + off);
        const u32 type = Le32(log + off + 4u);
        if ((pcr == 0u && type == 0u) || (pcr == 0xFFFFFFFFu && type == 0xFFFFFFFFu))
        {
            break; // unused tail of the log area
        }
        if (len - off < kEvent2HeaderBytes)
        {
            return fail(TcgLogStatus::Truncated);
        }
        const u32 digest_count = Le32(log + off + 8u);
        if (digest_count == 0u || digest_count > alg_count)
        {
            return fail(TcgLogStatus::Malformed);
        }
        u32 p = off + kEvent2HeaderBytes;
        const u8* sha256 = nullptr;
        u32 seen_mask = 0u;
        for (u32 c = 0u; c < digest_count; ++c)
        {
            if (len - p < 2u)
            {
                return fail(TcgLogStatus::Truncated);
            }
            const u16 alg = Le16(log + p);
            u32 idx = alg_count;
            for (u32 k = 0u; k < alg_count; ++k)
            {
                if (algs[k].alg == alg)
                {
                    idx = k;
                    break;
                }
            }
            if (idx == alg_count || (seen_mask & (1u << idx)) != 0u)
            {
                return fail(TcgLogStatus::Malformed);
            }
            seen_mask |= (1u << idx);
            const u32 dsize = algs[idx].size;
            if (len - p - 2u < dsize)
            {
                return fail(TcgLogStatus::Truncated);
            }
            if (alg == kTcgAlgSha256)
            {
                sha256 = log + p + 2u;
            }
            p += 2u + dsize;
        }
        if (len - p < 4u)
        {
            return fail(TcgLogStatus::Truncated);
        }
        const u32 event_size = Le32(log + p);
        p += 4u;
        if (event_size > len - p)
        {
            return fail(TcgLogStatus::Truncated);
        }
        const u8* event = log + p;
        p += event_size;

        if (pcr >= kTpmMeasurePcrCount)
        {
            return fail(TcgLogStatus::InvalidPcrIndex);
        }
        if (type == kTcgEvNoAction)
        {
            ++info.no_action_events;
            if (pcr == 0u && event_size == kStartupLocalityBytes &&
                BytesEqual(event, kStartupLocalitySignature, sizeof(kStartupLocalitySignature)))
            {
                const u8 locality = event[16];
                if (info.has_startup_locality || (locality != 0u && locality != 3u && locality != 4u))
                {
                    return fail(TcgLogStatus::Malformed);
                }
                info.startup_locality = locality;
                info.has_startup_locality = true;
            }
        }
        else
        {
            if (sha256 == nullptr)
            {
                return fail(TcgLogStatus::Malformed);
            }
            if (written >= out_cap)
            {
                return fail(TcgLogStatus::TooManyEvents);
            }
            TpmEventLogEntry& e = out[written];
            e.pcr_index = pcr;
            e.event_type = type;
            for (u32 b = 0u; b < kTpmMeasureDigestBytes; ++b)
            {
                e.digest[b] = sha256[b];
            }
            e.event_size = event_size;
            ++written;
        }
        off = p;
    }

    info.extend_events = written;
    info.bytes_consumed = off;
    *out_info = info;
    return TcgLogStatus::Ok;
}

} // namespace duetos::drivers::tpm
