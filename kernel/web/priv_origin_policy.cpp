#include "web/priv_origin_policy.h"

#include "loader/firmware_package.h"
#include "web/priv_origin_policy_trust.h"

/*
 * Pure parse / authenticate / match for the signed privileged-origin policy
 * (DP-22). No globals, no heap, no logging: the loader TU
 * (priv_origin_policy_load.cpp) owns the active policy and the diagnostics.
 *
 * Order of checks: size ceiling -> DUETFWPK envelope + SHA-256 + FWSG RSA
 * verify (FwPackageParse, the firmware trust set) -> signature REQUIRED ->
 * signer is THE privileged-origin root for this build (kPrivOriginTrustRoot)
 * -> exact layout (no unsigned gap, no trailing bytes) -> type tag -> payload
 * table. Nothing in the payload is interpreted before the signature over it
 * has verified.
 */

namespace duetos::web::priv
{
using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u8;
namespace ab = duetos::apps::browser::priv;

namespace
{
constexpr u8 kPayloadMagic[8] = {'D', 'U', 'E', 'T', 'P', 'O', 'L', '1'};
constexpr u32 kEnvelopeHeaderBytes = core::kDuetFwPackageHeaderBytes; // 160
constexpr u32 kTrailerHeaderBytes = 16;                               // FWSG header
// Smallest acceptable file: envelope + one-entry payload + trailer header +
// at least one signature byte (FwPackageParse pins the exact width).
constexpr u32 kPolicyFileMinBytes =
    kEnvelopeHeaderBytes + kPolicyHeaderBytes + kPolicyEntryBytes + kTrailerHeaderBytes + 1u;

// Entry field offsets (see the wiki wire-format table).
constexpr u32 kEntHost = 0;
constexpr u32 kEntPrefix = 64;
constexpr u32 kEntPort = 96;
constexpr u32 kEntBindings = 98;
constexpr u32 kEntPinCount = 100;
constexpr u32 kEntReserved = 101;
constexpr u32 kEntPins = 104;

u16 Le16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8));
}

u32 Le32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

bool StrEq(const char* a, const char* b)
{
    u32 i = 0;
    for (; a[i] != '\0' && b[i] != '\0'; ++i)
        if (a[i] != b[i])
            return false;
    return a[i] == b[i];
}

bool AllZero(const u8* p, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        if (p[i] != 0u)
            return false;
    return true;
}

// Copy a NUL-padded fixed field into `dst` (cap >= n + 1). Returns the string
// length, or -1 if a non-NUL byte follows the first NUL (no hidden tails).
i32 CopyPadded(const u8* src, u32 n, char* dst)
{
    u32 len = 0;
    while (len < n && src[len] != 0u)
    {
        dst[len] = static_cast<char>(src[len]);
        ++len;
    }
    dst[len] = '\0';
    if (!AllZero(src + len, n - len))
        return -1;
    return static_cast<i32>(len);
}

// Lowercase DNS host: [a-z0-9.-], no empty label, no leading/trailing '-' in
// a label. Uppercase is refused (the browser folds the live host to
// lowercase, so an uppercase rule could never match and is a policy bug).
bool HostValid(const char* h, u32 len)
{
    if (len == 0u)
        return false;
    u32 labelLen = 0;
    for (u32 i = 0; i < len; ++i)
    {
        const char c = h[i];
        if (c == '.')
        {
            if (labelLen == 0u || h[i - 1u] == '-')
                return false;
            labelLen = 0;
            continue;
        }
        const bool alnum = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (!alnum && c != '-')
            return false;
        if (c == '-' && labelLen == 0u)
            return false;
        ++labelLen;
    }
    return labelLen != 0u && h[len - 1u] != '-';
}

// Path prefix: starts '/', unreserved URL chars + '/', no empty / dot
// segments, no trailing '/' unless the prefix is exactly "/".
bool PrefixValid(const char* p, u32 len)
{
    if (len == 0u || p[0] != '/')
        return false;
    if (len == 1u)
        return true;
    if (p[len - 1u] == '/')
        return false;
    u32 segStart = 1u;
    for (u32 i = 1u; i <= len; ++i)
    {
        const char c = (i < len) ? p[i] : '/';
        if (c == '/')
        {
            const u32 segLen = i - segStart;
            if (segLen == 0u)
                return false;
            if ((segLen == 1u && p[segStart] == '.') || (segLen == 2u && p[segStart] == '.' && p[segStart + 1u] == '.'))
                return false;
            segStart = i + 1u;
            continue;
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                        c == '.' || c == '_' || c == '~';
        if (!ok)
            return false;
    }
    return true;
}

u32 Append(char* dst, u32 pos, u32 cap, const char* s)
{
    for (u32 i = 0; s[i] != '\0' && pos + 1u < cap; ++i)
        dst[pos++] = s[i];
    dst[pos] = '\0';
    return pos;
}

u32 AppendU32(char* dst, u32 pos, u32 cap, u32 v)
{
    char rev[10] = {};
    u32 nd = 0;
    do
    {
        rev[nd++] = static_cast<char>('0' + v % 10u);
        v /= 10u;
    } while (v != 0u && nd < sizeof(rev));
    char digits[11] = {};
    for (u32 i = 0; i < nd; ++i)
        digits[i] = rev[nd - 1u - i];
    return Append(dst, pos, cap, digits);
}

void BuildLabel(PolicyOrigin& o)
{
    const u32 cap = sizeof(o.label);
    u32 pos = Append(o.label, 0u, cap, "https://");
    pos = Append(o.label, pos, cap, o.host);
    if (o.port != 443u)
    {
        pos = Append(o.label, pos, cap, ":");
        pos = AppendU32(o.label, pos, cap, o.port);
    }
    Append(o.label, pos, cap, o.prefix);
}

PolicyStatus ParseEntry(const u8* e, PolicyOrigin& o)
{
    const i32 hostLen = CopyPadded(e + kEntHost, kPolicyHostBytes, o.host);
    if (hostLen < 0 || !HostValid(o.host, static_cast<u32>(hostLen)))
        return PolicyStatus::BadEntry;
    const i32 prefixLen = CopyPadded(e + kEntPrefix, kPolicyPrefixBytes, o.prefix);
    if (prefixLen < 0 || !PrefixValid(o.prefix, static_cast<u32>(prefixLen)))
        return PolicyStatus::BadEntry;
    o.port = Le16(e + kEntPort);
    if (o.port == 0u)
        return PolicyStatus::BadEntry;
    o.bindings = Le16(e + kEntBindings);
    if (o.bindings == 0u || (o.bindings & static_cast<u16>(~kPolicyCapMask)) != 0u)
        return PolicyStatus::BadEntry;
    const u32 pinCount = e[kEntPinCount];
    if (pinCount == 0u || pinCount > ab::kMaxSpkiPins || !AllZero(e + kEntReserved, kEntPins - kEntReserved))
        return PolicyStatus::BadEntry;
    for (u32 i = 0; i < ab::kMaxSpkiPins; ++i)
    {
        const u8* src = e + kEntPins + i * 32u;
        if (i >= pinCount)
        {
            if (!AllZero(src, 32u)) // unused pin slots must be empty
                return PolicyStatus::BadEntry;
            continue;
        }
        for (u32 b = 0; b < 32u; ++b)
            o.pins.pins[i].sha256[b] = src[b];
        if (ab::SpkiPinIsPlaceholder(o.pins.pins[i]))
            return PolicyStatus::BadEntry;
    }
    o.pins.count = pinCount;
    BuildLabel(o);
    return PolicyStatus::Ok;
}

// Do two prefixes of the same host+port overlap, i.e. could one URL path
// match both? Prefixes are validated (start '/', no trailing '/' except "/"),
// and a rule matches a path equal to its prefix or continuing it at a '/'
// boundary, so they overlap iff one equals the other or is a boundary prefix
// of it ("/" overlaps everything).
bool PrefixesOverlap(const char* a, const char* b)
{
    u32 i = 0;
    while (a[i] != '\0' && a[i] == b[i])
        ++i;
    if (a[i] == '\0' && b[i] == '\0')
        return true; // equal
    const char* longer = (a[i] == '\0') ? b : (b[i] == '\0') ? a : nullptr;
    if (longer == nullptr)
        return false; // they diverge before either ends
    // The shorter one is a byte prefix of the longer: overlap iff it ends at
    // a segment boundary of the longer (or is the root "/").
    return i == 1u || longer[i] == '/';
}

PolicyStatus Reject(PrivOriginPolicy* out, PolicyStatus s)
{
    *out = PrivOriginPolicy{};
    return s;
}
} // namespace

static_assert(kEntPins + ab::kMaxSpkiPins * 32u == kPolicyEntryBytes, "policy entry layout");
static_assert(kPolicyHeaderBytes + kPolicyMaxOrigins * kPolicyEntryBytes + kEnvelopeHeaderBytes + 16u + 512u <=
                  kPolicyFileMaxBytes,
              "policy file ceiling must admit a full table with an RSA-4096 trailer");

const char* PolicyStatusName(PolicyStatus s)
{
    switch (s)
    {
    case PolicyStatus::Ok:
        return "ok";
    case PolicyStatus::Missing:
        return "missing";
    case PolicyStatus::ReadError:
        return "read-error";
    case PolicyStatus::BadSize:
        return "bad-size";
    case PolicyStatus::BadEnvelope:
        return "bad-envelope";
    case PolicyStatus::Unsigned:
        return "unsigned";
    case PolicyStatus::BadSignature:
        return "bad-signature";
    case PolicyStatus::WrongType:
        return "wrong-type";
    case PolicyStatus::BadLayout:
        return "bad-layout";
    case PolicyStatus::BadPayload:
        return "bad-payload";
    case PolicyStatus::BadEntry:
        return "bad-entry";
    case PolicyStatus::Rollback:
        return "rollback";
    case PolicyStatus::FeatureOff:
        return "feature-off";
    case PolicyStatus::UntrustedKey:
        return "untrusted-key";
    }
    return "?";
}

PolicyStatus PrivOriginPolicyParse(const u8* blob, u32 size, u32 minVersion, PrivOriginPolicy* out)
{
    if (out == nullptr)
        return PolicyStatus::BadSize;
    *out = PrivOriginPolicy{};
    if (blob == nullptr || size < kPolicyFileMinBytes || size > kPolicyFileMaxBytes)
        return PolicyStatus::BadSize;

    // 1. Envelope + payload digest + trust-root signature (firmware path).
    core::FwPackageParsed pkg{};
    const auto parsed = core::FwPackageParse(blob, size, &pkg);
    if (!parsed.has_value())
    {
        return Reject(out, parsed.error() == core::ErrorCode::PermissionDenied ? PolicyStatus::BadSignature
                                                                               : PolicyStatus::BadEnvelope);
    }
    // 2. Signature is REQUIRED regardless of DUETOS_FW_REQUIRE_SIGNATURE.
    if (!pkg.has_signature)
        return Reject(out, PolicyStatus::Unsigned);
    if (!pkg.signature_verified)
        return Reject(out, PolicyStatus::BadSignature);
    // 2b. Bind the signer. FwPackageParse accepted ANY firmware root; a policy
    // must be signed by the single privileged-origin root of this build. In a
    // release build that is the production root or nothing, never the dev key
    // (priv_origin_policy_trust.h static_asserts it). The trailer's pubkey_id
    // is not itself signed, but it only selects the verifying key: ids are
    // unique, so id == root id means the RSA verify above used that root.
    if (kPrivOriginTrustRoot == nullptr || pkg.signature_pubkey_id != kPrivOriginTrustRoot->pubkey_id)
        return Reject(out, PolicyStatus::UntrustedKey);

    // 3. Exact layout. The FWSG signature covers header[0..160) + payload, so
    // any gap between the header and the payload, or any byte after the
    // trailer, would be unauthenticated. Refuse both.
    const u32 headerBytes = Le16(blob + 10);
    const u32 payloadOff = Le32(blob + 20);
    if (headerBytes != kEnvelopeHeaderBytes || payloadOff != kEnvelopeHeaderBytes ||
        pkg.payload != blob + kEnvelopeHeaderBytes)
        return Reject(out, PolicyStatus::BadLayout);
    const u32 sigOff = kEnvelopeHeaderBytes + pkg.payload_size; // FwPackageParse bounded this by size
    if (size - sigOff < kTrailerHeaderBytes)
        return Reject(out, PolicyStatus::BadLayout);
    const u32 sigLen = Le16(blob + sigOff + 10u);
    if (size - sigOff - kTrailerHeaderBytes != sigLen)
        return Reject(out, PolicyStatus::BadLayout);
    // The FWSG reserved field (trailer offset 14) is not covered by the
    // signature and FwPackageParse does not check it. Pin it to zero so a
    // signed policy has exactly one valid byte encoding.
    if (Le16(blob + sigOff + 14u) != 0u)
        return Reject(out, PolicyStatus::BadLayout);

    // 4. Type tag: a signed firmware image is not a policy.
    if (pkg.family != core::FwPackageFamily::Unknown || pkg.source_kind != core::FwPackageSourceKind::Unknown ||
        pkg.flags != 0u || !StrEq(pkg.short_name, kPolicyTypeTag))
        return Reject(out, PolicyStatus::WrongType);

    // 5. Payload header.
    const u8* p = pkg.payload;
    const u32 n = pkg.payload_size;
    if (n < kPolicyHeaderBytes)
        return Reject(out, PolicyStatus::BadPayload);
    for (u32 i = 0; i < sizeof(kPayloadMagic); ++i)
        if (p[i] != kPayloadMagic[i])
            return Reject(out, PolicyStatus::BadPayload);
    const u32 formatVersion = Le16(p + 8);
    const u32 count = Le16(p + 10);
    const u32 version = Le32(p + 12);
    if (formatVersion != kPolicyFormatVersion || count == 0u || count > kPolicyMaxOrigins || version == 0u ||
        !AllZero(p + 16, kPolicyHeaderBytes - 16u) || n != kPolicyHeaderBytes + count * kPolicyEntryBytes)
        return Reject(out, PolicyStatus::BadPayload);
    if (version < minVersion)
        return Reject(out, PolicyStatus::Rollback);

    // 6. Entries.
    for (u32 i = 0; i < count; ++i)
    {
        PolicyOrigin& o = out->origins[i];
        const PolicyStatus st = ParseEntry(p + kPolicyHeaderBytes + i * kPolicyEntryBytes, o);
        if (st != PolicyStatus::Ok)
            return Reject(out, st);
        for (u32 j = 0; j < i; ++j)
        {
            // Same host+port with overlapping prefixes (incl. duplicates):
            // one URL could match two entries with different bindings, so
            // which bindings apply would hinge on file order. Refuse it.
            const PolicyOrigin& prev = out->origins[j];
            if (prev.port == o.port && StrEq(prev.host, o.host) && PrefixesOverlap(prev.prefix, o.prefix))
                return Reject(out, PolicyStatus::BadEntry);
        }
    }
    out->version = version;
    out->count = count;
    out->valid = true;
    return PolicyStatus::Ok;
}

PolicyStatus PrivOriginPolicyFromImage(const u8* blob, u32 size, PrivOriginPolicy* out)
{
    if (out == nullptr)
        return PolicyStatus::ReadError;
    *out = PrivOriginPolicy{};
    if (blob == nullptr || size == 0u)
        return PolicyStatus::Missing;
    return PrivOriginPolicyParse(blob, size, kPolicyMinVersion, out);
}

i32 PrivOriginPolicyMatch(const PrivOriginPolicy& policy, const ab::OriginCheck& c, bool lexicalOnly, u16* outBindings)
{
    if (!policy.valid || policy.count == 0u || policy.count > kPolicyMaxOrigins)
        return -1;
    for (u32 i = 0; i < policy.count; ++i)
    {
        const PolicyOrigin& o = policy.origins[i];
        const ab::OriginRule rule{o.host, o.prefix, o.port, &o.pins};
        const bool hit = lexicalOnly ? ab::OriginMatchesRuleLexical(c, rule) : ab::OriginMatchesRule(c, rule);
        if (hit)
        {
            if (outBindings != nullptr)
                *outBindings = o.bindings;
            return static_cast<i32>(i);
        }
    }
    return -1;
}

bool PrivOriginPolicyDescribe(const PolicyOrigin& o, u16 bindings, char* origin, u32 originCap, char* words,
                              u32 wordsCap)
{
    if (origin == nullptr || originCap == 0u || words == nullptr || wordsCap == 0u)
        return false;
    // Exact origin, port always explicit (the label omits :443).
    u32 pos = Append(origin, 0u, originCap, "https://");
    pos = Append(origin, pos, originCap, o.host);
    pos = Append(origin, pos, originCap, ":");
    pos = AppendU32(origin, pos, originCap, o.port);
    pos = Append(origin, pos, originCap, o.prefix);
    bool fits = pos + 1u < originCap;

    struct Word
    {
        u16 bit;
        const char* text;
    };
    constexpr Word kWords[] = {
        {kPolicyCapFsRead, "read files"},         {kPolicyCapFsWrite, "write files"},
        {kPolicyCapProcSpawn, "start programs"},  {kPolicyCapKernelRead, "read kernel state"},
        {kPolicyCapNet, "make network requests"},
    };
    static_assert(sizeof(kWords) / sizeof(kWords[0]) == 5u && kPolicyCapMask == 0x1Fu,
                  "every binding class needs words in the confirm dialog");
    u32 wpos = 0;
    words[0] = '\0';
    for (const Word& w : kWords)
    {
        if ((bindings & w.bit) == 0u)
            continue;
        if (wpos != 0u)
            wpos = Append(words, wpos, wordsCap, ", ");
        wpos = Append(words, wpos, wordsCap, w.text);
    }
    if (wpos == 0u)
        wpos = Append(words, 0u, wordsCap, "nothing");
    fits = fits && wpos + 1u < wordsCap;
    return fits;
}

} // namespace duetos::web::priv
