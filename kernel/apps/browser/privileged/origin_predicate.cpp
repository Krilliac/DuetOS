#include "apps/browser/privileged/origin_predicate.h"

namespace duetos::apps::browser::priv
{
using duetos::u32;
using duetos::u8;

namespace
{
bool StrEq(const char* a, const char* b)
{
    u32 i = 0;
    for (; a[i] != '\0' && b[i] != '\0'; ++i)
        if (a[i] != b[i])
            return false;
    return a[i] == b[i];
}

bool ParseHexNibble(char c, u8* out)
{
    if (c >= '0' && c <= '9')
    {
        *out = static_cast<u8>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f')
    {
        *out = static_cast<u8>(10u + static_cast<u8>(c - 'a'));
        return true;
    }
    if (c >= 'A' && c <= 'F')
    {
        *out = static_cast<u8>(10u + static_cast<u8>(c - 'A'));
        return true;
    }
    return false;
}

bool IsDotSegment(const char* seg, u32 len)
{
    return (len == 1u && seg[0] == '.') || (len == 2u && seg[0] == '.' && seg[1] == '.');
}

// True iff `path` starts with `prefix` at a segment boundary AND the whole
// path component is free of escapes that could normalize out of the prefix.
bool PathMatchesPrefix(const char* path, const char* prefix)
{
    if (prefix == nullptr || prefix[0] != '/')
        return false;
    u32 n = 0;
    for (; prefix[n] != '\0'; ++n)
    {
        if (path[n] != prefix[n])
            return false;
    }
    // Segment boundary: "/code" must not accept "/codegen". A prefix that
    // ends in '/' (only "/" itself passes the policy parser) is its own
    // boundary.
    if (prefix[n - 1u] != '/')
    {
        const char next = path[n];
        if (next != '\0' && next != '/' && next != '?' && next != '#')
            return false;
    }

    // Scan the path component (before '?' or '#') and fail closed on any
    // dot-segment (`/.` or `/..`), backslash, control/non-ASCII char, or
    // percent-encoded separator/dot (`%2e`, `%2f`, `%5c`, `%00`) that could
    // normalize out of the prefix.
    u32 segStart = 0u;
    u32 i = 0u;
    for (; path[i] != '\0' && path[i] != '?' && path[i] != '#'; ++i)
    {
        const char c = path[i];
        const u8 uc = static_cast<u8>(c);
        if (uc <= 0x20u || uc >= 0x7Fu || c == '\\')
            return false;
        if (c == '%')
        {
            u8 hi = 0u;
            u8 lo = 0u;
            if (!ParseHexNibble(path[i + 1u], &hi) || !ParseHexNibble(path[i + 2u], &lo))
                return false;
            const u8 decoded = static_cast<u8>((hi << 4u) | lo);
            if (decoded == '.' || decoded == '/' || decoded == '\\' || decoded == 0x00u)
                return false;
            i += 2u;
            continue;
        }
        if (c == '/')
        {
            if (IsDotSegment(&path[segStart], i - segStart))
                return false;
            segStart = i + 1u;
        }
    }
    // Final path segment before '\0', '?', or '#'.
    return !IsDotSegment(&path[segStart], i - segStart);
}

bool PinEqConstTime(const SpkiPin& a, const SpkiPin& b)
{
    volatile u8 diff = 0;
    for (u32 i = 0; i < 32u; ++i)
        diff = static_cast<u8>(diff | static_cast<u8>(a.sha256[i] ^ b.sha256[i]));
    return diff == 0u;
}

bool PinIsUniformByte(const SpkiPin& pin, u8 val)
{
    volatile u8 diff = 0;
    for (u32 i = 0; i < 32u; ++i)
        diff = static_cast<u8>(diff | static_cast<u8>(pin.sha256[i] ^ val));
    return diff == 0u;
}
} // namespace

bool SpkiPinIsAllZero(const SpkiPin& pin)
{
    return PinIsUniformByte(pin, 0x00u);
}

bool SpkiPinIsPlaceholder(const SpkiPin& pin)
{
    return PinIsUniformByte(pin, 0x00u) || PinIsUniformByte(pin, 0xFFu) || PinIsUniformByte(pin, 0xA5u);
}

bool LeafPinMatchesSet(const SpkiPin& leaf, const SpkiPinSet& set)
{
    if (set.count == 0u || set.count > kMaxSpkiPins)
        return false;
    if (SpkiPinIsPlaceholder(leaf))
        return false;
    bool matched = false;
    for (u32 i = 0; i < set.count; ++i)
    {
        if (!SpkiPinIsPlaceholder(set.pins[i]) && PinEqConstTime(leaf, set.pins[i]))
            matched = true;
    }
    return matched;
}

bool OriginMatchesRuleLexical(const OriginCheck& c, const OriginRule& r)
{
    if (c.scheme == nullptr || c.host == nullptr || c.path == nullptr)
        return false;
    if (r.host == nullptr || r.host[0] == '\0' || r.port == 0u)
        return false;
    if (!StrEq(c.scheme, "https"))
        return false;
    if (c.port != r.port)
        return false;
    if (!StrEq(c.host, r.host)) // exact: no subdomain, no other host
        return false;
    return PathMatchesPrefix(c.path, r.pathPrefix);
}

bool OriginMatchesRule(const OriginCheck& c, const OriginRule& r)
{
    if (!OriginMatchesRuleLexical(c, r))
        return false;
    if (c.reachedViaRedirect)
        return false;
    if (c.leafPin == nullptr || r.pins == nullptr || !LeafPinMatchesSet(*c.leafPin, *r.pins))
        return false;
    return true;
}

} // namespace duetos::apps::browser::priv
