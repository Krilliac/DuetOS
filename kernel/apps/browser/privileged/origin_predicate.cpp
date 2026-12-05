#include "apps/browser/privileged/origin_predicate.h"

namespace duetos::apps::browser::priv
{
using duetos::u32;
using duetos::u8;

namespace
{
// Configured SHA-256 SPKI pin table (primary + rotation backups). Starts empty
// so privileged-origin mode ALWAYS fails closed until a real non-placeholder
// SPKI pin is explicitly configured by the operator/provisioning store.
SpkiPinSet g_configuredPins{};

bool StrEq(const char* a, const char* b)
{
    u32 i = 0;
    for (; a[i] != '\0' && b[i] != '\0'; ++i)
        if (a[i] != b[i])
            return false;
    return a[i] == b[i];
}

bool ParseHexNibble(char c, u8* out);

bool PathMatchesCodePrefix(const char* path)
{
    static constexpr char kPrefix[] = "/code";
    for (u32 i = 0; i < 5u; ++i)
    {
        if (path[i] != kPrefix[i])
            return false;
    }
    const char next = path[5];
    if (next != '\0' && next != '/' && next != '?' && next != '#')
        return false;

    // Scan the path component (before '?' or '#') and fail closed on any
    // dot-segment (`/.` or `/..`), backslash, control/non-ASCII char, or
    // percent-encoded separator/dot (`%2e`, `%2f`, `%5c`, `%00`) that could
    // normalize out of `/code`.
    u32 segStart = 0u;
    for (u32 i = 0u; path[i] != '\0' && path[i] != '?' && path[i] != '#'; ++i)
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
            const u32 segLen = i - segStart;
            if ((segLen == 1u && path[segStart] == '.') ||
                (segLen == 2u && path[segStart] == '.' && path[segStart + 1u] == '.'))
            {
                return false;
            }
            segStart = i + 1u;
        }
    }
    // Check final path segment before '\0', '?', or '#'.
    u32 end = segStart;
    while (path[end] != '\0' && path[end] != '?' && path[end] != '#')
        ++end;
    const u32 lastLen = end - segStart;
    if ((lastLen == 1u && path[segStart] == '.') ||
        (lastLen == 2u && path[segStart] == '.' && path[segStart + 1u] == '.'))
    {
        return false;
    }
    return true;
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
} // namespace

bool SpkiPinIsAllZero(const SpkiPin& pin)
{
    return PinIsUniformByte(pin, 0x00u);
}

bool SpkiPinIsPlaceholder(const SpkiPin& pin)
{
    return PinIsUniformByte(pin, 0x00u) || PinIsUniformByte(pin, 0xFFu) || PinIsUniformByte(pin, 0xA5u);
}

bool SpkiPinConfigure(const SpkiPin& pin)
{
    if (SpkiPinIsPlaceholder(pin))
        return false;
    for (u32 i = 0; i < g_configuredPins.count; ++i)
    {
        if (PinEqConstTime(g_configuredPins.pins[i], pin))
            return true; // already present
    }
    if (g_configuredPins.count >= kMaxSpkiPins)
        return false;
    g_configuredPins.pins[g_configuredPins.count++] = pin;
    return true;
}

bool SpkiPinConfigureHex(const char* hex64)
{
    if (hex64 == nullptr)
        return false;
    SpkiPin parsed{};
    u32 byteIdx = 0u;
    u32 pos = 0u;
    while (hex64[pos] != '\0')
    {
        if (hex64[pos] == ':')
        {
            ++pos;
            continue;
        }
        if (byteIdx >= 32u || hex64[pos + 1u] == '\0')
            return false;
        u8 hi = 0u;
        u8 lo = 0u;
        if (!ParseHexNibble(hex64[pos], &hi) || !ParseHexNibble(hex64[pos + 1u], &lo))
            return false;
        parsed.sha256[byteIdx++] = static_cast<u8>((hi << 4u) | lo);
        pos += 2u;
    }
    if (byteIdx != 32u)
        return false;
    return SpkiPinConfigure(parsed);
}

void SpkiPinClearAll()
{
    g_configuredPins = SpkiPinSet{};
}

u32 SpkiPinCount()
{
    return g_configuredPins.count;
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

bool LeafPinMatches(const SpkiPin& leaf)
{
    return LeafPinMatchesSet(leaf, g_configuredPins);
}

bool IsPrivilegedOriginWithPins(const OriginCheck& c, const SpkiPinSet& set)
{
    if (c.scheme == nullptr || c.host == nullptr || c.path == nullptr)
        return false;
    if (!StrEq(c.scheme, "https"))
        return false;
    if (c.port != 443u)
        return false;
    if (!StrEq(c.host, "claude.ai")) // exact — no subdomain, no other host
        return false;
    if (!PathMatchesCodePrefix(c.path))
        return false;
    if (c.reachedViaRedirect)
        return false;
    if (c.leafPin == nullptr || !LeafPinMatchesSet(*c.leafPin, set))
        return false;
    return true;
}

bool IsPrivilegedOrigin(const OriginCheck& c)
{
    return IsPrivilegedOriginWithPins(c, g_configuredPins);
}

} // namespace duetos::apps::browser::priv
