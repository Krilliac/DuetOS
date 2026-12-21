// cookies.cpp — RFC 6265-ish in-kernel cookie jar.
//
// Implements the public API declared in net/cookies.h:
//   CookieSetFromHeader  — parse Set-Cookie, upsert into jar
//   CookieBuildHeader    — build Cookie: header for a request
//   CookieJarLoad/Save   — FAT32-backed persistence
//   CookieSelfTest       — boot self-test (in-memory only)
//
// Design notes:
//   - Fixed-size flat array of CookieEntry (kCookieJarCap = 128).
//     No heap allocation: every entry is embedded in g_jar.
//   - "Oldest" means lowest m_slot_seq. On eviction the entry
//     with the smallest non-zero seq is replaced.
//   - Domain matching follows RFC 6265 §5.1.3:
//       host-only   exact match only
//       domain-cookie  host == domain OR host ends with "."+domain
//                      (the leading dot is stored but not required
//                       in the host suffix check)
//   - Path matching: cookie path is a prefix of the request path.
//   - Secure flag: if cookie.secure, caller must pass is_secure=true.
//   - Expires parsing: RFC 1123 date only ("Day, DD Mon YYYY HH:MM:SS GMT").
//     Max-Age takes precedence over Expires per RFC 6265 §5.2.2.
//   - Persistence: COOKIES.TXT on the first available FAT32 volume,
//     one cookie per line, tab-separated fields.
//   - RFC 6265bis enforcement: public-suffix list (eTLD+1) + IP-literal
//     Domain= guard, case-sensitive __Secure- / __Host- name prefixes,
//     and SameSite (Lax / Strict / None + Secure requirement).

#include "net/cookies.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"
#include "util/string.h"
#include "util/types.h"

namespace duetos::net
{

using duetos::core::AppendStr;
using duetos::core::StrEqual;
using duetos::core::StrEqualCaseInsensitive;
using duetos::core::StrLen;

// -----------------------------------------------------------------
// Internal types
// -----------------------------------------------------------------

// Sentinel expiry meaning "session cookie — no absolute deadline".
static constexpr duetos::i64 kExpirySession = duetos::i64(-1);

struct CookieEntry
{
    char m_name[kCookieNameCap];
    char m_value[kCookieValueCap];
    char m_domain[kCookieDomCap]; // stored without leading dot
    char m_path[kCookiePathCap];
    duetos::i64 m_expiry_unix; // kExpirySession = session
    duetos::u32 m_slot_seq;    // insertion order; 0 = empty
    bool m_secure;
    bool m_host_only; // domain was not set → exact match
    bool m_http_only;
    CookieSameSite m_same_site;
};

// -----------------------------------------------------------------
// Global jar
// -----------------------------------------------------------------

static CookieEntry g_jar[kCookieJarCap];
static duetos::u32 g_next_seq = 1;  // monotonic slot sequence counter
static duetos::u64 g_jar_epoch = 1; // bumped on CookieJarClear under g_jar_lock
static constinit sync::SpinLock g_jar_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

// -----------------------------------------------------------------
// Internal helpers
// -----------------------------------------------------------------

namespace
{

static const char* TrimWs(const char* s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
    {
        ++s;
    }
    return s;
}

static void StrCopyN(char* dst, const char* src, duetos::u32 cap)
{
    if (cap == 0)
    {
        return;
    }
    duetos::u32 i = 0;
    while (i + 1 < cap && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static char ToLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

// Case-sensitive prefix check: does `haystack` start with `needle`?
static bool StartsWithExact(const char* haystack, const char* needle)
{
    while (*needle != '\0')
    {
        if (*haystack != *needle)
        {
            return false;
        }
        ++haystack;
        ++needle;
    }
    return true;
}

// Returns true if `host` is an IPv4 dotted-quad literal or an IPv6 literal
// (unbracketed or bracketed, identified by ':' or "[...]").
static bool IsIpLiteral(const char* host)
{
    if (host == nullptr || host[0] == '\0')
    {
        return false;
    }
    duetos::u32 len = 0;
    for (const char* p = host; *p != '\0'; ++p, ++len)
    {
        if (*p == ':')
        {
            return true; // IPv6 literal
        }
    }
    if (host[0] == '[' && host[len - 1] == ']')
    {
        return true;
    }
    // Strip an optional single trailing dot before checking IPv4 dotted-quad.
    if (len > 0 && host[len - 1] == '.')
    {
        --len;
    }
    if (len == 0)
    {
        return false;
    }
    duetos::u32 octets = 0;
    duetos::u32 i = 0;
    while (i < len)
    {
        duetos::u32 digits = 0;
        duetos::u32 val = 0;
        while (i < len && host[i] >= '0' && host[i] <= '9')
        {
            val = val * 10u + static_cast<duetos::u32>(host[i] - '0');
            ++digits;
            if (digits > 3 || val > 255u)
            {
                return false;
            }
            ++i;
        }
        if (digits == 0)
        {
            return false;
        }
        ++octets;
        if (i == len)
        {
            break;
        }
        if (host[i] != '.' || octets >= 4)
        {
            return false;
        }
        ++i;
        if (i == len)
        {
            return false; // trailing dot after octet
        }
    }
    return octets == 4;
}

// Case-insensitive prefix check: does `haystack` start with `needle`?
static bool StartsWithI(const char* haystack, const char* needle)
{
    while (*needle != '\0')
    {
        if (ToLower(*haystack) != ToLower(*needle))
        {
            return false;
        }
        ++haystack;
        ++needle;
    }
    return true;
}

// Case-insensitive suffix check: does `host` end with "."+`domain`?
static bool HostHasDomainSuffix(const char* host, const char* domain)
{
    const auto hlen = static_cast<duetos::u32>(StrLen(host));
    const auto dlen = static_cast<duetos::u32>(StrLen(domain));
    if (hlen <= dlen || host[hlen - dlen - 1] != '.')
    {
        return false;
    }
    const char* tail = host + hlen - dlen;
    for (duetos::u32 i = 0; i < dlen; ++i)
    {
        if (ToLower(tail[i]) != ToLower(domain[i]))
        {
            return false;
        }
    }
    return true;
}

// Returns true if `cookie_domain` matches `host` per RFC 6265 §5.1.3.
static bool DomainMatches(const char* cookie_domain, bool host_only, const char* host)
{
    if (host_only)
    {
        return StrEqualCaseInsensitive(host, cookie_domain);
    }
    return StrEqualCaseInsensitive(host, cookie_domain) || HostHasDomainSuffix(host, cookie_domain);
}

// Length of the uri-path part of a request target: callers pass the
// HTTP request target, which can carry "?query" (and a stray
// "#fragment"); RFC 6265 §5.1.4 matches on the path alone.
static duetos::u32 UriPathLen(const char* request_path)
{
    duetos::u32 n = 0;
    while (request_path[n] != '\0' && request_path[n] != '?' && request_path[n] != '#')
    {
        ++n;
    }
    return n;
}

// RFC 6265 §5.1.4 path-match: the paths are identical, or the cookie
// path is a prefix of the request path and either ends in '/' itself
// (Path=/app/ matches /app/page) or is followed by '/' in the request
// path (Path=/app matches /app/page but not /application).
static bool PathMatches(const char* cookie_path, const char* request_path)
{
    const auto cplen = static_cast<duetos::u32>(StrLen(cookie_path));
    const duetos::u32 rplen = UriPathLen(request_path);
    if (cplen > rplen)
    {
        return false;
    }
    for (duetos::u32 i = 0; i < cplen; ++i)
    {
        if (request_path[i] != cookie_path[i])
        {
            return false;
        }
    }
    if (rplen == cplen)
    {
        return true;
    }
    return (cplen > 0 && cookie_path[cplen - 1] == '/') || request_path[cplen] == '/';
}

// Derive the default Path from the request path per RFC 6265 §5.1.4
// (directory of the uri-path; any query is ignored).
static void DefaultPath(const char* req_path, char* out, duetos::u32 cap)
{
    const char* last_slash = nullptr;
    const duetos::u32 path_len = UriPathLen(req_path);
    for (const char* p = req_path; p < req_path + path_len; ++p)
    {
        if (*p == '/')
        {
            last_slash = p;
        }
    }
    if (last_slash == nullptr || last_slash == req_path)
    {
        StrCopyN(out, "/", cap);
        return;
    }
    const auto len = static_cast<duetos::u32>(last_slash - req_path);
    if (len == 0 || len + 1 > cap)
    {
        StrCopyN(out, "/", cap);
        return;
    }
    duetos::u32 i = 0;
    for (; i < len && i + 1 < cap; ++i)
    {
        out[i] = req_path[i];
    }
    out[i] = '\0';
}

// Reject control characters (including HTAB, CR, LF, NUL) and DEL that would
// corrupt tab-delimited COOKIES.TXT persistence or inject HTTP header breaks.
static bool HasForbiddenCookieChars(const char* s, bool forbid_space)
{
    if (s == nullptr)
        return true;
    for (const char* p = s; *p != '\0'; ++p)
    {
        const auto c = static_cast<duetos::u8>(*p);
        if (c < 0x20u || c == 0x7Fu)
            return true;
        if (forbid_space && c == ' ')
            return true;
    }
    return false;
}

// Validate cookie domain attribute syntax: non-empty, printable ASCII without
// spaces/controls, no leading/trailing dot, and no consecutive dots.
// Public-suffix, registrable-domain and IP-literal rules are enforced
// separately (SameRegistrableDomain(), RegistrableDomainOf(), IsIpLiteral()).
static bool IsValidCookieDomainAttr(const char* domain)
{
    if (domain == nullptr || domain[0] == '\0' || domain[0] == '.')
        return false;
    duetos::u32 len = 0;
    for (const char* p = domain; *p != '\0'; ++p, ++len)
    {
        const auto c = static_cast<duetos::u8>(*p);
        if (c <= 0x20u || c >= 0x7Fu)
            return false;
        if (*p == '.')
        {
            if (p[1] == '.' || p[1] == '\0')
                return false;
        }
    }
    return len > 0;
}

// Parse an ASCII decimal integer (possibly negative) from `s` with saturation
// so arbitrary digit strings cannot trigger signed i64 overflow UB.
static duetos::i64 ParseDecimal(const char* s, const char** end)
{
    const char* p = TrimWs(s);
    bool neg = false;
    if (*p == '-')
    {
        neg = true;
        ++p;
    }
    else if (*p == '+')
    {
        ++p;
    }
    constexpr duetos::u64 kMaxPos = 0x7FFFFFFFFFFFFFFFULL;
    constexpr duetos::u64 kMaxNeg = 0x8000000000000000ULL;
    const duetos::u64 limit = neg ? kMaxNeg : kMaxPos;
    duetos::u64 uv = 0;
    while (*p >= '0' && *p <= '9')
    {
        const auto digit = static_cast<duetos::u64>(*p - '0');
        if (uv > (limit - digit) / 10ULL)
        {
            uv = limit;
            while (*p >= '0' && *p <= '9')
                ++p;
            break;
        }
        uv = uv * 10ULL + digit;
        ++p;
    }
    if (end != nullptr)
    {
        *end = p;
    }
    if (!neg)
        return static_cast<duetos::i64>(uv);
    if (uv == kMaxNeg)
        return (-static_cast<duetos::i64>(kMaxPos)) - 1;
    return -static_cast<duetos::i64>(uv);
}

// Parse a 3-char abbreviated month name to a 1-based month number.
static duetos::u32 ParseMonth3(const char* s)
{
    struct
    {
        const char* name;
        duetos::u32 month;
    } kMonths[] = {
        {"Jan", 1}, {"Feb", 2}, {"Mar", 3}, {"Apr", 4},  {"May", 5},  {"Jun", 6},
        {"Jul", 7}, {"Aug", 8}, {"Sep", 9}, {"Oct", 10}, {"Nov", 11}, {"Dec", 12},
    };
    for (const auto& m : kMonths)
    {
        if (ToLower(s[0]) == ToLower(m.name[0]) && ToLower(s[1]) == ToLower(m.name[1]) &&
            ToLower(s[2]) == ToLower(m.name[2]))
        {
            return m.month;
        }
    }
    return 0;
}

static bool IsLeapYear(duetos::i64 y)
{
    return (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
}

static duetos::i64 DaysInMonth(duetos::i64 y, duetos::u32 m)
{
    static const duetos::i64 kDays[13] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return (m == 2 && IsLeapYear(y)) ? 29 : kDays[m];
}

// Convert Gregorian date+time to a UNIX timestamp (UTC, no TZ) in O(1) time.
// Year is capped to [1970, 9999] so attacker-supplied Expires dates cannot
// burn CPU or overflow timestamp arithmetic.
static duetos::i64 DateToUnix(duetos::i64 year, duetos::u32 mon, duetos::u32 day, duetos::u32 hour, duetos::u32 min,
                              duetos::u32 sec)
{
    if (year < 1970 || year > 9999 || mon < 1 || mon > 12 || day < 1 ||
        static_cast<duetos::i64>(day) > DaysInMonth(year, mon) || hour > 23 || min > 59 || sec > 60)
    {
        return -1;
    }
    const duetos::i64 y = year - (mon <= 2 ? 1 : 0);
    const duetos::i64 era = (y >= 0 ? y : y - 399) / 400;
    const duetos::i64 yoe = y - era * 400;
    const duetos::i64 doy =
        (153 * (static_cast<duetos::i64>(mon) + (mon > 2 ? -3 : 9)) + 2) / 5 + static_cast<duetos::i64>(day) - 1;
    const duetos::i64 doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const duetos::i64 days = era * 146097 + doe - 719468;
    return days * 86400 + static_cast<duetos::i64>(hour) * 3600 + static_cast<duetos::i64>(min) * 60 +
           static_cast<duetos::i64>(sec);
}

// Parse an RFC 1123 date: "Day, DD Mon YYYY HH:MM:SS GMT". Returns -1 on failure.
static duetos::i64 ParseRfc1123Date(const char* s)
{
    const char* p = s;
    while (*p != '\0' && *p != ',')
    {
        ++p;
    }
    if (*p == ',')
    {
        ++p;
    }
    p = TrimWs(p);

    const char* after;
    const duetos::i64 day = ParseDecimal(p, &after);
    if (after == p)
    {
        return -1;
    }
    p = TrimWs(after);
    if (StrLen(p) < 3)
    {
        return -1;
    }
    const duetos::u32 mon = ParseMonth3(p);
    if (mon == 0)
    {
        return -1;
    }
    p += 3;
    p = TrimWs(p);

    const duetos::i64 year = ParseDecimal(p, &after);
    if (after == p)
    {
        return -1;
    }
    p = TrimWs(after);

    const duetos::i64 hour = ParseDecimal(p, &after);
    if (after == p || *after != ':')
    {
        return -1;
    }
    p = after + 1;
    const duetos::i64 mn = ParseDecimal(p, &after);
    if (after == p || *after != ':')
    {
        return -1;
    }
    p = after + 1;
    const duetos::i64 sc = ParseDecimal(p, nullptr);

    return DateToUnix(year, mon, static_cast<duetos::u32>(day), static_cast<duetos::u32>(hour),
                      static_cast<duetos::u32>(mn), static_cast<duetos::u32>(sc));
}

// ---- Jar helpers ----

// Find a slot by (name, domain, path). Returns nullptr if not found.
static CookieEntry* FindEntry(const char* name, const char* domain, const char* path)
{
    for (duetos::u32 i = 0; i < kCookieJarCap; ++i)
    {
        if (g_jar[i].m_slot_seq == 0)
        {
            continue;
        }
        if (StrEqual(g_jar[i].m_name, name) && StrEqualCaseInsensitive(g_jar[i].m_domain, domain) &&
            StrEqual(g_jar[i].m_path, path))
        {
            return &g_jar[i];
        }
    }
    return nullptr;
}

// Return the index of an empty slot (seq==0), or evict the oldest entry.
static duetos::u32 AllocSlot()
{
    for (duetos::u32 i = 0; i < kCookieJarCap; ++i)
    {
        if (g_jar[i].m_slot_seq == 0)
        {
            return i;
        }
    }
    duetos::u32 oldest_idx = 0;
    duetos::u32 oldest_seq = g_jar[0].m_slot_seq;
    for (duetos::u32 i = 1; i < kCookieJarCap; ++i)
    {
        if (g_jar[i].m_slot_seq < oldest_seq)
        {
            oldest_seq = g_jar[i].m_slot_seq;
            oldest_idx = i;
        }
    }
    return oldest_idx;
}

// Parse the next key[=value] token from a Set-Cookie attribute list.
// Advances *pp past the consumed token and any preceding ';' / whitespace.
// Returns false at end-of-string; true otherwise.
// Hard cap of 4096 chars per scan guards against malformed input.
static bool NextToken(const char** pp, char* key_out, duetos::u32 key_cap, char* val_out, duetos::u32 val_cap)
{
    const char* p = *pp;

    // Skip leading ';' and whitespace.
    for (duetos::u32 g = 0; (*p == ';' || *p == ' ' || *p == '\t') && g < 4096; ++g)
    {
        ++p;
    }
    if (*p == '\0')
    {
        *pp = p;
        return false;
    }

    // Collect key until '=', ';', or end. Always advances p at least once.
    duetos::u32 ki = 0;
    for (duetos::u32 g = 0; *p != '\0' && *p != '=' && *p != ';' && g < 4096; ++g)
    {
        if (ki + 1 < key_cap)
        {
            key_out[ki++] = *p;
        }
        ++p;
    }
    while (ki > 0 && (key_out[ki - 1] == ' ' || key_out[ki - 1] == '\t'))
    {
        --ki;
    }
    key_out[ki] = '\0';

    if (val_out != nullptr)
    {
        val_out[0] = '\0';
    }
    if (*p == '=')
    {
        ++p;
        duetos::u32 vi = 0;
        for (duetos::u32 g = 0; *p != '\0' && *p != ';' && g < 4096; ++g)
        {
            if (val_out != nullptr && vi + 1 < val_cap)
            {
                val_out[vi++] = *p;
            }
            ++p;
        }
        if (val_out != nullptr)
        {
            while (vi > 0 && (val_out[vi - 1] == ' ' || val_out[vi - 1] == '\t'))
            {
                --vi;
            }
            val_out[vi] = '\0';
        }
    }
    *pp = p;
    return true;
}

// Zero all jar slots and reset the sequence counter.
static void JarClear()
{
    for (duetos::u32 i = 0; i < kCookieJarCap; ++i)
    {
        g_jar[i] = CookieEntry{};
        g_jar[i].m_expiry_unix = kExpirySession;
        g_jar[i].m_host_only = true;
        g_jar[i].m_same_site = CookieSameSite::Lax;
    }
    g_next_seq = 1;
}

// The Mozilla Public Suffix List (ICANN + PRIVATE sections), generated by
// tools/build/gen-psl.py: three sorted string tables. kWildcard holds the parent of each "*." rule, kException each "!"
// rule without the bang. Read-only constexpr data: no lock, any context.
namespace psl_data
{
#include "net/psl_data.inc"
} // namespace psl_data

// Longest DNS name (RFC 1035 section 2.3.4); nothing longer can be a public suffix.
constexpr duetos::u32 kPslMaxDomain = 253;

// Compare a lowercase key slice with one NUL-terminated rule, in the unsigned
// byte (strcmp) order the generator sorts by. <0: key sorts first.
int PslCompare(const char* key, duetos::u32 key_len, const char* rule)
{
    for (duetos::u32 i = 0; i < key_len; ++i)
    {
        const auto r = static_cast<unsigned char>(rule[i]);
        const auto k = static_cast<unsigned char>(key[i]);
        if (r == 0)
        {
            return 1; // the rule is a proper prefix of the key
        }
        if (k != r)
        {
            return k < r ? -1 : 1;
        }
    }
    return rule[key_len] == '\0' ? 0 : -1;
}

template <duetos::u32 N> bool PslTableHas(const char* const (&table)[N], const char* key, duetos::u32 key_len)
{
    duetos::u32 lo = 0;
    duetos::u32 hi = N;
    while (lo < hi)
    {
        const duetos::u32 mid = lo + (hi - lo) / 2;
        const int c = PslCompare(key, key_len, table[mid]);
        if (c == 0)
        {
            return true;
        }
        if (c < 0)
        {
            hi = mid;
        }
        else
        {
            lo = mid + 1;
        }
    }
    return false;
}

// A domain name normalised for PSL lookup: lowercase (the tables hold
// lowercase A-labels), no leading or trailing dots, no empty labels,
// 1..kPslMaxDomain bytes, NUL-terminated. A plain stack value (254 bytes) the
// caller owns; no lock, any context.
struct PslName
{
    char key[kPslMaxDomain + 1];
    duetos::u32 len;
};

// Normalise `domain` into `out`. False for a null, empty, malformed (empty
// label) or oversize name: such a name has no public suffix and no
// registrable domain, so every caller treats it as fail-closed.
bool PslNormalize(const char* domain, PslName& out)
{
    if (domain == nullptr)
    {
        return false;
    }

    // Strip leading and trailing dots.
    const char* start = domain;
    while (*start == '.')
    {
        ++start;
    }
    duetos::u32 len = static_cast<duetos::u32>(StrLen(start));
    while (len > 0 && start[len - 1] == '.')
    {
        --len;
    }
    if (len == 0)
    {
        return false;
    }

    if (len > kPslMaxDomain)
    {
        return false; // not a DNS name; no PSL rule is anywhere near this long
    }

    for (duetos::u32 i = 0; i < len; ++i)
    {
        const char c = ToLower(start[i]);
        if (c == '.' && i + 1 < len && start[i + 1] == '.')
        {
            return false; // malformed empty label
        }
        out.key[i] = c;
    }
    out.key[len] = '\0';
    out.len = len;
    return true;
}

// Index in `name.key` where its public suffix starts, by the Public Suffix
// List algorithm (publicsuffix.org/list): a matching exception rule prevails,
// and its public suffix is the rule minus its leftmost label ("kobe.jp" for
// "!city.kobe.jp"); otherwise the matching rule with the most labels, exact
// or "*.parent"; otherwise the implicit "*" rule (the last label). 0 means the
// whole name is a public suffix. Cost: at most 3 binary searches per label.
duetos::u32 PslSuffixStart(const PslName& name)
{
    const char* key = name.key;
    const duetos::u32 len = name.len;

    // Exception rules, longest first. Every generated exception rule has at
    // least two labels, so the dot after its leftmost label exists.
    for (duetos::u32 i = 0; i < len; ++i)
    {
        if ((i == 0 || key[i - 1] == '.') && PslTableHas(psl_data::kException, key + i, len - i))
        {
            for (duetos::u32 j = i; j < len; ++j)
            {
                if (key[j] == '.')
                {
                    return j + 1;
                }
            }
        }
    }

    // Exact and wildcard rules, longest (leftmost) suffix first. A "*.parent"
    // rule matches a suffix whose labels after the first are `parent`.
    duetos::u32 last_label = 0;
    for (duetos::u32 i = 0; i < len; ++i)
    {
        if (i != 0 && key[i - 1] != '.')
        {
            continue;
        }
        last_label = i;
        if (PslTableHas(psl_data::kNormal, key + i, len - i))
        {
            return i;
        }
        duetos::u32 dot = i;
        while (dot < len && key[dot] != '.')
        {
            ++dot;
        }
        if (dot < len && PslTableHas(psl_data::kWildcard, key + dot + 1, len - dot - 1))
        {
            return i;
        }
    }
    return last_label; // implicit "*" (RFC 6265 section 5.3 step 5: "com", "localhost")
}

// Registrable domain (eTLD+1) of `host`: the public suffix plus one label, as
// a lowercase slice of `scratch.key` (which the caller owns and must outlive
// the slice). False when there is none: an IP literal, a name that is itself a
// public suffix, a malformed or an oversize name.
bool RegistrableDomainOf(const char* host, PslName& scratch, const char** reg_out, duetos::u32* reg_len_out)
{
    if (host == nullptr || IsIpLiteral(host) || !PslNormalize(host, scratch))
    {
        return false;
    }
    const duetos::u32 suffix = PslSuffixStart(scratch);
    if (suffix == 0)
    {
        return false;
    }
    duetos::u32 start = suffix - 1; // the dot in front of the public suffix
    while (start > 0 && scratch.key[start - 1] != '.')
    {
        --start;
    }
    *reg_out = scratch.key + start;
    *reg_len_out = scratch.len - start;
    return true;
}

// True iff `name` has a registrable domain and it equals `reg` (a lowercase
// slice from RegistrableDomainOf).
bool RegistrableDomainIs(const char* name, const char* reg, duetos::u32 reg_len)
{
    PslName scratch;
    const char* name_reg = nullptr;
    duetos::u32 name_reg_len = 0;
    if (!RegistrableDomainOf(name, scratch, &name_reg, &name_reg_len) || name_reg_len != reg_len)
    {
        return false;
    }
    for (duetos::u32 i = 0; i < reg_len; ++i)
    {
        if (name_reg[i] != reg[i])
        {
            return false;
        }
    }
    return true;
}

// True iff both names have a registrable domain and it is the same one.
bool SameRegistrableDomain(const char* a, const char* b)
{
    PslName scratch;
    const char* b_reg = nullptr;
    duetos::u32 b_reg_len = 0;
    return RegistrableDomainOf(b, scratch, &b_reg, &b_reg_len) && RegistrableDomainIs(a, b_reg, b_reg_len);
}

} // namespace

// -----------------------------------------------------------------
// CookieIsPublicSuffix — Public Suffix List algorithm (publicsuffix.org/list)
// -----------------------------------------------------------------

bool CookieIsPublicSuffix(const char* domain)
{
    PslName name;
    return PslNormalize(domain, name) && PslSuffixStart(name) == 0;
}

// -----------------------------------------------------------------
// CookieSetFromHeader
// -----------------------------------------------------------------

void CookieJarClear()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
    JarClear();
    ++g_jar_epoch;
    sync::SpinLockRelease(g_jar_lock, flags);
}

duetos::u64 CookieJarEpoch()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
    const duetos::u64 epoch = g_jar_epoch;
    sync::SpinLockRelease(g_jar_lock, flags);
    return epoch;
}

bool CookieIsSameSite(bool a_https, const char* a_host, bool b_https, const char* b_host)
{
    if (a_https != b_https || a_host == nullptr || b_host == nullptr || a_host[0] == '\0' || b_host[0] == '\0')
    {
        return false;
    }
    PslName a_scratch;
    PslName b_scratch;
    const char* a = nullptr;
    const char* b = nullptr;
    duetos::u32 alen = 0;
    duetos::u32 blen = 0;
    const bool a_has_site = RegistrableDomainOf(a_host, a_scratch, &a, &alen);
    const bool b_has_site = RegistrableDomainOf(b_host, b_scratch, &b, &blen);
    if (a_has_site != b_has_site)
    {
        return false;
    }
    if (!a_has_site)
    {
        // No registrable domain (an IP literal, a public suffix, or a name
        // that is not a valid DNS name): same-site only with the identical
        // host, ignoring one trailing dot.
        a = a_host;
        b = b_host;
        alen = static_cast<duetos::u32>(StrLen(a_host));
        blen = static_cast<duetos::u32>(StrLen(b_host));
        if (alen > 0 && a[alen - 1] == '.')
        {
            --alen;
        }
        if (blen > 0 && b[blen - 1] == '.')
        {
            --blen;
        }
    }
    if (alen == 0 || alen != blen)
    {
        return false;
    }
    for (duetos::u32 i = 0; i < alen; ++i)
    {
        if (ToLower(a[i]) != ToLower(b[i]))
        {
            return false;
        }
    }
    return true;
}

void CookieSetFromHeader(const char* host, const char* req_path, const char* set_cookie_hv, duetos::i64 now_unix,
                         bool is_secure)
{
    CookieSetFromHeader(host, req_path, set_cookie_hv, now_unix, is_secure, /*is_same_site=*/true,
                        /*is_top_level_nav=*/true);
}

static bool CookieSetFromHeaderImpl(bool check_epoch, duetos::u64 expected_epoch, const char* host,
                                    const char* req_path, const char* set_cookie_hv, duetos::i64 now_unix,
                                    bool is_secure, bool is_same_site, bool is_top_level_nav)
{
    if (host == nullptr || req_path == nullptr || set_cookie_hv == nullptr)
    {
        return false;
    }
    if (HasForbiddenCookieChars(host, /*forbid_space=*/true) ||
        HasForbiddenCookieChars(req_path, /*forbid_space=*/false))
    {
        return false;
    }

    const char* p = set_cookie_hv;

    // Parse the name=value pair (first token, before the first ';').
    char name[kCookieNameCap];
    char value[kCookieValueCap];
    {
        duetos::u32 ni = 0;
        while (*p != '\0' && *p != '=' && *p != ';')
        {
            if (ni + 1 < kCookieNameCap)
            {
                name[ni++] = *p;
            }
            ++p;
        }
        while (ni > 0 && (name[ni - 1] == ' ' || name[ni - 1] == '\t'))
        {
            --ni;
        }
        name[ni] = '\0';

        value[0] = '\0';
        if (*p == '=')
        {
            ++p;
            duetos::u32 vi = 0;
            while (*p != '\0' && *p != ';')
            {
                if (vi + 1 < kCookieValueCap)
                {
                    value[vi++] = *p;
                }
                ++p;
            }
            while (vi > 0 && (value[vi - 1] == ' ' || value[vi - 1] == '\t'))
            {
                --vi;
            }
            value[vi] = '\0';
        }
    }

    if (name[0] == '\0' || HasForbiddenCookieChars(name, /*forbid_space=*/true) ||
        HasForbiddenCookieChars(value, /*forbid_space=*/false))
    {
        return false; // unnamed cookie or control/tab/CRLF injection — drop
    }

    // Parse attributes.
    char attr_domain[kCookieDomCap] = {};
    char attr_path[kCookiePathCap] = {};
    duetos::i64 expiry = kExpirySession;
    bool has_max_age = false;
    bool secure = false;
    bool http_only = false;
    bool has_domain = false;
    bool saw_domain_attr = false;
    bool saw_path_attr = false;
    CookieSameSite same_site = CookieSameSite::Lax;

    char attr_key[64];
    char attr_val[kCookieValueCap];

    while (NextToken(&p, attr_key, sizeof(attr_key), attr_val, sizeof(attr_val)))
    {
        if (StartsWithI(attr_key, "Domain") && StrLen(attr_key) == 6)
        {
            saw_domain_attr = true;
            const char* dv = TrimWs(attr_val);
            if (*dv == '.' && dv[1] != '\0')
            {
                ++dv;
            }
            StrCopyN(attr_domain, dv, kCookieDomCap);
            has_domain = (attr_domain[0] != '\0');
        }
        else if (StartsWithI(attr_key, "Path") && StrLen(attr_key) == 4)
        {
            saw_path_attr = true;
            StrCopyN(attr_path, attr_val, kCookiePathCap);
        }
        else if (StartsWithI(attr_key, "Max-Age") && StrLen(attr_key) == 7)
        {
            // RFC 6265 §5.2.2: the value must be an optional '-' and one
            // or more DIGITs, else the attribute is ignored. ParseDecimal
            // reads "abc" / "" as 0, which used to delete the cookie.
            const char* mv = TrimWs(attr_val);
            const char* digits = (*mv == '-') ? mv + 1 : mv;
            const char* digits_end = digits;
            while (*digits_end >= '0' && *digits_end <= '9')
            {
                ++digits_end;
            }
            if (digits_end == digits || *TrimWs(digits_end) != '\0')
            {
                continue;
            }
            const duetos::i64 age = ParseDecimal(mv, nullptr);
            constexpr duetos::i64 kMaxExpiry = 0x7FFFFFFFFFFFFFFFLL;
            if (age <= 0)
            {
                expiry = 0;
            }
            else if (now_unix > kMaxExpiry - age)
            {
                expiry = kMaxExpiry;
            }
            else
            {
                expiry = now_unix + age;
            }
            has_max_age = true;
        }
        else if (!has_max_age && StartsWithI(attr_key, "Expires") && StrLen(attr_key) == 7)
        {
            const duetos::i64 ts = ParseRfc1123Date(attr_val);
            if (ts >= 0)
            {
                expiry = ts;
            }
        }
        else if (StartsWithI(attr_key, "Secure") && StrLen(attr_key) == 6)
        {
            secure = true;
        }
        else if (StartsWithI(attr_key, "HttpOnly") && StrLen(attr_key) == 8)
        {
            http_only = true;
        }
        else if (StartsWithI(attr_key, "SameSite") && StrLen(attr_key) == 8)
        {
            const char* sv = TrimWs(attr_val);
            if (StrEqualCaseInsensitive(sv, "Strict"))
            {
                same_site = CookieSameSite::Strict;
            }
            else if (StrEqualCaseInsensitive(sv, "Lax"))
            {
                same_site = CookieSameSite::Lax;
            }
            else if (StrEqualCaseInsensitive(sv, "None"))
            {
                same_site = CookieSameSite::None;
            }
            else
            {
                same_site = CookieSameSite::Lax;
            }
        }
        // Unknown attributes silently ignored per RFC 6265 §5.2.6.
    }

    // RFC 6265bis §5.4 step 12: an insecure (plain HTTP) response may never
    // set a Secure cookie.
    if (secure && !is_secure)
    {
        return false;
    }

    // RFC 6265bis §5.4.7: SameSite=None MUST also carry the Secure attribute.
    if (same_site == CookieSameSite::None && !secure)
    {
        return false;
    }

    // RFC 6265bis section 5.7 storage model (same-site-flag step): a response to a
    // cross-site request that is not a top-level navigation may not set a
    // Lax or Strict cookie (an absent SameSite attribute counts as Lax).
    if (same_site != CookieSameSite::None && !is_same_site && !is_top_level_nav)
    {
        return false;
    }

    // RFC 6265bis §4.1.3: case-sensitive cookie name prefix invariants.
    if (StartsWithExact(name, "__Secure-"))
    {
        if (!secure || !is_secure)
        {
            return false;
        }
    }
    else if (StartsWithExact(name, "__Host-"))
    {
        if (!secure || !is_secure || saw_domain_attr || !saw_path_attr || !StrEqual(attr_path, "/"))
        {
            return false;
        }
    }

    // RFC 6265 §5.3 steps 5-6 + PSL & IP-literal guard:
    //   - If request `host` is an IPv4/IPv6 literal, reject any explicit Domain=.
    //   - If Domain= is a public suffix equal to `host`, downgrade to
    //     host-only per §5.3 step 5.
    //   - Otherwise Domain= must lie inside the host's registrable domain
    //     (same eTLD+1, as Chrome and Firefox require). "Not itself a public
    //     suffix" is not enough: amazonaws.com sits above the rule
    //     s3.amazonaws.com, so Domain=amazonaws.com from one s3 tenant would
    //     reach every other tenant.
    //   - And Domain= must be syntactically valid and domain-match `host`.
    if (has_domain && attr_domain[0] != '\0')
    {
        if (IsIpLiteral(host) || IsIpLiteral(attr_domain) || !IsValidCookieDomainAttr(attr_domain))
        {
            return false;
        }
        if (StrEqualCaseInsensitive(attr_domain, host) && CookieIsPublicSuffix(attr_domain))
        {
            has_domain = false;
            attr_domain[0] = '\0';
        }
        else if (!SameRegistrableDomain(attr_domain, host))
        {
            return false;
        }
        if (has_domain && !DomainMatches(attr_domain, /*host_only=*/false, host))
        {
            return false;
        }
    }

    // Finalise domain.
    bool host_only = false;
    if (!has_domain || attr_domain[0] == '\0')
    {
        StrCopyN(attr_domain, host, kCookieDomCap);
        host_only = true;
    }

    // Finalise path.
    if (attr_path[0] == '\0' || attr_path[0] != '/' || HasForbiddenCookieChars(attr_path, /*forbid_space=*/false))
    {
        DefaultPath(req_path, attr_path, kCookiePathCap);
    }

    bool upserted = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
        if (check_epoch && g_jar_epoch != expected_epoch)
        {
            sync::SpinLockRelease(g_jar_lock, flags);
            return false;
        }
        // If expiry is in the past (or Max-Age=0), delete the matching entry and return.
        if (expiry != kExpirySession && expiry <= now_unix)
        {
            CookieEntry* existing = FindEntry(name, attr_domain, attr_path);
            if (existing != nullptr && (is_secure || !existing->m_secure))
            {
                existing->m_slot_seq = 0;
            }
            sync::SpinLockRelease(g_jar_lock, flags);
            return true;
        }

        // Upsert (refusing insecure overwrite of an existing Secure cookie).
        CookieEntry* slot = FindEntry(name, attr_domain, attr_path);
        if (slot != nullptr && slot->m_secure && !is_secure)
        {
            sync::SpinLockRelease(g_jar_lock, flags);
            return false;
        }
        if (slot == nullptr)
        {
            const duetos::u32 idx = AllocSlot();
            slot = &g_jar[idx];
        }

        StrCopyN(slot->m_name, name, kCookieNameCap);
        StrCopyN(slot->m_value, value, kCookieValueCap);
        StrCopyN(slot->m_domain, attr_domain, kCookieDomCap);
        StrCopyN(slot->m_path, attr_path, kCookiePathCap);
        slot->m_expiry_unix = expiry;
        slot->m_slot_seq = g_next_seq++;
        slot->m_secure = secure;
        slot->m_host_only = host_only;
        slot->m_http_only = http_only;
        slot->m_same_site = same_site;
        upserted = true;
        sync::SpinLockRelease(g_jar_lock, flags);
    }

    if (upserted)
    {
        KLOG_DEBUG_S("net/cookies", "set-cookie upserted", "name", name);
    }
    return upserted;
}

void CookieSetFromHeader(const char* host, const char* req_path, const char* set_cookie_hv, duetos::i64 now_unix,
                         bool is_secure, bool is_same_site, bool is_top_level_nav)
{
    (void)CookieSetFromHeaderImpl(false, 0u, host, req_path, set_cookie_hv, now_unix, is_secure, is_same_site,
                                  is_top_level_nav);
}

bool CookieSetFromHeaderIfEpoch(duetos::u64 expected_epoch, const char* host, const char* req_path,
                                const char* set_cookie_hv, duetos::i64 now_unix, bool is_secure, bool is_same_site,
                                bool is_top_level_nav)
{
    return CookieSetFromHeaderImpl(true, expected_epoch, host, req_path, set_cookie_hv, now_unix, is_secure,
                                   is_same_site, is_top_level_nav);
}

// -----------------------------------------------------------------
// CookieBuildHeader
// -----------------------------------------------------------------

duetos::u32 CookieBuildHeader(const char* host, const char* path, bool secure, duetos::i64 now_unix, char* out,
                              duetos::u32 cap)
{
    return CookieBuildHeader(host, path, secure, now_unix, /*is_same_site=*/true, /*is_top_level_safe_nav=*/true, out,
                             cap);
}

namespace
{

// Shared send-time match predicate used by both CookieHasMatch and
// CookieBuildHeader. Caller holds g_jar_lock and has precomputed the host's
// registrable domain outside the lock.
bool CookieEntryMatchesLocked(const CookieEntry& e, const char* host, const char* path, bool secure,
                              duetos::i64 now_unix, bool is_same_site, bool is_top_level_safe_nav, bool host_has_site,
                              const char* host_site, duetos::u32 host_site_len)
{
    if (e.m_slot_seq == 0)
    {
        return false;
    }
    if (e.m_expiry_unix != kExpirySession && e.m_expiry_unix <= now_unix)
    {
        return false;
    }
    if (e.m_secure && !secure)
    {
        return false;
    }
    if (e.m_same_site == CookieSameSite::Strict && !is_same_site)
    {
        return false;
    }
    if (e.m_same_site == CookieSameSite::Lax && !is_same_site && !is_top_level_safe_nav)
    {
        return false;
    }
    if (!DomainMatches(e.m_domain, e.m_host_only, host))
    {
        return false;
    }
    if (!e.m_host_only && (!host_has_site || !RegistrableDomainIs(e.m_domain, host_site, host_site_len)))
    {
        return false;
    }
    if (!PathMatches(e.m_path, path))
    {
        return false;
    }
    return true;
}

} // namespace

bool CookieHasMatch(const char* host, const char* path, bool secure, duetos::i64 now_unix, bool is_same_site,
                    bool is_top_level_safe_nav)
{
    if (host == nullptr || path == nullptr)
    {
        return false;
    }
    PslName host_scratch;
    const char* host_site = nullptr;
    duetos::u32 host_site_len = 0;
    const bool host_has_site = RegistrableDomainOf(host, host_scratch, &host_site, &host_site_len);

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
    bool found = false;
    for (duetos::u32 i = 0; i < kCookieJarCap; ++i)
    {
        if (CookieEntryMatchesLocked(g_jar[i], host, path, secure, now_unix, is_same_site, is_top_level_safe_nav,
                                     host_has_site, host_site, host_site_len))
        {
            found = true;
            break;
        }
    }
    sync::SpinLockRelease(g_jar_lock, flags);
    return found;
}

duetos::u32 CookieBuildHeader(const char* host, const char* path, bool secure, duetos::i64 now_unix, bool is_same_site,
                              bool is_top_level_safe_nav, char* out, duetos::u32 cap)
{
    if (out == nullptr || cap == 0)
    {
        return 0;
    }
    out[0] = '\0';
    if (host == nullptr || path == nullptr)
    {
        return 0;
    }

    // A domain cookie is sent only to hosts in its own site: the same
    // registrable domain as its Domain. The set-time guard already enforces
    // this for new cookies; checking again at send time also covers a cookie
    // the parent of a nested suffix scoped to itself (Domain=kobe.jp is not
    // sent to a.foo.kobe.jp, a separate site under "*.kobe.jp") and a jar file
    // naming such a domain, which the loader cannot check without the
    // setter's host. The host's site is computed once, before the IRQ-off lock.
    PslName host_scratch;
    const char* host_site = nullptr;
    duetos::u32 host_site_len = 0;
    const bool host_has_site = RegistrableDomainOf(host, host_scratch, &host_site, &host_site_len);

    // Collect matching cookies into a local index array (128 × u32 = 512 bytes).
    duetos::u32 idx_buf[kCookieJarCap];
    duetos::u32 idx_count = 0;

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
    for (duetos::u32 i = 0; i < kCookieJarCap; ++i)
    {
        if (CookieEntryMatchesLocked(g_jar[i], host, path, secure, now_unix, is_same_site, is_top_level_safe_nav,
                                     host_has_site, host_site, host_site_len))
        {
            idx_buf[idx_count++] = i;
        }
    }

    if (idx_count == 0)
    {
        sync::SpinLockRelease(g_jar_lock, flags);
        return 0;
    }

    // Sort: longest path first, then ascending seq within the same path length.
    // Insertion sort (N ≤ 128).
    for (duetos::u32 i = 1; i < idx_count; ++i)
    {
        const duetos::u32 key = idx_buf[i];
        const auto klen = static_cast<duetos::u32>(StrLen(g_jar[key].m_path));
        const duetos::u32 kseq = g_jar[key].m_slot_seq;
        duetos::u32 j = i;
        while (j > 0)
        {
            const duetos::u32 prev = idx_buf[j - 1];
            const auto plen = static_cast<duetos::u32>(StrLen(g_jar[prev].m_path));
            const duetos::u32 pseq = g_jar[prev].m_slot_seq;
            if (!((plen < klen) || (plen == klen && pseq > kseq)))
            {
                break;
            }
            idx_buf[j] = idx_buf[j - 1];
            --j;
        }
        idx_buf[j] = key;
    }

    // Build "name=value; name2=value2; ...", emitting only whole name=value
    // pairs that fit (dropping the rest in longest-path-first order) so a
    // truncated cookie value or trailing "; " is never sent on the wire.
    duetos::u32 pos = 0;
    const duetos::u32 usable = cap - 1u;
    for (duetos::u32 i = 0; i < idx_count; ++i)
    {
        const CookieEntry& e = g_jar[idx_buf[i]];
        const duetos::u32 sep_len = (pos > 0u) ? 2u : 0u;
        const duetos::u32 name_len = static_cast<duetos::u32>(StrLen(e.m_name));
        const duetos::u32 val_len = static_cast<duetos::u32>(StrLen(e.m_value));
        const duetos::u64 need = static_cast<duetos::u64>(sep_len) + static_cast<duetos::u64>(name_len) + 1ULL +
                                 static_cast<duetos::u64>(val_len);
        if (static_cast<duetos::u64>(pos) + need > static_cast<duetos::u64>(usable))
        {
            break;
        }
        if (sep_len != 0u)
        {
            AppendStr(out, &pos, cap, "; ");
        }
        AppendStr(out, &pos, cap, e.m_name);
        AppendStr(out, &pos, cap, "=");
        AppendStr(out, &pos, cap, e.m_value);
    }
    sync::SpinLockRelease(g_jar_lock, flags);
    out[pos] = '\0';
    return pos;
}

// -----------------------------------------------------------------
// Persistence — FAT32 COOKIES.TXT
// -----------------------------------------------------------------
//
// File format: one cookie per line, fields tab-separated:
//   name\tvalue\tdomain\tpath\texpiry_unix\tsecure\thost_only\thttp_only
//
// Load/Save are no-ops when no FAT32 volume is mounted. Save writes
// COOKIES.TXT through a verified COOKIES.TMP staging copy; an empty jar is
// stored as no file at all (both names removed), so a logout wipe never
// depends on a write succeeding. Load prefers COOKIES.TXT (dropping a
// stale COOKIES.TMP) and promotes COOKIES.TMP when it is the only copy,
// mirroring SessionRestoreApply. The text format
// itself lives in SerializeJarLocked / DeserializeJarLocked, which the
// boot self-test round-trips through a memory buffer ("persist-*" phases);
// the FAT32 calls around them are covered by the hosted cookie tests
// against a mock volume, not at boot (the self-test must not touch the
// user's COOKIES.TXT).

static constexpr const char kCookieFilePath[] = "COOKIES.TXT";
// Verified staging copy for the replace in CookieJarSave (see Fat32ReplaceAtPathPreservingOld).
static constexpr const char kCookieStagingPath[] = "COOKIES.TMP";

namespace
{

static void AppendI64(char* buf, duetos::u32* pos, duetos::u32 cap, duetos::i64 v)
{
    char tmp[24];
    duetos::u32 ti = 0;
    const bool neg = (v < 0);
    // Overflow-safe magnitude even when v == INT64_MIN.
    duetos::u64 uv = neg ? (static_cast<duetos::u64>(-(v + 1)) + 1ULL) : static_cast<duetos::u64>(v);
    if (uv == 0)
    {
        tmp[ti++] = '0';
    }
    else
    {
        while (uv > 0 && ti < sizeof(tmp) - 1)
        {
            tmp[ti++] = static_cast<char>('0' + (uv % 10));
            uv /= 10;
        }
        if (neg && ti < sizeof(tmp) - 1)
        {
            tmp[ti++] = '-';
        }
        for (duetos::u32 l = 0, r = ti - 1; l < r; ++l, --r)
        {
            const char c = tmp[l];
            tmp[l] = tmp[r];
            tmp[r] = c;
        }
    }
    for (duetos::u32 i = 0; i < ti && *pos + 1 < cap; ++i)
    {
        buf[(*pos)++] = tmp[i];
    }
}

static void AppendCh(char* buf, duetos::u32* pos, duetos::u32 cap, char c)
{
    if (*pos + 1 < cap)
    {
        buf[(*pos)++] = c;
    }
}

// True when `path` is absent on return: it was not there, or it was a
// regular file and the delete succeeded. A directory is never removed.
static bool DeleteIfPresent(const fs::fat32::Volume* v, const char* path)
{
    fs::fat32::DirEntry e;
    if (!fs::fat32::Fat32LookupPath(v, path, &e))
    {
        return true;
    }
    return (e.attributes & 0x10) == 0 && fs::fat32::Fat32DeleteAtPath(v, path);
}

} // namespace

// Serialize every live jar entry into buf[0..cap) in the COOKIES.TXT line
// format and return the byte count (output is clipped at cap; AppendStr /
// AppendCh never write past it). Entries carrying a tab / newline / other
// forbidden byte are skipped so they cannot shift columns on reload.
// Caller holds g_jar_lock.
static duetos::u32 SerializeJarLocked(char* buf, duetos::u32 cap)
{
    duetos::u32 pos = 0;
    for (duetos::u32 i = 0; i < kCookieJarCap; ++i)
    {
        const CookieEntry& e = g_jar[i];
        if (e.m_slot_seq == 0)
        {
            continue;
        }
        if (HasForbiddenCookieChars(e.m_name, /*forbid_space=*/true) ||
            HasForbiddenCookieChars(e.m_value, /*forbid_space=*/false) ||
            HasForbiddenCookieChars(e.m_domain, /*forbid_space=*/true) ||
            HasForbiddenCookieChars(e.m_path, /*forbid_space=*/false))
        {
            continue;
        }
        AppendStr(buf, &pos, cap, e.m_name);
        AppendCh(buf, &pos, cap, '\t');
        AppendStr(buf, &pos, cap, e.m_value);
        AppendCh(buf, &pos, cap, '\t');
        AppendStr(buf, &pos, cap, e.m_domain);
        AppendCh(buf, &pos, cap, '\t');
        AppendStr(buf, &pos, cap, e.m_path);
        AppendCh(buf, &pos, cap, '\t');
        AppendI64(buf, &pos, cap, e.m_expiry_unix);
        AppendCh(buf, &pos, cap, '\t');
        AppendCh(buf, &pos, cap, e.m_secure ? '1' : '0');
        AppendCh(buf, &pos, cap, '\t');
        AppendCh(buf, &pos, cap, e.m_host_only ? '1' : '0');
        AppendCh(buf, &pos, cap, '\t');
        AppendCh(buf, &pos, cap, e.m_http_only ? '1' : '0');
        AppendCh(buf, &pos, cap, '\t');
        AppendCh(buf, &pos, cap, static_cast<char>('0' + static_cast<duetos::u8>(e.m_same_site)));
        AppendCh(buf, &pos, cap, '\n');
    }
    return pos;
}

// Saving an empty jar removes both names. Returns true iff neither file
// remains on disk.
static bool RemoveJarFiles(const fs::fat32::Volume* v)
{
    const bool final_gone = DeleteIfPresent(v, kCookieFilePath);
    const bool staging_gone = DeleteIfPresent(v, kCookieStagingPath);
    if (!final_gone || !staging_gone)
    {
        KLOG_WARN("net/cookies", "jar wipe: an on-disk jar could not be removed; it may be loaded back");
        return false;
    }
    return true;
}

bool CookieJarSave()
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        // No FAT32 volume 0 mounted: no on-disk jar exists or can exist, so
        // treat save/wipe as a clean no-op instead of warning on every logout.
        return true;
    }

    // An empty jar is persisted as "no jar file". The CookieJarClear() +
    // CookieJarSave() wipe at logout / su (login.cpp ScrubDesktopState)
    // must remove the previous user's jar even when a staged write could
    // not run (no buffer, full disk), so it never goes through one.
    bool jar_empty = true;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
        for (duetos::u32 i = 0; i < kCookieJarCap && jar_empty; ++i)
        {
            jar_empty = (g_jar[i].m_slot_seq == 0);
        }
        sync::SpinLockRelease(g_jar_lock, flags);
    }
    if (jar_empty)
    {
        return RemoveJarFiles(v);
    }

    // Max ~150 KiB: 128 cookies × (name+value+domain+path+overhead).
    constexpr duetos::u32 kBufSize = 160 * 1024;
    char* buf = static_cast<char*>(mm::KMalloc(kBufSize));
    if (buf == nullptr)
    {
        KLOG_WARN("net/cookies", "jar save skipped (no buffer); COOKIES.TXT keeps the previous jar");
        return false;
    }

    duetos::u32 pos = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
        pos = SerializeJarLocked(buf, kBufSize);
        sync::SpinLockRelease(g_jar_lock, flags);
    }
    if (pos == 0)
    {
        // Every live entry was unpersistable (or the jar emptied meanwhile).
        mm::KFree(buf);
        return RemoveJarFiles(v);
    }

    // Memory is authoritative at save time. A COOKIES.TMP left by an
    // earlier save (CommittedStagingRetained repeats the old final;
    // RecoveryStaged holds an older jar) never matches the new bytes, and
    // Fat32ReplaceAtPathPreservingOld refuses to overwrite a non-matching
    // staging file - so a leftover would refuse every later save.
    if (!DeleteIfPresent(v, kCookieStagingPath))
    {
        KLOG_WARN("net/cookies", "stale COOKIES.TMP could not be removed before the save");
    }

    // Staged replace: the new jar is written and verified at
    // kCookieStagingPath before COOKIES.TXT is touched, so a failed
    // create can never leave the jar deleted (the old delete-then-create
    // lost every cookie when the create failed).
    const fat::Fat32ReplaceStatus st =
        fat::Fat32ReplaceAtPathPreservingOld(v, kCookieFilePath, kCookieStagingPath, buf, pos);
    mm::KFree(buf);

    switch (st)
    {
    case fat::Fat32ReplaceStatus::Committed:
        KLOG_DEBUG_S("net/cookies", "jar saved", "path", kCookieFilePath);
        return true;
    case fat::Fat32ReplaceStatus::CommittedStagingRetained:
        // COOKIES.TMP repeats the verified final; the next save or load drops it.
        KLOG_WARN("net/cookies", "jar saved; COOKIES.TMP cleanup deferred");
        return true;
    case fat::Fat32ReplaceStatus::RecoveryStaged:
        // COOKIES.TMP is the verified new jar. COOKIES.TXT may still hold the
        // previous jar (its delete failed) or a partial copy: remove it so the
        // next CookieJarLoad takes the staging copy and promotes it.
        KLOG_WARN("net/cookies", "jar commit failed; COOKIES.TMP recovery copy retained");
        if (!DeleteIfPresent(v, kCookieFilePath))
        {
            KLOG_WARN("net/cookies", "previous COOKIES.TXT could not be removed; it may be loaded back");
        }
        return false;
    case fat::Fat32ReplaceStatus::OldPreserved:
    case fat::Fat32ReplaceStatus::Invalid:
        // Nothing new reached the disk; the live jar stays in memory and the
        // next save retries from a clean staging name.
        KLOG_WARN("net/cookies", "jar save not staged; COOKIES.TXT keeps the previous jar");
        return false;
    }
    return false;
}

// Replace the jar with the entries parsed from buf[0..nn) (COOKIES.TXT
// line format). Every line is validated field by field; a malformed or
// policy-violating line is dropped, never partially applied. Caller holds
// g_jar_lock.
static void DeserializeJarLocked(const char* buf, duetos::u32 nn)
{
    duetos::u32 line_start = 0;
    JarClear();

    for (duetos::u32 i = 0; i <= nn; ++i)
    {
        if (i != nn && buf[i] != '\n')
        {
            continue;
        }
        const duetos::u32 end = i;

        // Split tab-separated fields: name, value, domain, path, expiry, secure,
        // host_only, http_only[, same_site]. Require 8 (legacy) or 9 fields with
        // strict 1-char flag validation so injected tabs cannot shift columns.
        const char* fields[9] = {};
        duetos::u32 f_len[9] = {};
        duetos::u32 fc = 0;
        bool too_many_fields = false;
        duetos::u32 fs = line_start;
        for (duetos::u32 j = line_start; j <= end; ++j)
        {
            if (j == end || buf[j] == '\t')
            {
                if (fc >= 9)
                {
                    too_many_fields = true;
                    break;
                }
                f_len[fc] = j - fs;
                fields[fc] = buf + fs;
                ++fc;
                fs = j + 1;
            }
        }

        if (!too_many_fields && (fc == 8 || fc == 9) && f_len[0] > 0 && f_len[2] > 0 && f_len[3] > 0)
        {
            CookieEntry entry{};
            entry.m_expiry_unix = kExpirySession;
            entry.m_host_only = true;
            entry.m_same_site = CookieSameSite::Lax;

            auto copy_field = [](char* dst, duetos::u32 cap2, const char* src, duetos::u32 len)
            {
                const duetos::u32 lim = (len + 1 < cap2) ? len : cap2 - 1;
                for (duetos::u32 k = 0; k < lim; ++k)
                {
                    dst[k] = src[k];
                }
                dst[lim] = '\0';
            };

            copy_field(entry.m_name, kCookieNameCap, fields[0], f_len[0]);
            copy_field(entry.m_value, kCookieValueCap, fields[1], f_len[1]);
            copy_field(entry.m_domain, kCookieDomCap, fields[2], f_len[2]);
            copy_field(entry.m_path, kCookiePathCap, fields[3], f_len[3]);

            {
                char tmp[24];
                const duetos::u32 tl = (f_len[4] < 23) ? f_len[4] : 23;
                for (duetos::u32 k = 0; k < tl; ++k)
                {
                    tmp[k] = fields[4][k];
                }
                tmp[tl] = '\0';
                entry.m_expiry_unix = ParseDecimal(tmp, nullptr);
            }

            const bool flags_valid = (f_len[5] == 1 && (fields[5][0] == '0' || fields[5][0] == '1')) &&
                                     (f_len[6] == 1 && (fields[6][0] == '0' || fields[6][0] == '1')) &&
                                     (f_len[7] == 1 && (fields[7][0] == '0' || fields[7][0] == '1')) &&
                                     (fc == 8 || (f_len[8] == 1 && fields[8][0] >= '0' && fields[8][0] <= '2'));

            entry.m_secure = (f_len[5] == 1 && fields[5][0] == '1');
            entry.m_host_only = (f_len[6] == 1 && fields[6][0] == '1');
            entry.m_http_only = (f_len[7] == 1 && fields[7][0] == '1');
            if (fc == 9 && f_len[8] == 1 && fields[8][0] >= '0' && fields[8][0] <= '2')
            {
                entry.m_same_site = static_cast<CookieSameSite>(fields[8][0] - '0');
            }

            const bool prefix_ok = (!StartsWithExact(entry.m_name, "__Secure-") || entry.m_secure) &&
                                   (!StartsWithExact(entry.m_name, "__Host-") ||
                                    (entry.m_secure && entry.m_host_only && StrEqual(entry.m_path, "/")));
            const bool samesite_ok = (entry.m_same_site != CookieSameSite::None || entry.m_secure);
            // Without the setter's host, the most a domain cookie can be held
            // to is having a registrable domain at all (not a public suffix,
            // not an IP literal). CookieBuildHeader enforces the rest at send
            // time: the cookie only reaches hosts whose site is its Domain's.
            PslName site_scratch;
            const char* site = nullptr;
            duetos::u32 site_len = 0;
            const bool domain_ok =
                entry.m_host_only || (IsValidCookieDomainAttr(entry.m_domain) &&
                                      RegistrableDomainOf(entry.m_domain, site_scratch, &site, &site_len));
            const bool fields_clean = flags_valid && prefix_ok && samesite_ok && domain_ok &&
                                      !HasForbiddenCookieChars(entry.m_name, /*forbid_space=*/true) &&
                                      !HasForbiddenCookieChars(entry.m_value, /*forbid_space=*/false) &&
                                      !HasForbiddenCookieChars(entry.m_domain, /*forbid_space=*/true) &&
                                      !HasForbiddenCookieChars(entry.m_path, /*forbid_space=*/false) &&
                                      entry.m_path[0] == '/';
            if (fields_clean)
            {
                entry.m_slot_seq = g_next_seq++;
                for (duetos::u32 k = 0; k < kCookieJarCap; ++k)
                {
                    if (g_jar[k].m_slot_seq == 0)
                    {
                        g_jar[k] = entry;
                        break;
                    }
                }
            }
        }
        line_start = i + 1;
    }
}

void CookieJarLoad()
{
    namespace fat = fs::fat32;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        return;
    }

    // Same recovery rule as SessionRestoreApply: COOKIES.TXT is
    // authoritative while it exists (a COOKIES.TMP beside it is a duplicate
    // left by CommittedStagingRetained, or an unfinished save that never
    // crossed the delete-old commit). COOKIES.TMP is the source only when
    // the final is absent - a save that ended RecoveryStaged.
    fat::DirEntry e;
    bool from_staging = false;
    if (!fat::Fat32LookupPath(v, kCookieFilePath, &e) || (e.attributes & 0x10) != 0)
    {
        if (!fat::Fat32LookupPath(v, kCookieStagingPath, &e) || (e.attributes & 0x10) != 0)
        {
            return;
        }
        from_staging = true;
    }

    constexpr duetos::u32 kBufSize = 160 * 1024;
    char* buf = static_cast<char*>(mm::KMalloc(kBufSize));
    if (buf == nullptr)
    {
        return;
    }

    const duetos::u64 readcap = (e.size_bytes < kBufSize) ? e.size_bytes : kBufSize;
    const duetos::i64 n = (readcap == 0) ? 0 : fat::Fat32ReadFile(v, &e, buf, readcap);
    if (n < 0 || static_cast<duetos::u64>(n) != readcap)
    {
        KLOG_WARN("net/cookies", "jar file short read; in-memory jar kept");
        mm::KFree(buf);
        return;
    }

    // An empty file (written by older saves of an empty jar) is an empty jar.
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
        DeserializeJarLocked(buf, static_cast<duetos::u32>(n));
        sync::SpinLockRelease(g_jar_lock, flags);
    }

    if (from_staging)
    {
        // Promote the recovery copy so the next save starts from a clean
        // root (the replace resumes from the matching staging file).
        const fat::Fat32ReplaceStatus promoted = fat::Fat32ReplaceAtPathPreservingOld(
            v, kCookieFilePath, kCookieStagingPath, buf, static_cast<duetos::u64>(n));
        if (promoted == fat::Fat32ReplaceStatus::Committed ||
            promoted == fat::Fat32ReplaceStatus::CommittedStagingRetained)
        {
            KLOG_WARN("net/cookies", "COOKIES.TXT missing; jar loaded and promoted from COOKIES.TMP");
        }
        else
        {
            KLOG_WARN("net/cookies", "COOKIES.TXT missing; jar loaded from COOKIES.TMP, promotion deferred");
        }
    }
    else if (!DeleteIfPresent(v, kCookieStagingPath))
    {
        KLOG_WARN("net/cookies", "stale COOKIES.TMP cleanup deferred");
    }
    mm::KFree(buf);
    KLOG_DEBUG_S("net/cookies", "jar loaded", "path", from_staging ? kCookieStagingPath : kCookieFilePath);
}

// -----------------------------------------------------------------
// CookieSelfTest
// -----------------------------------------------------------------
//
// Runs in a clean jar (JarClear at start and exit). Does NOT save
// the pre-test jar state to the stack — CookieEntry is ~1168 bytes
// and 128 of them would overflow the kernel stack (~146 KB). At
// early boot the jar is always empty so there is nothing to restore.

void CookieSelfTest()
{
    using arch::SerialWrite;

    // Helper: scan NUL-terminated `hdr` for the first occurrence of `needle`.
    auto contains = [](const char* hdr, const char* needle) -> bool
    {
        for (const char* p = hdr; *p != '\0'; ++p)
        {
            if (StartsWithI(p, needle))
            {
                return true;
            }
        }
        return false;
    };

    constexpr duetos::i64 kNow = 1748736000; // 2025-06-01 00:00:00 UTC
    char out[512];

    // Helper: build Cookie header for (host, path, secure) into out[512].
    auto get = [&](const char* host, const char* path, bool secure) -> duetos::u32
    { return CookieBuildHeader(host, path, secure, kNow, out, 512); };

    JarClear();

#define STFAIL(phase)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        arch::SerialWrite("[cookie-selftest] FAIL (" phase ")\n");                                                     \
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0xC00Cu);                                               \
        JarClear();                                                                                                    \
        return;                                                                                                        \
    } while (0)

    // Test 1: basic set + exact domain/path match.
    CookieSetFromHeader("example.com", "/app/page.html", "session=abc123; Path=/app; HttpOnly", kNow,
                        /*is_secure=*/true);
    if (get("example.com", "/app/subdir", false) == 0 || !StrEqual(out, "session=abc123"))
    {
        STFAIL("basic-set-match");
    }

    // Test 2: Secure cookie — omitted over HTTP, present over HTTPS.
    CookieSetFromHeader("example.com", "/", "token=xyz; Secure; Path=/", kNow, /*is_secure=*/true);
    get("example.com", "/", false);
    if (contains(out, "token="))
    {
        STFAIL("secure-omit-nonhttps");
    }
    if (get("example.com", "/", true) == 0 || !contains(out, "token="))
    {
        STFAIL("secure-include-https");
    }

    // Test 3: Max-Age=0 → deleted immediately, not returned.
    CookieSetFromHeader("example.com", "/", "dead=1; Max-Age=0; Path=/", kNow, /*is_secure=*/true);
    get("example.com", "/", false);
    if (contains(out, "dead="))
    {
        STFAIL("maxage0-not-returned");
    }

    // Test 4: past Expires → not returned.
    CookieSetFromHeader("example.com", "/", "stale=old; Expires=Thu, 01 Jan 2015 00:00:00 GMT; Path=/", kNow,
                        /*is_secure=*/true);
    get("example.com", "/", false);
    if (contains(out, "stale="))
    {
        STFAIL("past-expires-not-returned");
    }

    // Test 5: future Expires → returned.
    CookieSetFromHeader("example.com", "/", "future=ok; Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/", kNow,
                        /*is_secure=*/true);
    if (get("example.com", "/", false) == 0 || !contains(out, "future=ok"))
    {
        STFAIL("future-expires-returned");
    }

    // Test 6: same-name overwrite (same domain + path).
    JarClear();
    CookieSetFromHeader("example.com", "/", "counter=1; Path=/", kNow, /*is_secure=*/true);
    CookieSetFromHeader("example.com", "/", "counter=2; Path=/", kNow, /*is_secure=*/true);
    get("example.com", "/", false);
    if (contains(out, "counter=1") || !contains(out, "counter=2"))
    {
        STFAIL("same-name-overwrite");
    }

    // Test 7: domain suffix match (.example.com → sub.example.com).
    JarClear();
    CookieSetFromHeader("example.com", "/", "shared=yes; Domain=.example.com; Path=/", kNow, /*is_secure=*/true);
    if (get("sub.example.com", "/", false) == 0 || !contains(out, "shared=yes"))
    {
        STFAIL("domain-suffix-match");
    }

    // Test 8: domain suffix mismatch (other.com must NOT receive the cookie).
    get("other.com", "/", false);
    if (contains(out, "shared="))
    {
        STFAIL("domain-suffix-mismatch");
    }

    // Test 8b: RFC 6265 §5.3 step 6 — a response may not set a cookie for a
    // domain that does not domain-match the request host. evil.com claiming
    // Domain=bank.com must be dropped at parse time, not merely filtered on
    // read, or evil.com can plant a session cookie on bank.com.
    JarClear();
    CookieSetFromHeader("evil.com", "/", "planted=1; Domain=bank.com; Path=/", kNow, /*is_secure=*/true);
    get("bank.com", "/", false);
    if (contains(out, "planted="))
    {
        STFAIL("cross-domain-set-accepted");
    }
    // ...and the attacker must not have stored it against its own host either.
    get("evil.com", "/", false);
    if (contains(out, "planted="))
    {
        STFAIL("cross-domain-set-stored");
    }
    // A legitimate parent-domain set from a subdomain still works.
    JarClear();
    CookieSetFromHeader("app.example.com", "/", "ok=1; Domain=example.com; Path=/", kNow, /*is_secure=*/true);
    get("app.example.com", "/", false);
    if (!contains(out, "ok=1"))
    {
        STFAIL("parent-domain-set-rejected");
    }

    // Test 9: longest-path-first ordering.
    JarClear();
    CookieSetFromHeader("example.com", "/", "a=root; Path=/", kNow, /*is_secure=*/true);
    CookieSetFromHeader("example.com", "/", "b=app; Path=/app", kNow, /*is_secure=*/true);
    CookieSetFromHeader("example.com", "/", "c=deep; Path=/app/deep", kNow, /*is_secure=*/true);
    if (get("example.com", "/app/deep/x", false) == 0)
    {
        STFAIL("ordering-empty");
    }
    {
        const char* pc = nullptr;
        const char* pb = nullptr;
        for (const char* p = out; *p != '\0'; ++p)
        {
            if (pc == nullptr && StartsWithI(p, "c=deep"))
            {
                pc = p;
            }
            if (pb == nullptr && StartsWithI(p, "b=app"))
            {
                pb = p;
            }
        }
        if (pc == nullptr || pb == nullptr || pc > pb)
        {
            STFAIL("ordering-longest-path-first");
        }
    }

    // Test 10: host-only — NOT sent to subdomain, IS sent to exact host.
    JarClear();
    CookieSetFromHeader("exact.com", "/", "ho=1; Path=/", kNow, /*is_secure=*/true); // no Domain → host-only
    get("sub.exact.com", "/", false);
    if (contains(out, "ho="))
    {
        STFAIL("host-only-no-subdomain");
    }
    if (get("exact.com", "/", false) == 0 || !contains(out, "ho=1"))
    {
        STFAIL("host-only-exact-match");
    }

    // Test 11: Public-suffix list (eTLD+1) + IP-literal Domain= guard.
    JarClear();
    if (!CookieIsPublicSuffix("com") || !CookieIsPublicSuffix(".CO.UK.") || !CookieIsPublicSuffix("github.io") ||
        !CookieIsPublicSuffix("pages.dev") || CookieIsPublicSuffix("example.com") || CookieIsPublicSuffix("app.co.uk"))
    {
        STFAIL("psl-classifier");
    }
    CookieSetFromHeader("app.co.uk", "/", "bad1=1; Domain=co.uk; Path=/", kNow, true);
    CookieSetFromHeader("user.github.io", "/", "bad2=1; Domain=github.io; Path=/", kNow, true);
    CookieSetFromHeader("127.0.0.1", "/", "bad3=1; Domain=127.0.0.1; Path=/", kNow, true);
    CookieSetFromHeader("::1", "/", "bad4=1; Domain=::1; Path=/", kNow, true);
    if (get("app.co.uk", "/", true) != 0 || get("user.github.io", "/", true) != 0 || get("127.0.0.1", "/", true) != 0 ||
        get("::1", "/", true) != 0)
    {
        STFAIL("psl-ip-reject");
    }
    CookieSetFromHeader("sub.app.co.uk", "/", "good1=1; Domain=app.co.uk; Path=/", kNow, true);
    if (get("sub.app.co.uk", "/", true) == 0 || !contains(out, "good1=1"))
    {
        STFAIL("psl-etld1-accept");
    }
    // Full PSL (D-S6): private-section rules, rules the old 31-entry list
    // lacked, wildcard and exception rules, and same-site across tenants.
    if (!CookieIsPublicSuffix("blogspot.com") || !CookieIsPublicSuffix("co.za") || !CookieIsPublicSuffix("com.ar") ||
        !CookieIsPublicSuffix("foo.ck") || CookieIsPublicSuffix("www.ck") || CookieIsPublicSuffix("x.blogspot.com"))
    {
        STFAIL("psl-full-list");
    }
    CookieSetFromHeader("x.blogspot.com", "/", "toss=1; Domain=blogspot.com; Path=/", kNow, true);
    if (get("y.blogspot.com", "/", true) != 0 || get("x.blogspot.com", "/", true) != 0 ||
        CookieIsSameSite(true, "x.blogspot.com", true, "y.blogspot.com") ||
        !CookieIsSameSite(true, "a.www.ck", true, "www.ck"))
    {
        STFAIL("psl-tenant-isolation");
    }
    // A Domain= above a nested suffix (amazonaws.com over s3.amazonaws.com,
    // kobe.jp over "*.kobe.jp") is outside the setter's registrable domain;
    // under "!city.kobe.jp" the registrable domain is city.kobe.jp itself.
    CookieSetFromHeader("attacker.s3.amazonaws.com", "/", "aws=1; Domain=amazonaws.com; Path=/", kNow, true);
    CookieSetFromHeader("a.foo.kobe.jp", "/", "kobe=1; Domain=kobe.jp; Path=/", kNow, true);
    if (get("victim.s3.amazonaws.com", "/", true) != 0 || get("b.bar.kobe.jp", "/", true) != 0 ||
        CookieIsSameSite(true, "kobe.jp", true, "city.kobe.jp") ||
        !CookieIsSameSite(true, "city.kobe.jp", true, "x.city.kobe.jp"))
    {
        STFAIL("psl-nested-suffix");
    }

    // Test 12: __Secure- and __Host- cookie name prefixes (RFC 6265bis §4.1.3).
    JarClear();
    CookieSetFromHeader("example.com", "/", "__Secure-a=1; Path=/", kNow, true);          // missing Secure
    CookieSetFromHeader("example.com", "/", "__Secure-b=1; Secure; Path=/", kNow, false); // insecure origin
    CookieSetFromHeader("example.com", "/", "__Host-a=1; Secure", kNow, true);            // missing explicit Path=/
    CookieSetFromHeader("example.com", "/", "__Host-b=1; Secure; Path=/app", kNow, true); // non-root Path
    CookieSetFromHeader("example.com", "/", "__Host-c=1; Secure; Path=/; Domain=example.com", kNow, true); // has Domain
    if (get("example.com", "/app", true) != 0)
    {
        STFAIL("prefix-reject-invalid");
    }
    CookieSetFromHeader("example.com", "/", "__Secure-ok=1; Secure; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "__Host-ok=2; Secure; Path=/", kNow, true);
    if (get("example.com", "/", true) == 0 || !contains(out, "__Secure-ok=1") || !contains(out, "__Host-ok=2"))
    {
        STFAIL("prefix-accept-valid");
    }

    // Test 13: SameSite attribute enforcement (Strict / Lax / None+Secure).
    JarClear();
    CookieSetFromHeader("example.com", "/", "badnone=1; SameSite=None; Path=/", kNow, true); // missing Secure
    if (get("example.com", "/", true) != 0)
    {
        STFAIL("samesite-none-requires-secure");
    }
    CookieSetFromHeader("example.com", "/", "ss_strict=1; SameSite=Strict; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "ss_lax=2; SameSite=Lax; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "ss_none=3; SameSite=None; Secure; Path=/", kNow, true);
    // Cross-site subresource: only SameSite=None sent.
    CookieBuildHeader("example.com", "/", true, kNow, /*is_same_site=*/false, /*is_top_level_safe_nav=*/false, out,
                      512);
    if (contains(out, "ss_strict=") || contains(out, "ss_lax=") || !contains(out, "ss_none=3"))
    {
        STFAIL("samesite-cross-subresource");
    }
    // Cross-site top-level safe navigation: Lax + None sent, Strict omitted.
    CookieBuildHeader("example.com", "/", true, kNow, /*is_same_site=*/false, /*is_top_level_safe_nav=*/true, out, 512);
    if (contains(out, "ss_strict=") || !contains(out, "ss_lax=2") || !contains(out, "ss_none=3"))
    {
        STFAIL("samesite-cross-topnav");
    }
    // Same-site: all three sent.
    CookieBuildHeader("example.com", "/", true, kNow, /*is_same_site=*/true, /*is_top_level_safe_nav=*/false, out, 512);
    if (!contains(out, "ss_strict=1") || !contains(out, "ss_lax=2") || !contains(out, "ss_none=3"))
    {
        STFAIL("samesite-same-site");
    }

    // Test 14: schemeful same-site classifier the browser feeds into the
    // 8-argument CookieBuildHeader (D-S8).
    if (!CookieIsSameSite(true, "a.example.com", true, "B.Example.COM.") ||
        !CookieIsSameSite(false, "example.com", false, "www.example.com") ||
        !CookieIsSameSite(true, "x.app.co.uk", true, "app.co.uk") ||
        !CookieIsSameSite(true, "10.0.0.1", true, "10.0.0.1"))
    {
        STFAIL("same-site-positive");
    }
    if (CookieIsSameSite(true, "example.com", false, "example.com") || // scheme differs
        CookieIsSameSite(true, "a.test", true, "b.test") || CookieIsSameSite(true, "a.co.uk", true, "b.co.uk") ||
        CookieIsSameSite(true, "alice.github.io", true, "bob.github.io") ||
        CookieIsSameSite(true, "10.0.0.1", true, "10.0.0.2") || CookieIsSameSite(true, "", true, "") ||
        CookieIsSameSite(true, nullptr, true, "a.test"))
    {
        STFAIL("same-site-negative");
    }
    // A cross-site subresource response may only set SameSite=None; Secure.
    JarClear();
    CookieSetFromHeader("example.com", "/", "xs_lax=1; Path=/", kNow, true, /*is_same_site=*/false,
                        /*is_top_level_nav=*/false);
    CookieSetFromHeader("example.com", "/", "xs_strict=1; SameSite=Strict; Path=/", kNow, true, false, false);
    CookieSetFromHeader("example.com", "/", "xs_none=1; SameSite=None; Secure; Path=/", kNow, true, false, false);
    // ... while a cross-site top-level navigation may set Lax / Strict.
    CookieSetFromHeader("example.com", "/", "nav_lax=1; Path=/", kNow, true, false, /*is_top_level_nav=*/true);
    get("example.com", "/", true);
    if (contains(out, "xs_lax=") || contains(out, "xs_strict=") || !contains(out, "xs_none=1") ||
        !contains(out, "nav_lax=1"))
    {
        STFAIL("same-site-set-gate");
    }

    // Persistence round-trip through memory: the exact serializer / parser
    // CookieJarSave / CookieJarLoad use, without the FAT32 calls (so the
    // user's COOKIES.TXT is never touched at boot).
    JarClear();
    CookieSetFromHeader("example.com", "/", "rt_a=1; Path=/; Max-Age=3600", kNow, true);
    CookieSetFromHeader("example.com", "/", "rt_b=two words; Secure; HttpOnly; SameSite=Strict; Path=/app", kNow, true);
    CookieSetFromHeader("www.example.com", "/", "rt_c=3; Domain=example.com; Path=/", kNow, true);
    static char persist_buf[4096];
    duetos::u32 persist_len = 0;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
        persist_len = SerializeJarLocked(persist_buf, static_cast<duetos::u32>(sizeof(persist_buf)));
        sync::SpinLockRelease(g_jar_lock, flags);
    }
    JarClear();
    if (persist_len == 0 || persist_len >= sizeof(persist_buf) || get("example.com", "/app", true) != 0)
    {
        STFAIL("persist-serialize");
    }
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
        DeserializeJarLocked(persist_buf, persist_len);
        sync::SpinLockRelease(g_jar_lock, flags);
    }
    // All three come back with name, value (spaces intact), path and domain scope.
    get("example.com", "/app", true);
    if (!contains(out, "rt_a=1") || !contains(out, "rt_b=two words") || !contains(out, "rt_c=3"))
    {
        STFAIL("persist-roundtrip");
    }
    // Secure and Path survived: rt_b is withheld over plain HTTP and outside /app.
    get("example.com", "/app", false);
    if (contains(out, "rt_b=") || !contains(out, "rt_a=1"))
    {
        STFAIL("persist-secure-flag");
    }
    get("example.com", "/", true);
    if (contains(out, "rt_b="))
    {
        STFAIL("persist-path");
    }
    // host_only survived: rt_a (host-only) is not sent to a subdomain, rt_c (Domain=) is.
    get("sub.example.com", "/", true);
    if (contains(out, "rt_a=") || !contains(out, "rt_c=3"))
    {
        STFAIL("persist-host-only");
    }
    // Expiry survived: past Max-Age rt_a is gone, the session cookie rt_c stays.
    CookieBuildHeader("example.com", "/", true, kNow + 7200, out, 512);
    if (contains(out, "rt_a=") || !contains(out, "rt_c=3"))
    {
        STFAIL("persist-expiry");
    }
    // A malformed file replaces the jar with nothing: short lines, a
    // non-0/1 flag, and a 10-field line (injected tab) are all dropped.
    {
        static const char kBadFile[] = "only\tthree\tfields\n"
                                       "n\tv\texample.com\t/\t0\t2\t1\t0\t1\n"
                                       "n\tv\texample.com\t/\t0\t0\t1\t0\t1\textra\n";
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_jar_lock);
        DeserializeJarLocked(kBadFile, static_cast<duetos::u32>(sizeof(kBadFile) - 1));
        sync::SpinLockRelease(g_jar_lock, flags);
    }
    if (get("example.com", "/", true) != 0)
    {
        STFAIL("persist-malformed-rejected");
    }

#undef STFAIL

    JarClear();

    SerialWrite(
        "[cookie-selftest] PASS (set+match, secure-gate, expiry, overwrite, "
        "domain-suffix, ordering, host-only, psl+ip, prefixes, samesite, same-site classify+set-gate all verified; "
        "disk round-trip GAP'd)\n");
}

} // namespace duetos::net
