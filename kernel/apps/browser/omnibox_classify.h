#pragma once

// Freestanding omnibox input classifier — pure char logic, no kernel or
// std dependencies, so tests/host can exercise it directly (and the
// browser includes it from kernel space). Decides whether typed text is
// a URL to navigate or a search query, and builds a search URL.
//
// Without this, the URL bar fed every typed string straight into the
// fetch path: a bare word like "weather" became host "weather" -> DNS
// failure -> blank page, which read to the user as "nothing happens /
// back to the search bar". See docs/browser/2026-06-08-render-diagnosis.
// OmniboxNormalizeUrl canonicalises a scheme-less URL to https:// (http:// only
// for localhost / IPv4 literal / :80).

namespace duetos::apps::browser
{

// Where the "Docs" tile and `open docs` go: the project's documentation home.
// (The repository's GitHub "wiki" tab is disabled; the wiki lives in-tree.)
inline constexpr char kBrowserDocsUrl[] = "https://github.com/Krilliac/DuetOS/blob/main/wiki/Home.md";

// True if `s` should be navigated as a URL/host; false if it should be
// sent to a search engine. Heuristic (Chromium-style "what you typed"):
//   - explicit "scheme://"            -> URL
//   - any internal whitespace         -> search (multi-word query)
//   - "localhost" [:port|/path]       -> URL
//   - a dotted host before the path   -> URL  (google.com, 192.168.1.1)
//   - otherwise (bare word, no dot)   -> search
inline bool OmniboxLooksLikeUrl(const char* s)
{
    if (s == nullptr)
    {
        return false;
    }
    // Trim leading whitespace.
    while (*s == ' ' || *s == '\t')
    {
        ++s;
    }
    if (*s == '\0')
    {
        return false;
    }

    // Explicit "scheme://" before any space -> URL.
    for (const char* p = s; *p != '\0' && *p != ' ' && *p != '\t'; ++p)
    {
        if (p[0] == ':' && p[1] == '/' && p[2] == '/')
        {
            return true;
        }
    }

    // Any internal whitespace (a space followed by more non-space
    // content) means a multi-word query -> search. Trailing spaces are
    // ignored.
    for (const char* p = s; *p != '\0'; ++p)
    {
        if (*p == ' ' || *p == '\t')
        {
            for (const char* q = p + 1; *q != '\0'; ++q)
            {
                if (*q != ' ' && *q != '\t')
                {
                    return false;
                }
            }
            break;
        }
    }

    // "localhost" optionally followed by :port or /path.
    {
        const char* lit = "localhost";
        const char* p = s;
        const char* q = lit;
        while (*q != '\0' && *p == *q)
        {
            ++p;
            ++q;
        }
        if (*q == '\0' && (*p == '\0' || *p == ':' || *p == '/'))
        {
            return true;
        }
    }

    // Dotted host: a '.' in the host part (everything before the first
    // '/' or whitespace), neither leading nor trailing-of-host. Catches
    // google.com, example.com/path, 192.168.1.1; rejects a lone ".".
    const char* host_end = s;
    while (*host_end != '\0' && *host_end != '/' && *host_end != ' ' && *host_end != '\t')
    {
        ++host_end;
    }
    for (const char* p = s; p < host_end; ++p)
    {
        if (*p == '.' && p != s && (p + 1) < host_end)
        {
            return true;
        }
    }
    return false;
}

// Percent-encode `query` (x-www-form-urlencoded: space -> '+', the
// unreserved set [A-Za-z0-9-_.~] literal, everything else -> %XX) into a
// search URL written NUL-terminated into `out`, bounded by `cap`. Returns
// false, with `out` empty, when it does not fit: a cut query is another search.
// Default engine: DuckDuckGo's lightweight HTML endpoint (its leaf
// chains to an embedded root, and the no-JS page suits the v0 engine).
inline bool OmniboxBuildSearchUrl(const char* query, char* out, unsigned cap)
{
    if (out == nullptr || cap == 0)
    {
        return false;
    }
    unsigned n = 0;
    bool fits = true;
    const auto put = [&](char c)
    {
        if (n + 1 < cap)
        {
            out[n++] = c;
        }
        else
        {
            fits = false;
        }
    };
    for (const char* p = "https://duckduckgo.com/html/?q="; *p != '\0'; ++p)
    {
        put(*p);
    }
    const char* kHex = "0123456789ABCDEF";
    if (query != nullptr)
    {
        while (*query == ' ' || *query == '\t')
        {
            ++query;
        }
        for (const char* p = query; *p != '\0' && fits; ++p)
        {
            const char c = *p;
            const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                                    c == '-' || c == '_' || c == '.' || c == '~';
            if (c == ' ' || unreserved)
            {
                put(c == ' ' ? '+' : c);
            }
            else
            {
                const unsigned char b = static_cast<unsigned char>(c);
                put('%');
                put(kHex[(b >> 4) & 0xF]);
                put(kHex[b & 0xF]);
            }
        }
    }
    out[fits ? n : 0] = '\0';
    return fits;
}

// Canonicalise a URL the user typed into the omnibox (call only when
// OmniboxLooksLikeUrl() is true). Trims surrounding whitespace.
//   - an explicit "scheme://" (RFC 3986 scheme chars) is kept, with the
//     scheme lowered (ParseUrl matches lowercase only): "http://h" stays HTTP;
//   - otherwise "https://" is prepended, so a bare "example.com" is never
//     fetched in cleartext;
//   - EXCEPT "localhost", an IPv4 literal, or an explicit ":80", which get
//     "http://" (LAN / dev devices; matches mainstream browser typed-navigation
//     policy; type https:// explicitly to reach an IP-SAN host).
// No fallback to HTTP on TLS failure is attempted anywhere (that would be an
// attacker-triggerable downgrade). Returns false (out = "") if the result
// does not fit in `cap` bytes including the NUL.
inline bool OmniboxNormalizeUrl(const char* typed, char* out, unsigned cap)
{
    if (out == nullptr || cap == 0)
    {
        return false;
    }
    out[0] = '\0';
    if (typed == nullptr)
    {
        return false;
    }
    while (*typed == ' ' || *typed == '\t')
    {
        ++typed;
    }
    unsigned len = 0;
    while (typed[len] != '\0')
    {
        ++len;
    }
    while (len > 0 && (typed[len - 1] == ' ' || typed[len - 1] == '\t'))
    {
        --len;
    }
    if (len == 0)
    {
        return false;
    }

    // Explicit scheme? ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) "://"
    unsigned schemeLen = 0; // > 0 only when an explicit scheme was typed
    {
        const char c0 = typed[0];
        if ((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z'))
        {
            unsigned i = 1;
            while (i < len)
            {
                const char c = typed[i];
                const bool schemeChar = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                                        c == '+' || c == '-' || c == '.';
                if (!schemeChar)
                {
                    break;
                }
                ++i;
            }
            if (i + 2 < len && typed[i] == ':' && typed[i + 1] == '/' && typed[i + 2] == '/')
            {
                schemeLen = i;
            }
        }
    }

    const char* prefix = "";
    if (schemeLen == 0)
    {
        // Host = up to ':', '/', '?', '#'; optional ":port" after it.
        unsigned hostEnd = 0;
        while (hostEnd < len && typed[hostEnd] != ':' && typed[hostEnd] != '/' && typed[hostEnd] != '?' &&
               typed[hostEnd] != '#')
        {
            ++hostEnd;
        }
        bool ipv4Literal = hostEnd > 0;
        for (unsigned i = 0; i < hostEnd; ++i)
        {
            if (!((typed[i] >= '0' && typed[i] <= '9') || typed[i] == '.'))
            {
                ipv4Literal = false;
                break;
            }
        }
        bool isLocalhost = (hostEnd == 9);
        const char* lit = "localhost";
        for (unsigned i = 0; isLocalhost && i < 9; ++i)
        {
            const char c = (typed[i] >= 'A' && typed[i] <= 'Z') ? static_cast<char>(typed[i] + 32) : typed[i];
            isLocalhost = (c == lit[i]);
        }
        bool port80 = false;
        if (hostEnd < len && typed[hostEnd] == ':')
        {
            unsigned p = hostEnd + 1;
            unsigned port = 0;
            unsigned digits = 0;
            while (p < len && typed[p] >= '0' && typed[p] <= '9' && digits < 6)
            {
                port = port * 10 + static_cast<unsigned>(typed[p] - '0');
                ++p;
                ++digits;
            }
            const bool portEnds = (p == len || typed[p] == '/' || typed[p] == '?' || typed[p] == '#');
            port80 = digits > 0 && port == 80 && portEnds;
        }
        prefix = (isLocalhost || ipv4Literal || port80) ? "http://" : "https://";
    }

    unsigned n = 0;
    for (const char* p = prefix; *p != '\0'; ++p)
    {
        if (n + 1 >= cap)
        {
            out[0] = '\0';
            return false;
        }
        out[n++] = *p;
    }
    for (unsigned i = 0; i < len; ++i)
    {
        if (n + 1 >= cap)
        {
            out[0] = '\0';
            return false;
        }
        char c = typed[i];
        if (i < schemeLen && c >= 'A' && c <= 'Z')
        {
            c = static_cast<char>(c - 'A' + 'a'); // RFC 3986: schemes are case-insensitive
        }
        out[n++] = c;
    }
    out[n] = '\0';
    return true;
}

// High-level intent classification for unified "Ask anything, or type a URL"
// inputs (Omnibox + Start Page prompt). Keeps OmniboxLooksLikeUrl /
// OmniboxBuildSearchUrl / OmniboxNormalizeUrl unchanged while letting callers
// distinguish URLs, deterministic on-device Assistant queries, and web searches.
enum class OmniboxIntentKind : unsigned char
{
    Empty = 0,
    Url = 1,
    Assistant = 2,
    WebSearch = 3,
};

// True when `typed` is an Assistant request rather than something to search for:
// "?...", "@page ...", "ask <calculation or page command>", "= ...", or a whole
// line that is a calculation or unit/base conversion. Plain dates, ranges, phone
// numbers, model names and bare literals are searches. Defined in
// assistant_heuristic.cpp, which owns the expression parser. Pure.
bool OmniboxShouldRouteToAssistant(const char* typed);

OmniboxIntentKind OmniboxClassifyInput(const char* typed);

} // namespace duetos::apps::browser
