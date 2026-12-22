// test_omnibox_classify.cpp — hosted unit test for the browser omnibox
// URL-vs-search classifier.
//
// Covers: kernel/apps/browser/omnibox_classify.h
//   OmniboxLooksLikeUrl()      — is typed text a URL/host or a search query?
//   OmniboxBuildSearchUrl()    — percent-encode a query into a search URL
//
// Heuristic contract (Chromium-style "what you typed"): an explicit
// scheme, or a dotted host / localhost / IP literal with NO internal
// whitespace -> navigate as a URL; anything containing a space, or a
// single bare word with no dot -> search. This is what makes typing
// "google.com" navigate while "weather" searches, instead of the old
// behaviour where every bare word became a host -> DNS-fail -> blank page.

#include "host_test_helper.h"

#include "../../kernel/apps/browser/omnibox_classify.h"

#include <string>

using namespace duetos_host_test;
using duetos::apps::browser::OmniboxBuildSearchUrl;
using duetos::apps::browser::OmniboxLooksLikeUrl;
using duetos::apps::browser::OmniboxNormalizeUrl;

int main()
{
    // ---- URLs: navigate ----
    EXPECT_TRUE(OmniboxLooksLikeUrl("google.com"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("http://example.com"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("https://example.com/path?q=1"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("example.com/some/path"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("sub.domain.co.uk"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("192.168.1.1"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("localhost"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("localhost:8080"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("localhost/page"));
    EXPECT_TRUE(OmniboxLooksLikeUrl("duet://welcome")); // internal scheme page
    EXPECT_TRUE(OmniboxLooksLikeUrl("  google.com  ")); // surrounding spaces trimmed

    // ---- Search queries: not a URL ----
    EXPECT_FALSE(OmniboxLooksLikeUrl("weather"));
    EXPECT_FALSE(OmniboxLooksLikeUrl("news today"));
    EXPECT_FALSE(OmniboxLooksLikeUrl("hello world"));
    EXPECT_FALSE(OmniboxLooksLikeUrl("what is 2.5")); // dot present but multi-word -> search
    EXPECT_FALSE(OmniboxLooksLikeUrl("."));           // lone dot is not a host
    EXPECT_FALSE(OmniboxLooksLikeUrl(""));            // empty
    EXPECT_FALSE(OmniboxLooksLikeUrl("   "));         // whitespace only
    EXPECT_FALSE(OmniboxLooksLikeUrl(nullptr));       // null-safe

    // ---- Search URL construction (x-www-form-urlencoded query) ----
    char out[256];
    OmniboxBuildSearchUrl("hello world", out, sizeof(out));
    EXPECT_STREQ(out, "https://duckduckgo.com/html/?q=hello+world");

    OmniboxBuildSearchUrl("c++ & rust", out, sizeof(out));
    EXPECT_STREQ(out, "https://duckduckgo.com/html/?q=c%2B%2B+%26+rust");

    OmniboxBuildSearchUrl("plain", out, sizeof(out));
    EXPECT_STREQ(out, "https://duckduckgo.com/html/?q=plain");

    // Leading spaces in the query are trimmed before encoding.
    OmniboxBuildSearchUrl("  spaced", out, sizeof(out));
    EXPECT_STREQ(out, "https://duckduckgo.com/html/?q=spaced");

    // A search that does not fit is refused whole, never cut (31 characters go
    // to the engine's address).
    const std::string fits(255 - 31, 'q');
    EXPECT_TRUE(OmniboxBuildSearchUrl(fits.c_str(), out, sizeof(out)));
    const std::string whole = "https://duckduckgo.com/html/?q=" + fits;
    EXPECT_STREQ(out, whole.c_str());
    EXPECT_FALSE(OmniboxBuildSearchUrl((fits + "q").c_str(), out, sizeof(out)));
    EXPECT_STREQ(out, "");
    OmniboxBuildSearchUrl((fits.substr(2) + "&").c_str(), out, sizeof(out)); // "%26" is one too many
    EXPECT_STREQ(out, "");

    // ---- Scheme canonicalisation: bare hosts default to HTTPS ----
    char nu[256];
    EXPECT_TRUE(OmniboxNormalizeUrl("example.com", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://example.com");
    EXPECT_TRUE(OmniboxNormalizeUrl("example.com/x", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://example.com/x");
    EXPECT_TRUE(OmniboxNormalizeUrl("  example.com  ", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://example.com");
    EXPECT_TRUE(OmniboxNormalizeUrl("example.com:8080/p", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://example.com:8080/p");
    EXPECT_TRUE(OmniboxNormalizeUrl("example.com/a://b", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://example.com/a://b");
    EXPECT_TRUE(OmniboxNormalizeUrl("a.b?x=http://c", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://a.b?x=http://c");
    // Explicit schemes are kept (http:// stays cleartext on purpose); the
    // scheme is lowered because ParseUrl matches lowercase only.
    EXPECT_TRUE(OmniboxNormalizeUrl("http://h", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "http://h");
    EXPECT_TRUE(OmniboxNormalizeUrl("https://a.b/c", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://a.b/c");
    EXPECT_TRUE(OmniboxNormalizeUrl("duet://welcome", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "duet://welcome");
    EXPECT_TRUE(OmniboxNormalizeUrl("HTTPS://Example.com/P", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "https://Example.com/P");
    // Hosts that are LAN/dev devices keep plain HTTP.
    EXPECT_TRUE(OmniboxNormalizeUrl("localhost:3000", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "http://localhost:3000");
    EXPECT_TRUE(OmniboxNormalizeUrl("192.168.1.1/admin", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "http://192.168.1.1/admin");
    EXPECT_TRUE(OmniboxNormalizeUrl("example.com:80", nu, sizeof(nu)));
    EXPECT_STREQ(nu, "http://example.com:80");
    // Overflow refuses rather than truncating ("https://example.com" is 19
    // chars + NUL = 20): cap 20 fits, cap 19 does not.
    char small[12];
    EXPECT_FALSE(OmniboxNormalizeUrl("example.com", small, sizeof(small)));
    EXPECT_STREQ(small, "");
    char edge[20];
    EXPECT_TRUE(OmniboxNormalizeUrl("example.com", edge, 20));
    EXPECT_STREQ(edge, "https://example.com");
    EXPECT_FALSE(OmniboxNormalizeUrl("example.com", edge, 19));
    EXPECT_STREQ(edge, "");
    EXPECT_FALSE(OmniboxNormalizeUrl("   ", nu, sizeof(nu)));
    EXPECT_FALSE(OmniboxNormalizeUrl(nullptr, nu, sizeof(nu)));

    return finish_main("omnibox_classify");
}
