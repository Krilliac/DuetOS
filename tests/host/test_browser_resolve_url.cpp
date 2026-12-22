// fx-net: the browser never asks for a shortened URL. ResolveUrl, its helpers
// and FollowHref are compiled verbatim from kernel/apps/browser.cpp. ResolveUrl
// used to cut a long href to 255 characters, so the server saw another request
// (its last query fields gone) and the page looked normal.

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>
#include <string>

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u8;

constexpr u32 kUrlCap = 256; // as in browser.cpp

u32 StrLen(const char* s)
{
    return static_cast<u32>(std::strlen(s));
}

// Mirror of the struct right above ParseUrl in browser.cpp.
struct ParsedUrl
{
    bool ok;
    bool scheme_https;
    char host[128];
    u16 port;
    char path[kUrlCap];
};

// Mirror of the enum right above ResolveUrl in browser.cpp.
enum class UrlRefStatus : u8
{
    Ok,
    NotNavigable,
    TooLong,
    SamePage,
};

#include "fx_net_str_copy_cap.inc"

#include "fx_net_str_append.inc"

#include "fx_net_parse_url.inc"

#include "fx_net_normalize_url_path.inc"

#include "fx_net_append_origin.inc"

#include "fx_net_resolve_url.inc"

#include "fx_net_landed_url_usable.inc"

// The browser state FollowHref touches.
enum class Mode
{
    View,
    UrlEdit,
};
struct
{
    bool fetch_in_flight;
    char url[kUrlCap];
    u32 url_len;
    Mode mode;
} g_state = {};
struct
{
    char page_url[kUrlCap];
} g_images = {};
std::string g_status;
std::string g_started;
u32 g_starts = 0;

void NoticeSet(const char* msg)
{
    g_status = msg;
}
void SetMode(Mode next)
{
    g_state.mode = next;
}
void StartFetchFromPage(const char* url, const char*)
{
    ++g_starts;
    g_started = url;
}

#include "fx_net_follow_href.inc"

const std::string kPage = "http://h.test/dir/page.html?old=1";

void ExpectResolved(const std::string& ref, const std::string& want, const std::string& base = kPage)
{
    char out[kUrlCap];
    std::memset(out, 'Z', sizeof(out));
    ResolveUrl(base.c_str(), ref.c_str(), out, sizeof(out));
    EXPECT_STREQ(out, want.c_str());
}

void TestShortReferences()
{
    ExpectResolved("a/../b.html#x", "http://h.test/dir/b.html");
    ExpectResolved("?new=2", "http://h.test/dir/page.html?new=2");
    ExpectResolved("//other.test/p", "http://other.test/p");
    ExpectResolved("https://other.test:8443/p?q", "https://other.test:8443/p?q");
    ExpectResolved("mailto:a@b", "");
    ExpectResolved("#top", "");
}

// Every form of reference: the longest URL that fits is whole, one more
// character gives no URL at all.
void TestLongReferencesAreRefused()
{
    const struct
    {
        const char* ref_prefix;
        const char* resolved_prefix;
    } forms[] = {
        {"/t?pad=", "http://h.test/t?pad="},         {"http://h.test/t?pad=", "http://h.test/t?pad="},
        {"//h.test/t?pad=", "http://h.test/t?pad="}, {"?pad=", "http://h.test/dir/page.html?pad="},
        {"t?pad=", "http://h.test/dir/t?pad="},
    };
    for (const auto& f : forms)
    {
        const std::string pad(kUrlCap - 1 - std::strlen(f.resolved_prefix), 'a');
        const std::string longest = f.resolved_prefix + pad;
        ExpectResolved(f.ref_prefix + pad, longest);
        // What is not part of the URL does not count against it.
        ExpectResolved(f.ref_prefix + pad + "#" + std::string(300, 'f'), longest);
        ExpectResolved(f.ref_prefix + pad + std::string(40, ' '), longest);

        ExpectResolved(f.ref_prefix + pad + "b", "");
        ExpectResolved(f.ref_prefix + std::string(300, 'a') + "&keep=THE_END", "");
    }
}

// A path with many short segments fits the buffer and keeps all of them.
void TestManySegmentsAreKept()
{
    std::string path;
    for (int i = 0; i < 100; ++i)
        path += "/" + std::string(1, static_cast<char>('a' + i % 26));
    ExpectResolved(path, "http://h.test" + path);
    ExpectResolved(path + "/x/../z", "http://h.test" + path + "/z");
}

// The base's host does not fit a ParsedUrl. A relative reference used to come
// back as it was, and "img/a.png" was then fetched from the host "img".
void TestABaseThatDoesNotParse()
{
    const std::string host = std::string(63, 'a') + "." + std::string(54, 'b') + ".bank.com.evil.com";
    const std::string url = "http://" + host + "/x";
    EXPECT_TRUE(host.size() >= sizeof(ParsedUrl::host) && url.size() < kUrlCap);
    for (const std::string& base : {url, std::string(), std::string("duet://welcome")})
    {
        for (const char* ref : {"next.html", "img/a.png", "/abs", "?q=1", "//other.test/p"})
            ExpectResolved(ref, "", base);
        ExpectResolved("https://other.test/p", "https://other.test/p", base);
    }
    // So a redirect to it is refused, like one that is too long as a whole.
    EXPECT_FALSE(LandedUrlUsable(url.c_str(), kUrlCap));
    EXPECT_FALSE(LandedUrlUsable(("http://h.test/" + std::string(300, 'p')).c_str(), kUrlCap));
    EXPECT_TRUE(LandedUrlUsable(kPage.c_str(), kUrlCap));
    EXPECT_TRUE(LandedUrlUsable(("http://" + std::string(127, 'h') + "/x").c_str(), kUrlCap));
}

// A link that cannot be opened says why and leaves the page alone.
void TestFollowHref()
{
    const auto reset = []
    {
        StrCopyCap(g_images.page_url, kUrlCap, kPage.c_str());
        StrCopyCap(g_state.url, kUrlCap, kPage.c_str());
        g_state.url_len = StrLen(g_state.url);
        g_status.clear();
        g_started.clear();
        g_starts = 0;
    };
    reset();
    FollowHref("next.html");
    EXPECT_EQ(g_starts, 1u);
    EXPECT_STREQ(g_started.c_str(), "http://h.test/dir/next.html");
    EXPECT_STREQ(g_state.url, "http://h.test/dir/next.html");

    reset();
    FollowHref(("/t?pad=" + std::string(300, 'a') + "&keep=THE_END").c_str());
    EXPECT_EQ(g_starts, 0u);
    EXPECT_STREQ(g_state.url, kPage.c_str());
    EXPECT_TRUE(g_status.find("too long") != std::string::npos);

    reset();
    FollowHref("mailto:a@b");
    EXPECT_EQ(g_starts, 0u);
    EXPECT_STREQ(g_state.url, kPage.c_str());
    EXPECT_FALSE(g_status.empty());

    // A link into this page opens nothing and is no error.
    for (const char* ref : {"#sec", "  #sec", "#"})
    {
        reset();
        FollowHref(ref);
        EXPECT_EQ(g_starts, 0u);
        EXPECT_STREQ(g_state.url, kPage.c_str());
        EXPECT_TRUE(g_status.empty());
    }
}
} // namespace

int main()
{
    TestShortReferences();
    TestLongReferencesAreRefused();
    TestManySegmentsAreKept();
    TestABaseThatDoesNotParse();
    TestFollowHref();
    return ::duetos_host_test::finish_main("browser_resolve_url");
}
