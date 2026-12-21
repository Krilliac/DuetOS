// dp22b: browser ParseUrl port parsing (kernel/apps/browser.cpp), extracted
// verbatim by host_kernel_function. The port used to be range-checked only
// after the digit loop, so a long digit run wrapped u32 back into range:
// "https://claude.ai:4294967739/code" parsed as port 443 - i.e. the
// privileged origin's port - instead of failing. Every port > 65535 must make
// the URL unparseable (ok == false), however many digits it has.

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>
#include <string>

namespace
{
using duetos::u16;
using duetos::u32;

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
    char path[256];
};

#include "dp22b_parse_url.inc"

void TestPorts()
{
    const ParsedUrl good = ParseUrl("https://claude.ai:8443/code");
    EXPECT_TRUE(good.ok);
    EXPECT_EQ(static_cast<u32>(good.port), 8443u);
    EXPECT_STREQ(good.host, "claude.ai");
    const ParsedUrl dflt = ParseUrl("https://claude.ai/code");
    EXPECT_TRUE(dflt.ok);
    EXPECT_EQ(static_cast<u32>(dflt.port), 443u);
    EXPECT_TRUE(ParseUrl("http://h:65535/").ok);

    // 2^32 + 443 wraps to 443 under u32 arithmetic.
    const char* bad[] = {
        "https://claude.ai:4294967739/code",           "https://claude.ai:65536/code",
        "https://claude.ai:99999999999999999999/code", "https://claude.ai:0/code",
        "https://claude.ai:4294967296/code", // wraps to 0
        "https://claude.ai:4295032832/code", // 2^32 + 65536
    };
    for (const char* url : bad)
    {
        const ParsedUrl p = ParseUrl(url);
        EXPECT_FALSE(p.ok);
    }
}

// fx-net: a host or path that does not fit is refused, never cut. http.cpp
// connects to the full name, so a cut one made the page count as another site
// (SameSite cookies of "bank.com" for a page served by evil.com).
void TestNothingIsCut()
{
    const std::string a(63, 'a');
    const std::string b(54, 'b');
    const std::string spoof = "http://" + a + "." + b + ".bank.com.evil.com/x";
    EXPECT_FALSE(ParseUrl(spoof.c_str()).ok);

    const std::string host127 = a + "." + a; // 127 characters: the longest that fits
    const ParsedUrl fits = ParseUrl(("https://" + host127 + "/p").c_str());
    EXPECT_TRUE(fits.ok);
    EXPECT_STREQ(fits.host, host127.c_str());
    EXPECT_STREQ(fits.path, "/p");
    EXPECT_TRUE(ParseUrl(("https://" + host127).c_str()).ok);
    EXPECT_FALSE(ParseUrl(("https://" + host127 + "c/p").c_str()).ok);

    const std::string path255 = "/" + std::string(254, 'p');
    const ParsedUrl longest = ParseUrl(("http://h" + path255 + "#frag").c_str());
    EXPECT_TRUE(longest.ok);
    EXPECT_STREQ(longest.path, path255.c_str());
    EXPECT_FALSE(ParseUrl(("http://h" + path255 + "q").c_str()).ok);
}
} // namespace

int main()
{
    TestPorts();
    TestNothingIsCut();
    return ::duetos_host_test::finish_main("browser_parse_url_dp22b");
}
