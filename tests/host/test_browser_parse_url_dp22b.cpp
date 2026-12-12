// dp22b: browser ParseUrl port parsing (kernel/apps/browser.cpp), extracted
// verbatim by host_kernel_function. The port used to be range-checked only
// after the digit loop, so a long digit run wrapped u32 back into range:
// "https://claude.ai:4294967739/code" parsed as port 443 - i.e. the
// privileged origin's port - instead of failing. Every port > 65535 must make
// the URL unparseable (ok == false), however many digits it has.

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>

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
    char path[160];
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
} // namespace

int main()
{
    TestPorts();
    return ::duetos_host_test::finish_main("browser_parse_url_dp22b");
}
