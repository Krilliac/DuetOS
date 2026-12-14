/*
 * Hosted test, deep-pass wave 3 held patch w3u-d5 (BS41 in shell_wget.cpp):
 *   - ParseUrl stops the host at '?' and '#', never smuggling query or
 *     fragment into the hostname.
 *   - Fragment ("#...") is dropped and never included in the request target.
 *   - Query without explicit "/" produces "/?query".
 *   - Control/whitespace, userinfo '@', and '\\' in host are refused.
 */

#include "host_test_helper.h"
#include "util/types.h"

#include <cstring>
#include <string>

using namespace duetos;

namespace duetos::core::shell::internal
{

namespace
{

constexpr u16 kDefaultHttpPort = 80;
constexpr u16 kDefaultHttpsPort = 443;
constexpr u32 kSchemeHttp = 1;
constexpr u32 kSchemeHttps = 2;

struct ParsedUrl
{
    u32 scheme;
    char host[128];
    u16 port;
    char path[256];
};

#include "w3ud5_wget_str_case_eq.inc"
#include "w3ud5_wget_parse_url.inc"

} // namespace

} // namespace duetos::core::shell::internal

namespace
{

void TestWgetParseUrlBs41()
{
    using namespace duetos::core::shell::internal;
    ParsedUrl u{};

    // Query immediately after host: host="h", path="/?x=1".
    EXPECT_TRUE(ParseUrl("http://h?x=1", &u));
    EXPECT_EQ(u.scheme, kSchemeHttp);
    EXPECT_EQ(std::string(u.host), std::string("h"));
    EXPECT_EQ(u.port, 80u);
    EXPECT_EQ(std::string(u.path), std::string("/?x=1"));

    // Query + fragment immediately after host: fragment dropped.
    EXPECT_TRUE(ParseUrl("http://h?x=1#top", &u));
    EXPECT_EQ(std::string(u.host), std::string("h"));
    EXPECT_EQ(std::string(u.path), std::string("/?x=1"));

    // Fragment immediately after host: host="h", path="/".
    EXPECT_TRUE(ParseUrl("http://h#frag", &u));
    EXPECT_EQ(std::string(u.host), std::string("h"));
    EXPECT_EQ(std::string(u.path), std::string("/"));

    // Port followed directly by query or fragment.
    EXPECT_TRUE(ParseUrl("http://h:8080?a=1&b=2#sec", &u));
    EXPECT_EQ(std::string(u.host), std::string("h"));
    EXPECT_EQ(u.port, 8080u);
    EXPECT_EQ(std::string(u.path), std::string("/?a=1&b=2"));

    EXPECT_TRUE(ParseUrl("https://api.example.com:8443#ignored", &u));
    EXPECT_EQ(u.scheme, kSchemeHttps);
    EXPECT_EQ(std::string(u.host), std::string("api.example.com"));
    EXPECT_EQ(u.port, 8443u);
    EXPECT_EQ(std::string(u.path), std::string("/"));

    // Path + query + fragment: fragment never reaches the wire.
    EXPECT_TRUE(ParseUrl("http://example.com/dir/page?k=v#frag", &u));
    EXPECT_EQ(std::string(u.host), std::string("example.com"));
    EXPECT_EQ(std::string(u.path), std::string("/dir/page?k=v"));

    // Reject userinfo, backslash, control/space, empty port, port > 65535.
    EXPECT_FALSE(ParseUrl("http://user@example.com/a", &u));
    EXPECT_FALSE(ParseUrl("http://ex\\ample.com/a", &u));
    EXPECT_FALSE(ParseUrl("http://example.com/a b", &u));
    EXPECT_FALSE(ParseUrl("http://example.com/a\r\nX-Hdr: 1", &u));
    EXPECT_FALSE(ParseUrl("http://example.com:/a", &u));
    EXPECT_FALSE(ParseUrl("http://example.com:70000/a", &u));
}

} // namespace

int main()
{
    TestWgetParseUrlBs41();
    return duetos_host_test::finish_main("shell_wget_url_w3ud5");
}
