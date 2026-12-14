// Wave 9 Slice 3 host regression suite (ASan+UBSan):
//   - kernel/net/cookies.{h,cpp}: RFC 6265bis Public-Suffix List (eTLD+1),
//     IP-literal Domain= guard, __Secure- / __Host- name prefixes, SameSite
//     (Lax / Strict / None + Secure requirement), persistence invariants, and
//     CookieSelfTest().
//   - kernel/net/http.{h,cpp}: RFC 9110 §6.5.1 HTTP/1.1 chunked trailer
//     parsing, OWS trimming, case-insensitive lookup, overflow cap, forbidden
//     trailer header filtering, malformed-line rejection, redirect reset, and
//     HttpSelfTest().
//   - kernel/net/drsh/drsh_desktop.cpp: DRSH desktop ResizeAck wire parser,
//     bounds clamping, invalid payload rejection, and DesktopChannelService
//     negotiated-viewport retransmit loopback.

#include "debug/probes.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/framebuffer.h"
#include "fs/fat32.h"
#include "host_test_helper.h"
#include "net/cookies.h"
#include "net/drsh/drsh_desktop_wire.h"
#include "net/drsh/drsh_internal.h"
#include "net/http.h"
#include "sched/sched.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace duetos::drivers::input
{
struct MousePacket
{
    u8 buttons;
    i8 dx;
    i8 dy;
};
void MouseInjectPacket(const MousePacket& p);
} // namespace duetos::drivers::input

namespace duetos::net::drsh::internal
{
bool NegotiateDesktopResizeAck(const u8* payload, u32 plen, u32 source_width, u32 source_height, u32* cur_width,
                               u32* cur_height, bool* geometry_changed);
} // namespace duetos::net::drsh::internal

// -----------------------------------------------------------------
// Hosted stubs for probes, FAT32 COOKIES.TXT, framebuffer, input,
// scheduler, and DRSH frame loopback.
// -----------------------------------------------------------------
namespace
{

using namespace duetos;

std::atomic<u32> g_selftest_probe_fails{0};

char g_mock_cookie_file[16384] = {};
u64 g_mock_cookie_len = 0;
bool g_mock_cookie_exists = false;
fs::fat32::Volume g_mock_fat_vol = {};

u32 g_sleep_ticks_calls = 0;
u32 g_kbd_events = 0;
u32 g_mouse_events = 0;

constexpr u32 kMockFbW = 64;
constexpr u32 kMockFbH = 64;
u8 g_mock_fb_pixels[kMockFbW * kMockFbH * 4] = {};
bool g_mock_fb_avail = true;

struct MockDrshFrame
{
    u8 type = 0;
    u8 channel = 0;
    std::vector<u8> payload;
};

std::vector<MockDrshFrame> g_drsh_tx_frames;
std::vector<MockDrshFrame> g_drsh_rx_queue;
std::size_t g_drsh_rx_cursor = 0;

void ResetDrshLoopback()
{
    g_drsh_tx_frames.clear();
    g_drsh_rx_queue.clear();
    g_drsh_rx_cursor = 0;
    g_sleep_ticks_calls = 0;
    g_kbd_events = 0;
    g_mouse_events = 0;
}

void CopyLiteral(char* dst, std::size_t cap, const char* src)
{
    const std::size_t n = std::strlen(src);
    const std::size_t take = (n + 1 < cap) ? n : (cap - 1);
    std::memcpy(dst, src, take);
    dst[take] = '\0';
}

bool ContainsSubstr(const char* haystack, const char* needle)
{
    return haystack != nullptr && needle != nullptr && std::strstr(haystack, needle) != nullptr;
}

} // namespace

namespace duetos::debug
{
void ProbeFire(ProbeId id, u64, u64)
{
    if (id == ProbeId::kBootSelftestFail)
    {
        g_selftest_probe_fails.fetch_add(1, std::memory_order_relaxed);
    }
}
} // namespace duetos::debug

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 index)
{
    return (index == 0) ? &g_mock_fat_vol : nullptr;
}

bool Fat32LookupPath(const Volume* v, const char* path, DirEntry* out)
{
    if (v == nullptr || path == nullptr || !g_mock_cookie_exists || std::strcmp(path, "COOKIES.TXT") != 0)
    {
        return false;
    }
    if (out != nullptr)
    {
        *out = {};
        out->size_bytes = static_cast<u32>(g_mock_cookie_len);
    }
    return true;
}

i64 Fat32ReadFile(const Volume* v, const DirEntry*, void* out, u64 max)
{
    if (v == nullptr || out == nullptr || !g_mock_cookie_exists)
    {
        return -1;
    }
    const u64 n = (g_mock_cookie_len < max) ? g_mock_cookie_len : max;
    std::memcpy(out, g_mock_cookie_file, static_cast<std::size_t>(n));
    return static_cast<i64>(n);
}

bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    if (v == nullptr || path == nullptr || std::strcmp(path, "COOKIES.TXT") != 0)
    {
        return false;
    }
    g_mock_cookie_exists = false;
    g_mock_cookie_len = 0;
    return true;
}

i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    if (v == nullptr || path == nullptr || buf == nullptr || std::strcmp(path, "COOKIES.TXT") != 0 ||
        len > sizeof(g_mock_cookie_file))
    {
        return -1;
    }
    std::memcpy(g_mock_cookie_file, buf, static_cast<std::size_t>(len));
    g_mock_cookie_len = len;
    g_mock_cookie_exists = true;
    return static_cast<i64>(len);
}
// CookieJarSave's staged replace (w3u-d5 BS36): commits straight to the mock.
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* final_path, const char*,
                                                   const void* buf, u64 len)
{
    if (v == nullptr || final_path == nullptr || std::strcmp(final_path, "COOKIES.TXT") != 0 ||
        (buf == nullptr && len != 0) || len > sizeof(g_mock_cookie_file))
        return Fat32ReplaceStatus::Invalid;
    if (len != 0)
        std::memcpy(g_mock_cookie_file, buf, static_cast<std::size_t>(len));
    g_mock_cookie_len = len;
    g_mock_cookie_exists = true;
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace duetos::drivers::video
{
bool FramebufferAvailable()
{
    return g_mock_fb_avail;
}

FramebufferInfo FramebufferGet()
{
    FramebufferInfo info{};
    info.virt = g_mock_fb_pixels;
    info.phys = 0;
    info.width = kMockFbW;
    info.height = kMockFbH;
    info.pitch = kMockFbW * 4u;
    info.bpp = 32;
    return info;
}

FramebufferColorLayout FramebufferGetColorLayout()
{
    return FramebufferDefaultBgrxLayout();
}
} // namespace duetos::drivers::video

namespace duetos::drivers::input
{
void KeyboardInjectEvent(const KeyEvent&)
{
    ++g_kbd_events;
}

void MouseInjectPacket(const MousePacket&)
{
    ++g_mouse_events;
}
} // namespace duetos::drivers::input

namespace duetos::sched
{
void SchedSleepTicks(u64)
{
    ++g_sleep_ticks_calls;
}
} // namespace duetos::sched

namespace duetos::net::drsh::internal
{
bool SendFrame(DrshTransport&, DrshSession&, u8 type, u8 channel, const u8* payload, u32 payload_len)
{
    MockDrshFrame f{};
    f.type = type;
    f.channel = channel;
    if (payload != nullptr && payload_len > 0)
    {
        f.payload.assign(payload, payload + payload_len);
    }
    g_drsh_tx_frames.push_back(f);
    return true;
}

bool RecvFrame(DrshTransport&, DrshSession&, u8* out_type, u8* out_channel, u8* out_payload, u32* out_payload_len)
{
    if (g_drsh_rx_cursor >= g_drsh_rx_queue.size())
    {
        return false;
    }
    const MockDrshFrame& f = g_drsh_rx_queue[g_drsh_rx_cursor++];
    *out_type = f.type;
    *out_channel = f.channel;
    *out_payload_len = static_cast<u32>(f.payload.size());
    if (!f.payload.empty())
    {
        std::memcpy(out_payload, f.payload.data(), f.payload.size());
    }
    return true;
}
} // namespace duetos::net::drsh::internal

namespace
{

// =================================================================
// 1. RFC 6265bis Public-Suffix List & IP-Literal Guard
// =================================================================
void TestCookiePublicSuffixAndIpGuard()
{
    using namespace duetos::net;

    // Single-label TLDs (mixed case, leading/trailing dots).
    const char* single_labels[] = {
        "com", "org", "net", "edu",   "gov",       "mil",  "int",  "io",    "dev",
        "app", "ai",  "co",  "uk",    "de",        "fr",   "jp",   "au",    "ca",
        "nl",  "ch",  "se",  "local", "localhost", ".com", "COM.", ".ORG.", "LocalHost.",
    };
    for (const char* d : single_labels)
    {
        EXPECT_TRUE(CookieIsPublicSuffix(d));
    }

    // Multi-label public suffixes (including mixed case and leading/trailing dots).
    const char* multi_labels[] = {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.nz",
        "com.br",
        "com.cn",
        "co.kr",
        "co.in",
        "com.mx",
        "com.sg",
        "com.hk",
        "com.tw",
        "github.io",
        "gitlab.io",
        "pages.dev",
        "workers.dev",
        "appspot.com",
        "herokuapp.com",
        "netlify.app",
        "vercel.app",
        "cloudfront.net",
        "azurewebsites.net",
        "s3.amazonaws.com",
        ".CO.UK.",
        "GitHub.IO.",
        ".Pages.Dev",
        "S3.AmazonAWS.COM.",
    };
    for (const char* d : multi_labels)
    {
        EXPECT_TRUE(CookieIsPublicSuffix(d));
    }

    // Names that are not themselves public suffixes, and degenerate inputs.
    // Not being a suffix does not make a name a valid Domain= scope: the
    // guard also requires the host's registrable domain (see below).
    const char* allowed[] = {
        "example.com",
        "app.co.uk",
        "user.github.io",
        "site.pages.dev",
        "bucket.s3.amazonaws.com",
        "sub.example.com",
        "my-app.herokuapp.com",
        // Not a Public Suffix List rule (only s3.amazonaws.com and other
        // service sub-zones are), so it classifies as registrable (D-S6).
        "amazonaws.com",
    };
    for (const char* d : allowed)
    {
        EXPECT_FALSE(CookieIsPublicSuffix(d));
    }
    EXPECT_FALSE(CookieIsPublicSuffix(nullptr));
    EXPECT_FALSE(CookieIsPublicSuffix(""));
    EXPECT_FALSE(CookieIsPublicSuffix("."));
    EXPECT_FALSE(CookieIsPublicSuffix(".."));

    constexpr i64 kNow = 1776000000ll;
    char hdr[512] = {};
    CookieJarClear();

    // Setting cookies with Domain=<public suffix> must be rejected when != host.
    CookieSetFromHeader("example.com", "/", "a=1; Domain=com; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "b=1; Domain=.COM; Path=/", kNow, true);
    CookieSetFromHeader("app.co.uk", "/", "c=1; Domain=co.uk; Path=/", kNow, true);
    CookieSetFromHeader("app.co.uk", "/", "d=1; Domain=.CO.UK; Path=/", kNow, true);
    CookieSetFromHeader("user.github.io", "/", "e=1; Domain=github.io; Path=/", kNow, true);
    CookieSetFromHeader("site.pages.dev", "/", "f=1; Domain=.pages.dev; Path=/", kNow, true);
    CookieSetFromHeader("bucket.s3.amazonaws.com", "/", "g=1; Domain=s3.amazonaws.com; Path=/", kNow, true);
    EXPECT_EQ(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("app.co.uk", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("user.github.io", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("site.pages.dev", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("bucket.s3.amazonaws.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // A Domain= above a nested suffix is outside the setter's registrable
    // domain even though it is not itself a suffix: one s3 tenant may not
    // scope a cookie to amazonaws.com and reach every other tenant.
    CookieSetFromHeader("bucket.s3.amazonaws.com", "/", "h=1; Domain=amazonaws.com; Path=/", kNow, true);
    EXPECT_EQ(CookieBuildHeader("other.s3.amazonaws.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("bucket.s3.amazonaws.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // Allowed eTLD+1 domain cookies succeed and match subdomains.
    CookieSetFromHeader("sub.app.co.uk", "/", "uk=ok; Domain=app.co.uk; Path=/", kNow, true);
    CookieSetFromHeader("sub.user.github.io", "/", "gh=ok; Domain=user.github.io; Path=/", kNow, true);
    EXPECT_TRUE(CookieBuildHeader("other.app.co.uk", "/", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "uk=ok"));
    EXPECT_TRUE(CookieBuildHeader("other.user.github.io", "/", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "gh=ok"));

    // RFC 6265 §5.3 step 5: Domain matching exact request host that is a public suffix
    // downgrades to host-only (does NOT leak to subdomains).
    CookieJarClear();
    CookieSetFromHeader("localhost", "/", "dev=1; Domain=localhost; Path=/", kNow, true);
    EXPECT_TRUE(CookieBuildHeader("localhost", "/", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "dev=1"));
    EXPECT_EQ(CookieBuildHeader("sub.localhost", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // IPv4 and IPv6 literal hosts reject ANY explicit Domain= attribute, while allowing host-only.
    CookieJarClear();
    CookieSetFromHeader("127.0.0.1", "/", "ip4=bad; Domain=127.0.0.1; Path=/", kNow, true);
    CookieSetFromHeader("192.168.1.1", "/", "ip4b=bad; Domain=.192.168.1.1; Path=/", kNow, true);
    CookieSetFromHeader("::1", "/", "ip6=bad; Domain=::1; Path=/", kNow, true);
    CookieSetFromHeader("[::1]", "/", "ip6b=bad; Domain=[::1]; Path=/", kNow, true);
    CookieSetFromHeader("2001:db8::1", "/", "ip6c=bad; Domain=2001:db8::1; Path=/", kNow, true);
    EXPECT_EQ(CookieBuildHeader("127.0.0.1", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("192.168.1.1", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("::1", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("[::1]", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    EXPECT_EQ(CookieBuildHeader("2001:db8::1", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // Host-only (no Domain=) on IP literal is permitted.
    CookieSetFromHeader("127.0.0.1", "/", "ip4=ok; Path=/", kNow, true);
    EXPECT_TRUE(CookieBuildHeader("127.0.0.1", "/", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(std::strcmp(hdr, "ip4=ok") == 0);
    CookieJarClear();
}

// =================================================================
// 2. RFC 6265bis __Secure- and __Host- Name Prefixes
// =================================================================
void TestCookieNamePrefixes()
{
    using namespace duetos::net;

    constexpr i64 kNow = 1776000000ll;
    char hdr[512] = {};
    CookieJarClear();

    // __Secure- rejection variants.
    CookieSetFromHeader("example.com", "/", "__Secure-noattr=1; Path=/", kNow, /*is_secure=*/true);
    CookieSetFromHeader("example.com", "/", "__Secure-http=1; Secure; Path=/", kNow, /*is_secure=*/false);
    EXPECT_EQ(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // __Secure- acceptance variants (host-only and explicit valid Domain=).
    CookieSetFromHeader("sub.example.com", "/", "__Secure-ok=1; Secure; Path=/", kNow, /*is_secure=*/true);
    CookieSetFromHeader("sub.example.com", "/", "__Secure-dom=2; Secure; Domain=example.com; Path=/", kNow,
                        /*is_secure=*/true);
    EXPECT_TRUE(CookieBuildHeader("sub.example.com", "/", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "__Secure-ok=1"));
    EXPECT_TRUE(ContainsSubstr(hdr, "__Secure-dom=2"));
    EXPECT_EQ(CookieBuildHeader("sub.example.com", "/", false, kNow, hdr, sizeof(hdr)), 0u);

    // __Host- rejection variants.
    CookieJarClear();
    CookieSetFromHeader("example.com", "/", "__Host-nosec=1; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "__Host-http=1; Secure; Path=/", kNow, false);
    CookieSetFromHeader("example.com", "/", "__Host-dom=1; Secure; Path=/; Domain=example.com", kNow, true);
    CookieSetFromHeader("example.com", "/", "__Host-emptydom=1; Secure; Path=/; Domain=", kNow, true);
    CookieSetFromHeader("example.com", "/", "__Host-nopath=1; Secure", kNow, true);
    CookieSetFromHeader("example.com", "/", "__Host-subpath=1; Secure; Path=/app", kNow, true);
    CookieSetFromHeader("example.com", "/", "__Host-slash2=1; Secure; Path=//", kNow, true);
    EXPECT_EQ(CookieBuildHeader("example.com", "/app", true, kNow, hdr, sizeof(hdr)), 0u);

    // __Host- acceptance: Secure + is_secure + no Domain + explicit Path=/.
    CookieSetFromHeader("example.com", "/nested/page", "__Host-sid=xyz; Secure; Path=/", kNow, true);
    EXPECT_TRUE(CookieBuildHeader("example.com", "/other", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(std::strcmp(hdr, "__Host-sid=xyz") == 0);
    // Must be host-only (never sent to subdomains).
    EXPECT_EQ(CookieBuildHeader("sub.example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // Case-sensitive prefix check per RFC 6265bis §4.1.3: lowercase variants are ordinary cookies.
    CookieJarClear();
    CookieSetFromHeader("example.com", "/", "__secure-ci=1; Path=/", kNow, false);
    CookieSetFromHeader("example.com", "/", "__host-ci=2; Path=/app", kNow, false);
    EXPECT_TRUE(CookieBuildHeader("example.com", "/app", false, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "__secure-ci=1"));
    EXPECT_TRUE(ContainsSubstr(hdr, "__host-ci=2"));
    CookieJarClear();
}

// =================================================================
// 3. RFC 6265bis SameSite Attribute & Persistence Round-Trip
// =================================================================
void TestCookieSameSiteAndPersistence()
{
    using namespace duetos::net;

    constexpr i64 kNow = 1776000000ll;
    char hdr[512] = {};
    CookieJarClear();

    // SameSite=None without Secure MUST be rejected; with Secure over HTTP also rejected.
    CookieSetFromHeader("example.com", "/", "bad_none=1; SameSite=None; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "bad_none_http=1; SameSite=None; Secure; Path=/", kNow, false);
    EXPECT_EQ(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);

    // Valid SameSite variants (case-insensitive values + absent/unrecognized -> Lax).
    CookieSetFromHeader("example.com", "/", "s_strict=1; SameSite=STRICT; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "s_lax=2; SameSite=lax; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "s_default=3; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "s_unknown=4; SameSite=FutureMode; Path=/", kNow, true);
    CookieSetFromHeader("example.com", "/", "s_none=5; SameSite=NoNe; Secure; Path=/", kNow, true);

    // 1. Same-site subresource (is_same_site=true, is_top_level_safe_nav=false): all 5 sent over HTTPS.
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, true, false, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "s_strict=1"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_lax=2"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_default=3"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_unknown=4"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_none=5"));

    // 2. Cross-site top-level safe nav (is_same_site=false, is_top_level_safe_nav=true):
    //    Strict omitted; Lax/default/unknown/None sent.
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, false, true, hdr, sizeof(hdr)) > 0u);
    EXPECT_FALSE(ContainsSubstr(hdr, "s_strict="));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_lax=2"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_default=3"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_unknown=4"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_none=5"));

    // 3. Cross-site subresource (is_same_site=false, is_top_level_safe_nav=false):
    //    ONLY SameSite=None sent over HTTPS; NOTHING sent over HTTP.
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, false, false, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(std::strcmp(hdr, "s_none=5") == 0);
    EXPECT_EQ(CookieBuildHeader("example.com", "/", false, kNow, false, false, hdr, sizeof(hdr)), 0u);

    // 4. Legacy 6-arg overload forwards as same-site top-level safe nav.
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "s_strict=1"));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_none=5"));

    // 5. Save -> Clear -> Load round-trip preserves SameSite policies.
    g_mock_cookie_exists = false;
    g_mock_cookie_len = 0;
    CookieJarSave();
    EXPECT_TRUE(g_mock_cookie_exists);
    CookieJarClear();
    EXPECT_EQ(CookieBuildHeader("example.com", "/", true, kNow, hdr, sizeof(hdr)), 0u);
    CookieJarLoad();

    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, false, false, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(std::strcmp(hdr, "s_none=5") == 0);
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, false, true, hdr, sizeof(hdr)) > 0u);
    EXPECT_FALSE(ContainsSubstr(hdr, "s_strict="));
    EXPECT_TRUE(ContainsSubstr(hdr, "s_lax=2"));
    EXPECT_TRUE(CookieBuildHeader("example.com", "/", true, kNow, true, false, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(ContainsSubstr(hdr, "s_strict=1"));

    // 6. Persisted COOKIES.TXT rejects forged SameSite=None without Secure, PSL domain, and bad __Host-.
    CookieJarClear();
    const char* forged = "badnone\t1\texample.com\t/\t-1\t0\t1\t0\t2\n"
                         "badpsl\t1\tco.uk\t/\t-1\t1\t0\t0\t0\n"
                         "__Host-bad\t1\texample.com\t/sub\t-1\t1\t1\t0\t0\n"
                         "good8\tok\texample.com\t/\t-1\t1\t1\t0\n";
    g_mock_cookie_len = std::strlen(forged);
    std::memcpy(g_mock_cookie_file, forged, static_cast<std::size_t>(g_mock_cookie_len));
    g_mock_cookie_exists = true;
    CookieJarLoad();
    EXPECT_TRUE(CookieBuildHeader("example.com", "/sub", true, kNow, hdr, sizeof(hdr)) > 0u);
    EXPECT_TRUE(std::strcmp(hdr, "good8=ok") == 0);

    g_mock_cookie_exists = false;
    CookieJarClear();
}

// =================================================================
// 4. RFC 9110 §6.5.1 HTTP/1.1 Chunked Trailers
// =================================================================
struct CannedPeer
{
    const char* resp = nullptr;
    u32 off = 0;
};

i64 PeerRead(void* ctx, u8* buf, u32 len)
{
    auto* p = static_cast<CannedPeer*>(ctx);
    const u32 total = static_cast<u32>(std::strlen(p->resp));
    if (p->off >= total)
    {
        return 0;
    }
    const u32 avail = total - p->off;
    const u32 take = (len < avail) ? len : avail;
    std::memcpy(buf, p->resp + p->off, take);
    p->off += take;
    return static_cast<i64>(take);
}

i64 PeerWrite(void*, const u8*, u32 len)
{
    return static_cast<i64>(len);
}

void CountSetCookieHook(const char*, void* ctx)
{
    ++(*static_cast<u32*>(ctx));
}

void TestHttpChunkedTrailers()
{
    using namespace duetos::net::http;

    auto run_http = [](const char* raw_resp, HttpResult* res_out, u8* body_buf, u32 body_cap, u32* cookie_hits)
    {
        CannedPeer peer{raw_resp, 0};
        HttpTransport tr{PeerRead, PeerWrite, &peer};
        HttpRequestSpec spec{};
        CopyLiteral(spec.url, sizeof(spec.url), "http://example.com/stream");
        spec.body_buf = body_buf;
        spec.body_cap = body_cap;
        if (cookie_hits != nullptr)
        {
            spec.on_set_cookie = CountSetCookieHook;
            spec.cookie_ctx = cookie_hits;
        }
        return HttpRequest(spec, &tr, res_out);
    };

    u8 body[128] = {};
    HttpResult res{};

    // 1. Valid chunked trailers with OWS trimming & case-insensitive lookup.
    {
        const char* raw = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "Trailer: ETag, Server-Timing, X-Checksum\r\n"
                          "\r\n"
                          "5\r\nHello\r\n"
                          "6\r\n World\r\n"
                          "0\r\n"
                          "ETag: \t \"abc123\" \t \r\n"
                          "Server-Timing: db;dur=4, app;dur=9  \r\n"
                          "X-Checksum:   sha256=0123456789abcdef\r\n"
                          "\r\n";
        u32 cookie_hits = 0;
        EXPECT_TRUE(run_http(raw, &res, body, sizeof(body), &cookie_hits));
        EXPECT_EQ(res.status_code, 200u);
        EXPECT_EQ(res.body_len, 11u);
        EXPECT_EQ(std::memcmp(body, "Hello World", 11), 0);
        EXPECT_EQ(res.trailer_count, 3u);
        EXPECT_EQ(cookie_hits, 0u);

        const char* etag = res.FindTrailer("etag");
        EXPECT_TRUE(etag != nullptr && std::strcmp(etag, "\"abc123\"") == 0);
        const char* timing = HttpResultFindTrailer(res, "SERVER-TIMING");
        EXPECT_TRUE(timing != nullptr && std::strcmp(timing, "db;dur=4, app;dur=9") == 0);
        const char* cksum = res.FindTrailer("x-checksum");
        EXPECT_TRUE(cksum != nullptr && std::strcmp(cksum, "sha256=0123456789abcdef") == 0);
        EXPECT_TRUE(res.FindTrailer("Missing") == nullptr);
        EXPECT_TRUE(res.FindTrailer(nullptr) == nullptr);
    }

    // 2. All 12 RFC 9110 §6.5.1 forbidden trailer headers are silently ignored.
    {
        const char* raw = "HTTP/1.1 200 OK\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "\r\n"
                          "2\r\nOK\r\n"
                          "0\r\n"
                          "Transfer-Encoding: gzip\r\n"
                          "Content-Length: 999\r\n"
                          "Host: evil.test\r\n"
                          "Authorization: Bearer leak\r\n"
                          "Cookie: a=1\r\n"
                          "Set-Cookie: smuggled=1; Path=/\r\n"
                          "Cache-Control: no-store\r\n"
                          "Max-Forwards: 0\r\n"
                          "TE: trailers\r\n"
                          "Trailer: X-Evil\r\n"
                          "Location: http://evil.test/\r\n"
                          "Content-Range: bytes 0-1/2\r\n"
                          "X-Allowed: yes\r\n"
                          "\r\n";
        u32 cookie_hits = 0;
        EXPECT_TRUE(run_http(raw, &res, body, sizeof(body), &cookie_hits));
        EXPECT_EQ(cookie_hits, 0u);
        EXPECT_EQ(res.trailer_count, 1u);
        EXPECT_TRUE(res.FindTrailer("X-Allowed") != nullptr && std::strcmp(res.FindTrailer("X-Allowed"), "yes") == 0);

        const char* forbidden[] = {
            "Transfer-Encoding", "Content-Length", "Host", "Authorization", "Cookie",   "Set-Cookie",
            "Cache-Control",     "Max-Forwards",   "TE",   "Trailer",       "Location", "Content-Range",
        };
        for (const char* name : forbidden)
        {
            EXPECT_TRUE(res.FindTrailer(name) == nullptr);
        }
    }

    // 3. Bounded storage cap (> kMaxTrailers valid trailers safely drained, first kMaxTrailers kept).
    {
        std::string raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nX\r\n0\r\n";
        for (u32 i = 0; i < kMaxTrailers + 4u; ++i)
        {
            raw += "X-Tr-" + std::to_string(i) + ": val-" + std::to_string(i) + "\r\n";
        }
        raw += "\r\n";
        EXPECT_TRUE(run_http(raw.c_str(), &res, body, sizeof(body), nullptr));
        EXPECT_EQ(res.trailer_count, kMaxTrailers);
        EXPECT_TRUE(res.FindTrailer("X-Tr-0") != nullptr && std::strcmp(res.FindTrailer("X-Tr-0"), "val-0") == 0);
        const std::string last_kept = "X-Tr-" + std::to_string(kMaxTrailers - 1u);
        const std::string first_dropped = "X-Tr-" + std::to_string(kMaxTrailers);
        EXPECT_TRUE(res.FindTrailer(last_kept.c_str()) != nullptr);
        EXPECT_TRUE(res.FindTrailer(first_dropped.c_str()) == nullptr);
    }

    // 4. Malformed trailer lines (missing ':', empty name, space in name) rejected with BadChunk.
    {
        const char* no_colon =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\nBadTrailerLine\r\n\r\n";
        EXPECT_FALSE(run_http(no_colon, &res, body, sizeof(body), nullptr));
        EXPECT_EQ(res.error, HttpError::BadChunk);

        const char* empty_name = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n: val\r\n\r\n";
        EXPECT_FALSE(run_http(empty_name, &res, body, sizeof(body), nullptr));
        EXPECT_EQ(res.error, HttpError::BadChunk);

        const char* bad_name =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\nBad Name: 1\r\n\r\n";
        EXPECT_FALSE(run_http(bad_name, &res, body, sizeof(body), nullptr));
        EXPECT_EQ(res.error, HttpError::BadChunk);
    }
}

// =================================================================
// 5. DRSH Desktop Resize Negotiation (`drsh_desktop.cpp`)
// =================================================================
void TestDrshDesktopResizeNegotiation()
{
    using namespace duetos::net::drsh;
    using namespace duetos::net::drsh::internal;

    auto make_resize = [](u16 w, u16 h) -> std::vector<u8>
    {
        return {
            desktop_wire::kResizeAck,          static_cast<u8>((w >> 8) & 0xFFu), static_cast<u8>(w & 0xFFu),
            static_cast<u8>((h >> 8) & 0xFFu), static_cast<u8>(h & 0xFFu),
        };
    };

    // 1. Direct unit tests on NegotiateDesktopResizeAck.
    u32 cur_w = 1280;
    u32 cur_h = 720;
    bool changed = false;

    // Valid downscale 1280x720 -> 800x600.
    {
        const auto p = make_resize(800, 600);
        EXPECT_TRUE(
            NegotiateDesktopResizeAck(p.data(), static_cast<u32>(p.size()), 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_EQ(cur_w, 800u);
        EXPECT_EQ(cur_h, 600u);
        EXPECT_TRUE(changed);
    }

    // Duplicate ack with identical dimensions: succeeds with changed=false.
    {
        const auto p = make_resize(800, 600);
        EXPECT_TRUE(
            NegotiateDesktopResizeAck(p.data(), static_cast<u32>(p.size()), 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_EQ(cur_w, 800u);
        EXPECT_EQ(cur_h, 600u);
        EXPECT_FALSE(changed);
    }

    // Request larger than native (within 4K) clamps to native 1280x720.
    {
        const auto p = make_resize(1920, 1080);
        EXPECT_TRUE(
            NegotiateDesktopResizeAck(p.data(), static_cast<u32>(p.size()), 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_EQ(cur_w, 1280u);
        EXPECT_EQ(cur_h, 720u);
        EXPECT_TRUE(changed);
    }

    // Reset to native via (0, 0).
    cur_w = 640;
    cur_h = 480;
    {
        const auto p = make_resize(0, 0);
        EXPECT_TRUE(
            NegotiateDesktopResizeAck(p.data(), static_cast<u32>(p.size()), 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_EQ(cur_w, 1280u);
        EXPECT_EQ(cur_h, 720u);
        EXPECT_TRUE(changed);
    }

    // Hostile / invalid payloads rejected without mutating (cur_w, cur_h).
    cur_w = 640;
    cur_h = 480;
    {
        const auto half_zero_w = make_resize(0, 480);
        const auto half_zero_h = make_resize(640, 0);
        const auto too_wide = make_resize(3841, 1080);
        const auto too_tall = make_resize(1920, 2161);
        const auto absurd = make_resize(65535, 65535);
        const u8 short_p[3] = {desktop_wire::kResizeAck, 0x01, 0x00};
        const u8 long_p[6] = {desktop_wire::kResizeAck, 0x01, 0x00, 0x01, 0x00, 0x00};
        const u8 wrong_sub[5] = {desktop_wire::kInputKey, 0x01, 0x00, 0x01, 0x00};

        EXPECT_FALSE(NegotiateDesktopResizeAck(half_zero_w.data(), 5, 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(half_zero_h.data(), 5, 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(too_wide.data(), 5, 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(too_tall.data(), 5, 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(absurd.data(), 5, 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(short_p, sizeof(short_p), 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(long_p, sizeof(long_p), 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(wrong_sub, sizeof(wrong_sub), 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_FALSE(NegotiateDesktopResizeAck(nullptr, 5, 1280, 720, &cur_w, &cur_h, &changed));
        EXPECT_EQ(cur_w, 640u);
        EXPECT_EQ(cur_h, 480u);
    }

    // 2. End-to-end DesktopChannelService loopback:
    //    Frame 1 (64x64) -> client ResizeAck(32x24) -> immediate Frame 2 (32x24) ->
    //    client malformed ResizeAck (2 bytes) -> Frame 3 stays 32x24 -> ChannelClose.
    ResetDrshLoopback();
    std::memset(g_mock_fb_pixels, 0xAB, sizeof(g_mock_fb_pixels));
    g_mock_fb_avail = true;

    g_drsh_rx_queue.push_back(MockDrshFrame{kDrshFrameChannelData, kDrshChannelDesktop, make_resize(32, 24)});
    g_drsh_rx_queue.push_back(
        MockDrshFrame{kDrshFrameChannelData, kDrshChannelDesktop, std::vector<u8>{desktop_wire::kResizeAck, 0x01}});
    g_drsh_rx_queue.push_back(MockDrshFrame{kDrshFrameChannelClose, kDrshChannelDesktop, {}});

    DrshTransport tr{};
    DrshSession sess{};
    volatile bool stop = false;
    EXPECT_TRUE(DesktopChannelService(tr, sess, kDrshChannelDesktop, 0, 0, &stop));

    // Collect emitted FrameStart dimensions.
    std::vector<std::pair<u16, u16>> frame_starts;
    for (const auto& f : g_drsh_tx_frames)
    {
        if (f.type == kDrshFrameChannelData && f.payload.size() == 8 && f.payload[0] == desktop_wire::kFrameStart)
        {
            const u16 w = static_cast<u16>((static_cast<u16>(f.payload[1]) << 8) | f.payload[2]);
            const u16 h = static_cast<u16>((static_cast<u16>(f.payload[3]) << 8) | f.payload[4]);
            frame_starts.push_back({w, h});
        }
    }
    EXPECT_EQ(frame_starts.size(), 3u);
    EXPECT_EQ(frame_starts[0].first, 64u);
    EXPECT_EQ(frame_starts[0].second, 64u);
    EXPECT_EQ(frame_starts[1].first, 32u);
    EXPECT_EQ(frame_starts[1].second, 24u);
    EXPECT_EQ(frame_starts[2].first, 32u);
    EXPECT_EQ(frame_starts[2].second, 24u);
    // Valid resize triggered immediate retransmit (skipped sleep); invalid ResizeAck slept once.
    EXPECT_EQ(g_sleep_ticks_calls, 1u);
}

// =================================================================
// 6. Kernel Self-Tests (CookieSelfTest + HttpSelfTest)
// =================================================================
void TestKernelSelfTests()
{
    const u32 fails_before = g_selftest_probe_fails.load();
    duetos::net::CookieSelfTest();
    duetos::net::http::HttpSelfTest();
    EXPECT_EQ(g_selftest_probe_fails.load(), fails_before);
}

} // namespace

int main()
{
    TestCookiePublicSuffixAndIpGuard();
    TestCookieNamePrefixes();
    TestCookieSameSiteAndPersistence();
    TestHttpChunkedTrailers();
    TestDrshDesktopResizeNegotiation();
    TestKernelSelfTests();
    return duetos_host_test::finish_main("net_cookies_http_wave9");
}
