// tests/host/test_net_cookies_psl_w3sd3.cpp
//
// Deep-pass finding D-S6 (lane w3s-d3): kernel/net/cookies.cpp classified
// public suffixes from a hand-picked 31-entry list. Domain=blogspot.com from
// x.blogspot.com was accepted (cookie tossing across tenants of a shared
// hosting suffix), and so were Domain=co.za / com.ar, and there were no
// wildcard ("*.ck") or exception ("!www.ck") rules. CookieIsSameSite builds
// on the same predicate, so x.blogspot.com and y.blogspot.com were treated
// as one site and exchanged SameSite=Strict cookies.
//
// Covers the real kernel/net/cookies.cpp over the generated Mozilla Public
// Suffix List (kernel/net/psl_data.inc, tools/build/gen-psl.py): the
// classifier, the Set-Cookie Domain= guard, schemeful same-site, and
// CookieSelfTest() (which now carries the same assertions on-target).

#include "host_test_helper.h"

#include "debug/probes.h"
#include "fs/fat32.h"
#include "net/cookies.h"

#include <atomic>
#include <cstring>

namespace
{
std::atomic<duetos::u32> g_selftest_probe_fails{0};
} // namespace

namespace duetos::debug
{
void ProbeFire(ProbeId id, duetos::u64, duetos::u64)
{
    if (id == ProbeId::kBootSelftestFail)
    {
        g_selftest_probe_fails.fetch_add(1u, std::memory_order_relaxed);
    }
}
} // namespace duetos::debug

// The jar persistence path is not under test: no FAT32 volume is mounted.
namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32LookupPath(const Volume*, const char*, DirEntry*)
{
    return false;
}
i64 Fat32ReadFile(const Volume*, const DirEntry*, void*, u64)
{
    return -1;
}
bool Fat32DeleteAtPath(const Volume*, const char*)
{
    return false;
}
i64 Fat32CreateAtPath(const Volume*, const char*, const void*, u64)
{
    return -1;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char*, const char*, const void*, u64)
{
    return Fat32ReplaceStatus::Invalid;
}
} // namespace duetos::fs::fat32

namespace
{

using namespace duetos;
using namespace duetos::net;

constexpr i64 kNow = 1776000000ll;

bool JarHas(const char* host, const char* needle)
{
    char out[1024] = {};
    CookieBuildHeader(host, "/", /*secure=*/true, kNow, out, sizeof(out));
    return std::strstr(out, needle) != nullptr;
}

void TestPublicSuffixClassifier()
{
    // Rules the hand-picked list lacked: ICANN second-level registries and
    // private-section shared-hosting suffixes.
    const char* suffixes[] = {
        "blogspot.com", "co.za", "com.ar", "ac.za", "com.tr", "firebaseapp.com", "BlogSpot.COM.", ".co.za",
    };
    for (const char* d : suffixes)
    {
        EXPECT_TRUE(CookieIsPublicSuffix(d));
    }

    // Wildcard "*.ck": every direct child of ck is a public suffix...
    EXPECT_TRUE(CookieIsPublicSuffix("foo.ck"));
    EXPECT_TRUE(CookieIsPublicSuffix("FOO.CK"));
    // ...except "www.ck" ("!www.ck"), which is registrable, and so is
    // everything under a wildcard suffix.
    EXPECT_FALSE(CookieIsPublicSuffix("www.ck"));
    EXPECT_FALSE(CookieIsPublicSuffix("a.www.ck"));
    EXPECT_FALSE(CookieIsPublicSuffix("bar.foo.ck"));

    // Registrable names stay registrable; the old list's hits still hit.
    EXPECT_FALSE(CookieIsPublicSuffix("x.blogspot.com"));
    EXPECT_FALSE(CookieIsPublicSuffix("example.co.za"));
    EXPECT_FALSE(CookieIsPublicSuffix("amazonaws.com")); // not a PSL rule; s3.amazonaws.com is
    EXPECT_TRUE(CookieIsPublicSuffix("s3.amazonaws.com"));
    EXPECT_TRUE(CookieIsPublicSuffix("co.uk"));
    EXPECT_TRUE(CookieIsPublicSuffix("github.io"));
    EXPECT_TRUE(CookieIsPublicSuffix("com"));
    EXPECT_TRUE(CookieIsPublicSuffix("localhost"));

    // Malformed and oversize input never reads past the name.
    EXPECT_FALSE(CookieIsPublicSuffix("a..blogspot.com"));
    char longname[300];
    std::memset(longname, 'a', sizeof(longname) - 5);
    std::memcpy(longname + sizeof(longname) - 5, ".com", 5);
    EXPECT_FALSE(CookieIsPublicSuffix(longname));
}

void TestDomainAttributeGuard()
{
    CookieJarClear();
    // Cross-tenant toss: x.blogspot.com may not scope a cookie to every
    // blogspot.com tenant.
    CookieSetFromHeader("x.blogspot.com", "/", "toss=1; Domain=blogspot.com; Path=/", kNow, true);
    EXPECT_FALSE(JarHas("y.blogspot.com", "toss=1"));
    EXPECT_FALSE(JarHas("x.blogspot.com", "toss=1"));

    CookieSetFromHeader("shop.example.co.za", "/", "zaz=1; Domain=co.za; Path=/", kNow, true);
    EXPECT_FALSE(JarHas("bank.co.za", "zaz=1"));

    CookieSetFromHeader("a.foo.ck", "/", "ck=1; Domain=foo.ck; Path=/", kNow, true);
    EXPECT_FALSE(JarHas("b.foo.ck", "ck=1"));

    // The registrable domain is still a valid Domain= scope.
    CookieSetFromHeader("a.example.co.za", "/", "ok=1; Domain=example.co.za; Path=/", kNow, true);
    EXPECT_TRUE(JarHas("b.example.co.za", "ok=1"));
    CookieSetFromHeader("a.www.ck", "/", "wck=1; Domain=www.ck; Path=/", kNow, true);
    EXPECT_TRUE(JarHas("www.ck", "wck=1"));
    CookieJarClear();
}

// Review round 2: a Domain= value that is not itself a public suffix but sits
// above one (amazonaws.com over the rule s3.amazonaws.com; kobe.jp and
// compute.amazonaws.com, which exist only as the parents of "*." rules) lies
// outside the setter's registrable domain. The guard compares registrable
// domains (eTLD+1), so these tosses are refused.
void TestNestedSuffixToss()
{
    CookieJarClear();
    CookieSetFromHeader("attacker.s3.amazonaws.com", "/", "aws=1; Domain=amazonaws.com; Path=/", kNow, true);
    EXPECT_FALSE(JarHas("victim.s3.amazonaws.com", "aws=1"));
    EXPECT_FALSE(JarHas("attacker.s3.amazonaws.com", "aws=1"));

    CookieSetFromHeader("a.foo.kobe.jp", "/", "kobe=1; Domain=kobe.jp; Path=/", kNow, true);
    EXPECT_FALSE(JarHas("b.bar.kobe.jp", "kobe=1"));
    EXPECT_FALSE(JarHas("a.foo.kobe.jp", "kobe=1"));

    CookieSetFromHeader("a.x.compute.amazonaws.com", "/", "ec2=1; Domain=compute.amazonaws.com; Path=/", kNow, true);
    EXPECT_FALSE(JarHas("b.y.compute.amazonaws.com", "ec2=1"));
    EXPECT_FALSE(JarHas("a.x.compute.amazonaws.com", "ec2=1"));

    // Under the exception rule "!city.kobe.jp" the registrable domain is
    // city.kobe.jp itself: a scope inside it works, one above it does not.
    CookieSetFromHeader("x.city.kobe.jp", "/", "city=1; Domain=city.kobe.jp; Path=/", kNow, true);
    EXPECT_TRUE(JarHas("y.city.kobe.jp", "city=1"));
    EXPECT_TRUE(JarHas("city.kobe.jp", "city=1"));
    CookieSetFromHeader("x.city.kobe.jp", "/", "up=1; Domain=kobe.jp; Path=/", kNow, true);
    EXPECT_FALSE(JarHas("kobe.jp", "up=1"));
    EXPECT_FALSE(JarHas("x.city.kobe.jp", "up=1"));

    // A tenant's own registrable domain under a wildcard suffix is a valid scope.
    CookieSetFromHeader("w.a.foo.kobe.jp", "/", "own=1; Domain=a.foo.kobe.jp; Path=/", kNow, true);
    EXPECT_TRUE(JarHas("v.a.foo.kobe.jp", "own=1"));
    EXPECT_FALSE(JarHas("b.foo.kobe.jp", "own=1"));

    // A cookie the parent host scopes to itself does not reach the tenants
    // below the nested suffix: they are other sites (send-time check, which
    // also covers a jar file that names such a domain).
    CookieSetFromHeader("kobe.jp", "/", "top=1; Domain=kobe.jp; Path=/", kNow, true);
    EXPECT_TRUE(JarHas("kobe.jp", "top=1"));
    EXPECT_FALSE(JarHas("a.foo.kobe.jp", "top=1"));
    EXPECT_FALSE(JarHas("x.city.kobe.jp", "top=1"));
    CookieSetFromHeader("amazonaws.com", "/", "awstop=1; Domain=amazonaws.com; Path=/", kNow, true);
    EXPECT_TRUE(JarHas("amazonaws.com", "awstop=1"));
    EXPECT_FALSE(JarHas("victim.s3.amazonaws.com", "awstop=1"));
    CookieJarClear();
}

void TestExceptionRuleRegistrableDomain()
{
    // "!city.kobe.jp" under "*.kobe.jp": the public suffix of city.kobe.jp is
    // kobe.jp, so city.kobe.jp is its own registrable domain and a separate
    // site from kobe.jp.
    EXPECT_FALSE(CookieIsPublicSuffix("city.kobe.jp"));
    EXPECT_FALSE(CookieIsPublicSuffix("kobe.jp"));
    EXPECT_TRUE(CookieIsPublicSuffix("foo.kobe.jp"));
    EXPECT_FALSE(CookieIsSameSite(true, "kobe.jp", true, "city.kobe.jp"));
    EXPECT_FALSE(CookieIsSameSite(true, "kobe.jp", true, "x.city.kobe.jp"));
    EXPECT_TRUE(CookieIsSameSite(true, "city.kobe.jp", true, "x.city.kobe.jp"));
    EXPECT_FALSE(CookieIsSameSite(true, "x.city.kobe.jp", true, "a.foo.kobe.jp"));
    EXPECT_FALSE(CookieIsSameSite(true, "a.foo.kobe.jp", true, "b.foo.kobe.jp"));
    EXPECT_TRUE(CookieIsSameSite(true, "x.a.foo.kobe.jp", true, "a.foo.kobe.jp"));
    EXPECT_FALSE(CookieIsSameSite(true, "attacker.s3.amazonaws.com", true, "victim.s3.amazonaws.com"));
    EXPECT_FALSE(CookieIsSameSite(true, "amazonaws.com", true, "victim.s3.amazonaws.com"));

    // A name too long to be a DNS name has no registrable domain, so it is
    // same-site only with an identical host (fail closed, not fail open).
    char a[300];
    char b[300];
    std::memset(a, 'a', sizeof(a));
    a[0] = 'x';
    a[1] = '.';
    std::memcpy(a + 260, ".com", 5);
    std::memcpy(b, a, sizeof(b));
    b[0] = 'y';
    EXPECT_FALSE(CookieIsSameSite(true, a, true, b));
    EXPECT_TRUE(CookieIsSameSite(true, a, true, a));
}

void TestSchemefulSameSite()
{
    EXPECT_FALSE(CookieIsSameSite(true, "x.blogspot.com", true, "y.blogspot.com"));
    EXPECT_FALSE(CookieIsSameSite(true, "a.co.za", true, "b.co.za"));
    EXPECT_FALSE(CookieIsSameSite(true, "a.foo.ck", true, "b.foo.ck"));
    EXPECT_TRUE(CookieIsSameSite(true, "a.www.ck", true, "www.ck"));
    EXPECT_TRUE(CookieIsSameSite(true, "a.example.co.za", true, "b.example.co.za"));
    EXPECT_FALSE(CookieIsSameSite(false, "a.example.co.za", true, "b.example.co.za"));

    // A Strict cookie set by one tenant does not ride a request initiated by
    // another tenant of the same shared suffix.
    CookieJarClear();
    CookieSetFromHeader("x.blogspot.com", "/", "s=1; SameSite=Strict; Secure; Path=/", kNow, true);
    const bool same = CookieIsSameSite(true, "y.blogspot.com", true, "x.blogspot.com");
    char out[256] = {};
    CookieBuildHeader("x.blogspot.com", "/", true, kNow, same, /*is_top_level_safe_nav=*/false, out, sizeof(out));
    EXPECT_TRUE(std::strstr(out, "s=1") == nullptr);
    CookieJarClear();
}

void TestKernelSelfTest()
{
    const u32 before = g_selftest_probe_fails.load();
    CookieSelfTest();
    EXPECT_TRUE(g_selftest_probe_fails.load() == before);
}

} // namespace

int main()
{
    TestPublicSuffixClassifier();
    TestDomainAttributeGuard();
    TestNestedSuffixToss();
    TestExceptionRuleRegistrableDomain();
    TestSchemefulSameSite();
    TestKernelSelfTest();
    return duetos_host_test::finish_main("net_cookies_psl_w3sd3");
}
