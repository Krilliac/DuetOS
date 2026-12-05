#include "apps/browser/privileged/origin_predicate.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::apps::browser::priv
{
void OriginPredicateSelfTest()
{
    auto fail = [](duetos::u32 c)
    {
        arch::SerialWrite("[priv-origin-selftest] FAIL check=");
        arch::SerialWriteHex(c);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, c);
    };

    // Start clean: with no pins configured, everything MUST fail closed.
    SpkiPinClearAll();

    SpkiPin zeroPin{};
    SpkiPin legacyPlaceholder{};
    for (duetos::u32 i = 0; i < 32; ++i)
        legacyPlaceholder.sha256[i] = 0xA5;

    SpkiPin good{};
    for (duetos::u32 i = 0; i < 32; ++i)
        good.sha256[i] = static_cast<duetos::u8>(0x10u + i * 7u);
    SpkiPin backup{};
    for (duetos::u32 i = 0; i < 32; ++i)
        backup.sha256[i] = static_cast<duetos::u8>(0xC3u ^ (i * 5u));

    auto base = [&](const char* sc, const char* h, const char* p, bool redir, const SpkiPin* pin)
    { return OriginCheck{sc, h, p, redir, pin}; };

    // 0: unconfigured pin set and placeholder pins must fail closed.
    if (IsPrivilegedOrigin(base("https", "claude.ai", "/code/x", false, &good)) || SpkiPinConfigure(zeroPin) ||
        SpkiPinConfigure(legacyPlaceholder))
    {
        fail(0);
        return;
    }

    // Configure primary + backup rotation pin.
    if (!SpkiPinConfigure(good) || !SpkiPinConfigure(backup) || SpkiPinCount() != 2u)
    {
        SpkiPinClearAll();
        fail(9);
        return;
    }

    // 1: the exact privileged origin, direct load, configured pin (primary or backup) → true.
    if (!IsPrivilegedOrigin(base("https", "claude.ai", "/code/x", false, &good)) ||
        !IsPrivilegedOrigin(base("https", "claude.ai", "/code", false, &backup)))
    {
        SpkiPinClearAll();
        fail(1);
        return;
    }
    // 2: http (not https) → false.
    if (IsPrivilegedOrigin(base("http", "claude.ai", "/code", false, &good)))
    {
        SpkiPinClearAll();
        fail(2);
        return;
    }
    // 3: a different host → false.
    if (IsPrivilegedOrigin(base("https", "evil.com", "/code", false, &good)))
    {
        SpkiPinClearAll();
        fail(3);
        return;
    }
    // 4: a subdomain of claude.ai → false (exact host only).
    if (IsPrivilegedOrigin(base("https", "app.claude.ai", "/code", false, &good)))
    {
        SpkiPinClearAll();
        fail(4);
        return;
    }
    // 5: a path outside /code (including prefix spoof /codegen and dot/encoded
    // traversal escapes) → false.
    if (IsPrivilegedOrigin(base("https", "claude.ai", "/login", false, &good)) ||
        IsPrivilegedOrigin(base("https", "claude.ai", "/codegen", false, &good)) ||
        IsPrivilegedOrigin(base("https", "claude.ai", "/code/../login", false, &good)) ||
        IsPrivilegedOrigin(base("https", "claude.ai", "/code/%2e%2e/login", false, &good)) ||
        IsPrivilegedOrigin(base("https", "claude.ai", "/code/..", false, &good)) ||
        IsPrivilegedOrigin(base("https", "claude.ai", "/code/.", false, &good)))
    {
        SpkiPinClearAll();
        fail(5);
        return;
    }
    // 5b: non-443 port → false.
    {
        OriginCheck badPort = base("https", "claude.ai", "/code", false, &good);
        badPort.port = 8443u;
        if (IsPrivilegedOrigin(badPort))
        {
            SpkiPinClearAll();
            fail(10);
            return;
        }
    }
    // 6: reached via a redirect → false.
    if (IsPrivilegedOrigin(base("https", "claude.ai", "/code", true, &good)))
    {
        SpkiPinClearAll();
        fail(6);
        return;
    }
    // 7: a wrong / zero / placeholder / null pin → false (fail closed).
    if (IsPrivilegedOrigin(base("https", "claude.ai", "/code", false, &zeroPin)) ||
        IsPrivilegedOrigin(base("https", "claude.ai", "/code", false, &legacyPlaceholder)))
    {
        SpkiPinClearAll();
        fail(7);
        return;
    }
    if (IsPrivilegedOrigin(base("https", "claude.ai", "/code", false, nullptr)))
    {
        SpkiPinClearAll();
        fail(8);
        return;
    }

    SpkiPinClearAll();
    arch::SerialWrite("[priv-origin-selftest] PASS (fail-closed unconfigured/placeholder + configured/rotation SPKI "
                      "pins + exact-origin + https + /code + no-redirect)\n");
}

} // namespace duetos::apps::browser::priv
