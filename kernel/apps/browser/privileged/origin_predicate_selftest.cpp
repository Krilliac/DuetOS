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
    SpkiPin other{};
    for (duetos::u32 i = 0; i < 32; ++i)
        other.sha256[i] = static_cast<duetos::u8>(0x5Au + i);

    // Synthetic rule (the real rules come from the signed policy, DP-22).
    SpkiPinSet pins{};
    pins.pins[0] = good;
    pins.pins[1] = backup;
    pins.count = 2u;
    const OriginRule rule{"claude.ai", "/code", 443u, &pins};
    const SpkiPinSet emptyPins{};
    const OriginRule noPinRule{"claude.ai", "/code", 443u, &emptyPins};

    auto base = [&](const char* sc, const char* h, const char* p, bool redir, const SpkiPin* pin)
    { return OriginCheck{sc, h, p, redir, pin}; };

    // 0: a rule with an empty pin set and placeholder leaf pins fail closed.
    if (OriginMatchesRule(base("https", "claude.ai", "/code/x", false, &good), noPinRule) ||
        OriginMatchesRule(base("https", "claude.ai", "/code", false, &zeroPin), rule) ||
        OriginMatchesRule(base("https", "claude.ai", "/code", false, &legacyPlaceholder), rule))
    {
        fail(0);
        return;
    }
    // 1: the exact origin, direct load, primary or backup pin -> true.
    if (!OriginMatchesRule(base("https", "claude.ai", "/code/x", false, &good), rule) ||
        !OriginMatchesRule(base("https", "claude.ai", "/code", false, &backup), rule))
    {
        fail(1);
        return;
    }
    // 2: http (not https) -> false.
    if (OriginMatchesRule(base("http", "claude.ai", "/code", false, &good), rule))
    {
        fail(2);
        return;
    }
    // 3/4: a different host or a subdomain -> false (exact host only).
    if (OriginMatchesRule(base("https", "evil.com", "/code", false, &good), rule))
    {
        fail(3);
        return;
    }
    if (OriginMatchesRule(base("https", "app.claude.ai", "/code", false, &good), rule))
    {
        fail(4);
        return;
    }
    // 5: a path outside the prefix (incl. /codegen and dot/encoded escapes).
    if (OriginMatchesRule(base("https", "claude.ai", "/login", false, &good), rule) ||
        OriginMatchesRule(base("https", "claude.ai", "/codegen", false, &good), rule) ||
        OriginMatchesRule(base("https", "claude.ai", "/code/../login", false, &good), rule) ||
        OriginMatchesRule(base("https", "claude.ai", "/code/%2e%2e/login", false, &good), rule) ||
        OriginMatchesRule(base("https", "claude.ai", "/code/..", false, &good), rule) ||
        OriginMatchesRule(base("https", "claude.ai", "/code/.", false, &good), rule))
    {
        fail(5);
        return;
    }
    // 6: reached via a redirect -> false (the lexical leg still matches).
    if (OriginMatchesRule(base("https", "claude.ai", "/code", true, &good), rule) ||
        !OriginMatchesRuleLexical(base("https", "claude.ai", "/code", true, nullptr), rule))
    {
        fail(6);
        return;
    }
    // 7: a pin outside the rule's set, or a null pin -> false.
    if (OriginMatchesRule(base("https", "claude.ai", "/code", false, &other), rule) ||
        OriginMatchesRule(base("https", "claude.ai", "/code", false, nullptr), rule))
    {
        fail(7);
        return;
    }
    // 8: the port must equal the rule's port exactly.
    {
        OriginCheck badPort = base("https", "claude.ai", "/code", false, &good);
        badPort.port = 8443u;
        const OriginRule altPortRule{"claude.ai", "/code", 8443u, &pins};
        if (OriginMatchesRule(badPort, rule) || !OriginMatchesRule(badPort, altPortRule))
        {
            fail(8);
            return;
        }
    }

    arch::SerialWrite("[priv-origin-selftest] PASS (per-rule exact host/port/prefix, https-only, no-redirect, "
                      "rotation SPKI pins, placeholder/empty-pin fail-closed, dot/encoded escapes)\n");
}

} // namespace duetos::apps::browser::priv
