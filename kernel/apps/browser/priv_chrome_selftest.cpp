#include "apps/browser.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "security/privilege/arm_state.h"
#include "security/privilege/config.h"
#include "security/privilege/scope.h"
#include "web/priv_origin_policy.h"
#include "web/priv_origin_policy_test_vectors.h"
#include "web/priv_origin_policy_trust.h"

/*
 * Privileged-Origin Mode — browser chrome + arm/disarm flow + kill switch +
 * per-navigation lifetime self-test (spec §13.5 / §13.10).
 *
 * LOGIC ONLY. The crimson armed chrome (tinted omnibox, red shield, warning
 * ribbon, red tab accent + content border) is pixel output that needs a real
 * framebuffer (VBox) to verify — out of scope for a headless boot self-test.
 * This asserts the decisions that DRIVE that chrome:
 *
 *   1. an armed tab drives the "render crimson" predicate true; disarmed false
 *   2. the Ctrl+Shift+Esc kill switch transitions Armed -> Disarmed
 *   3. OnNavigation(false) on an armed tab auto-disarms (privilege never
 *      survives leaving the privileged origin)
 *   4. when the feature is unavailable (no --allow-claude-system-access boot
 *      flag) the arm affordance predicate is false — no privileged UI at all
 *   5. the lexical privileged-origin check has no compiled-in origin and, against
 *      the dev-signed policy fixture, accepts its listed origins and
 *      rejects look-alikes (subdomain, http, wrong path, wrapped port). In a
 *      build whose policy root is not the dev key (release / release-audit)
 *      the fixture must be REFUSED (any non-Ok status); the lexical checks then run
 *      against the same two origins entered by hand (they test ParseUrl +
 *      the predicate, not the signature).
 */

namespace duetos::apps::browser
{
namespace
{
using duetos::security::privilege::ArmState;
using duetos::security::privilege::DefaultArmScope;
using duetos::security::privilege::PrivTab;
} // namespace

void BrowserPrivChromeSelfTest()
{
    auto fail = [](duetos::u32 c)
    {
        arch::SerialWrite("[priv-chrome-selftest] FAIL check=");
        arch::SerialWriteHex(c);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, c);
    };

    // 1: pure PrivTab arm-state machine (independent of any chrome global).
    PrivTab t{};
    if (t.IsArmed())
    {
        fail(1);
        return;
    }
    t.Arm(DefaultArmScope());
    if (!t.IsArmed() || t.state != ArmState::Armed)
    {
        fail(2);
        return;
    }
    // The default scope must actually carry the §13.6 caps (non-empty).
    if (t.scope.bits == 0)
    {
        fail(3);
        return;
    }

    // 2: OnNavigation(false) on an armed tab auto-disarms; OnNavigation(true)
    // keeps it armed (the pure state machine — mirrors what StartFetch does).
    t.Arm(DefaultArmScope());
    t.OnNavigation(true);
    if (!t.IsArmed())
    {
        fail(4);
        return;
    }
    t.OnNavigation(false);
    if (t.IsArmed() || t.scope.bits != 0)
    {
        fail(5);
        return;
    }

    // 3: the LIVE chrome arm state drives BrowserPrivShouldRenderArmed().
    // Disarmed -> false; armed (via the SAME PrivArm path the reconfirm uses)
    // -> true. Restore to disarmed afterward so runtime state is untouched.
    if (BrowserPrivShouldRenderArmed())
    {
        fail(6);
        return;
    }
    priv_chrome_test::Arm();
    if (!priv_chrome_test::IsArmed() || !BrowserPrivShouldRenderArmed())
    {
        fail(7);
        return;
    }

    // 4: the kill switch (Ctrl+Shift+Esc) transitions Armed -> Disarmed.
    priv_chrome_test::KillSwitchNoReload();
    if (priv_chrome_test::IsArmed() || BrowserPrivShouldRenderArmed())
    {
        fail(8);
        return;
    }

    // 5: live OnNavigation off the privileged origin auto-disarms the global.
    priv_chrome_test::Arm();
    priv_chrome_test::OnNavigation(false);
    if (priv_chrome_test::IsArmed())
    {
        fail(9);
        return;
    }
    priv_chrome_test::Disarm(); // ensure clean runtime state regardless.

    // 6: the arm-affordance truth table. available=false => ALWAYS false
    // (feature fully off => no privileged UI), even on the privileged origin
    // / disarmed. Visible only when available && !armed && originPriv.
    if (priv_chrome_test::AffordanceVisibleFor(/*available=*/false, /*armed=*/false, /*originPriv=*/true))
    {
        fail(10);
        return;
    }
    if (priv_chrome_test::AffordanceVisibleFor(/*available=*/true, /*armed=*/true, /*originPriv=*/true))
    {
        fail(11);
        return;
    }
    if (priv_chrome_test::AffordanceVisibleFor(/*available=*/true, /*armed=*/false, /*originPriv=*/false))
    {
        fail(12);
        return;
    }
    if (!priv_chrome_test::AffordanceVisibleFor(/*available=*/true, /*armed=*/false, /*originPriv=*/true))
    {
        fail(13);
        return;
    }

    // 7: lexical privileged-origin check against the SIGNED policy (DP-22).
    // There is no compiled-in origin: with no policy (none is loaded at boot
    // self-test time) even the canonical URL is NOT privileged. Against the
    // dev-signed fixture (verified via the firmware trust root) accept the
    // listed origin + a sub-path; reject http, a subdomain, the wrong path,
    // and the wrong port.
    {
        static duetos::web::priv::PrivOriginPolicy s_policy;
        const duetos::web::priv::PrivOriginPolicy noPolicy{};
        if (priv_chrome_test::UrlIsPrivileged(noPolicy, "https://claude.ai/code"))
        {
            fail(20);
            return;
        }
        namespace wp = duetos::web::priv;
        const wp::PolicyStatus parsed = wp::PrivOriginPolicyParse(
            wp::testvec::kPolicyFixtureValid, wp::testvec::kPolicyFixtureValidBytes, wp::kPolicyMinVersion, &s_policy);
        if (wp::kPrivOriginDevRootFlavour ? parsed != wp::PolicyStatus::Ok
                                          : (parsed == wp::PolicyStatus::Ok || s_policy.valid))
        {
            fail(21);
            return;
        }
        if (!wp::kPrivOriginDevRootFlavour)
        {
            // Release: the dev-signed fixture is refused, so enter the same two
            // origins by hand for the lexical (pin-free) checks below.
            auto setOrigin = [](wp::PolicyOrigin& o, const char* host, const char* prefix, duetos::u16 port)
            {
                o = wp::PolicyOrigin{};
                for (duetos::u32 i = 0; host[i] != '\0' && i < wp::kPolicyHostBytes; ++i)
                    o.host[i] = host[i];
                for (duetos::u32 i = 0; prefix[i] != '\0' && i < wp::kPolicyPrefixBytes; ++i)
                    o.prefix[i] = prefix[i];
                o.port = port;
                o.bindings = wp::kPolicyCapFsRead;
            };
            s_policy = wp::PrivOriginPolicy{};
            setOrigin(s_policy.origins[0], "claude.ai", "/code", 443u);
            setOrigin(s_policy.origins[1], "tools.duetos.test", "/console", 8443u);
            s_policy.count = 2u;
            s_policy.version = wp::testvec::kPolicyFixtureVersion;
            s_policy.valid = true;
        }
        if (!priv_chrome_test::UrlIsPrivileged(s_policy, "https://claude.ai/code"))
        {
            fail(14);
            return;
        }
        if (!priv_chrome_test::UrlIsPrivileged(s_policy, "https://claude.ai/code/session/abc") ||
            !priv_chrome_test::UrlIsPrivileged(s_policy, "https://tools.duetos.test:8443/console"))
        {
            fail(15);
            return;
        }
        if (priv_chrome_test::UrlIsPrivileged(s_policy, "http://claude.ai/code"))
        {
            fail(16);
            return;
        }
        if (priv_chrome_test::UrlIsPrivileged(s_policy, "https://evil.claude.ai/code"))
        {
            fail(17);
            return;
        }
        if (priv_chrome_test::UrlIsPrivileged(s_policy, "https://claude.ai/codex"))
        {
            fail(18);
            return;
        }
        if (priv_chrome_test::UrlIsPrivileged(s_policy, "https://claude.ai/") ||
            priv_chrome_test::UrlIsPrivileged(s_policy, "https://tools.duetos.test/console"))
        {
            fail(19);
            return;
        }
        // 2^32 + 443: a port that wrapped u32 used to land on the policy port.
        if (priv_chrome_test::UrlIsPrivileged(s_policy, "https://claude.ai:4294967739/code"))
        {
            fail(22);
            return;
        }
    }

    arch::SerialWrite("[priv-chrome-selftest] PASS (arm-state machine, OnNavigation auto-disarm, live armed-chrome "
                      "predicate, Ctrl+Shift+Esc kill switch, affordance truth table incl. available=false=>off, "
                      "privileged-origin lexical accept/reject vs signed policy, no compiled-in origin)\n");
}

} // namespace duetos::apps::browser
