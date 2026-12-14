#pragma once

#include "util/types.h"

/*
 * DuetOS browser - Privileged-Origin Mode (spec section 13): the privileged-origin
 * predicate. ALL conditions must hold for the live navigation before a tab
 * may be armed for privileged system access:
 *   scheme=="https", port==rule.port, host==rule.host (exact, no
 *   subdomain), path begins rule.pathPrefix at a segment boundary and is
 *   free of dot / encoded-separator escapes, NOT reached via any redirect,
 *   server-leaf SPKI matches one of the rule's pins.
 *
 * The rules themselves are NOT compiled in: they come from the signed
 * privileged-origin policy (kernel/web/priv_origin_policy.h, DP-22). This
 * module is the pure per-rule predicate the policy evaluates.
 *
 * Pure - no globals, boot-self-tested. The predicate is evaluated by
 * kernel-owned browser chrome, never by the page.
 */

namespace duetos::apps::browser::priv
{
// SHA-256 of the server-leaf SubjectPublicKeyInfo (the SPKI pin).
struct SpkiPin
{
    duetos::u8 sha256[32] = {};
};

inline constexpr duetos::u32 kMaxSpkiPins = 4;

struct SpkiPinSet
{
    SpkiPin pins[kMaxSpkiPins] = {};
    duetos::u32 count = 0;
};

struct OriginCheck
{
    const char* scheme;      // e.g. "https"
    const char* host;        // post-IDNA, ASCII-folded (e.g. "claude.ai")
    const char* path;        // e.g. "/code/abc"
    bool reachedViaRedirect; // true if any 3xx / client redirect was observed
    const SpkiPin* leafPin;  // server-leaf SPKI hash (null => fail closed)
    duetos::u16 port = 443;  // TCP port of the live origin
};

// One privileged origin. Non-owning: every pointer must outlive the call.
struct OriginRule
{
    const char* host;       // exact lowercase host
    const char* pathPrefix; // "/..." (no trailing '/' unless it is exactly "/")
    duetos::u16 port;
    const SpkiPinSet* pins; // full match requires the leaf pin in this set
};

// Constant-time checks rejecting all-zero or repeating placeholder pins.
bool SpkiPinIsAllZero(const SpkiPin& pin);
bool SpkiPinIsPlaceholder(const SpkiPin& pin);

// Constant-time compare of `leaf` against `set`. Always fails closed if the
// set is empty or `leaf` is a placeholder/all-zero pin.
bool LeafPinMatchesSet(const SpkiPin& leaf, const SpkiPinSet& set);

// Full predicate (all conditions ANDed) for one rule.
bool OriginMatchesRule(const OriginCheck& c, const OriginRule& r);

// Lexical leg only: scheme / port / host / path. Ignores the redirect flag
// and the pin. Used to decide whether a navigation LEFT the origin.
bool OriginMatchesRuleLexical(const OriginCheck& c, const OriginRule& r);

void OriginPredicateSelfTest();

} // namespace duetos::apps::browser::priv
