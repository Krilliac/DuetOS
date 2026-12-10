#pragma once

#include "util/types.h"

/*
 * DuetOS browser — Privileged-Origin Mode (spec §13): the privileged-origin
 * predicate. ALL conditions must hold for the live navigation before a tab
 * may be armed for claude.ai/code system access:
 *   scheme=="https" · host=="claude.ai" (exact, no subdomain) ·
 *   path begins "/code" · NOT reached via any redirect ·
 *   server-leaf SPKI matches the embedded pin.
 *
 * Pure — boot-self-tested. The predicate is evaluated by kernel-owned
 * browser chrome, never by the page.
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
    duetos::u16 port = 443;  // TCP port — must be 443 for canonical HTTPS origin
};

// Constant-time checks rejecting all-zero or repeating placeholder pins.
bool SpkiPinIsAllZero(const SpkiPin& pin);
bool SpkiPinIsPlaceholder(const SpkiPin& pin);

// Configure trusted SHA-256 SPKI pins (primary + rotation backup pins).
// Rejects all-zero / placeholder pins and fails closed when no pin is set.
bool SpkiPinConfigure(const SpkiPin& pin);
bool SpkiPinConfigureHex(const char* hex64);
void SpkiPinClearAll();
duetos::u32 SpkiPinCount();

// Constant-time compare of `leaf` against an explicit pin set or the active
// configured pin set. Always fails closed if the set is empty or `leaf` is a
// placeholder/all-zero pin.
bool LeafPinMatchesSet(const SpkiPin& leaf, const SpkiPinSet& set);
bool LeafPinMatches(const SpkiPin& leaf);

// The full predicate (all conditions ANDed) against an explicit pin set or the
// globally configured pin set.
bool IsPrivilegedOriginWithPins(const OriginCheck& c, const SpkiPinSet& set);
bool IsPrivilegedOrigin(const OriginCheck& c);

void OriginPredicateSelfTest();

} // namespace duetos::apps::browser::priv
