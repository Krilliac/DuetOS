#pragma once

#include "loader/firmware_package_trust.h"
#include "util/types.h"

/*
 * DuetOS - the ONE root that may sign a privileged-origin policy (DP-22).
 *
 * A policy is a DUETFWPK firmware envelope, so FwPackageParse verifies its
 * FWSG trailer against the whole firmware set (kFwTrustRoots: dev root in
 * Debug only, plus the production root when supplied). The privileged-origin
 * path is narrower: PrivOriginPolicyParse additionally requires the trailer's
 * pubkey_id to equal kPrivOriginTrustRoot->pubkey_id, so exactly one key can
 * authorise privileged origins in a given build:
 *
 *   DUETOS_BUILD_FLAVOR == 1 (Debug)   -> the dev root (id 1). Its private key
 *                                         is committed, so a Debug image must
 *                                         never be deployed: anyone can sign a
 *                                         policy it accepts.
 *   any other flavour (Release, or the -> the production root from
 *   macro absent, which build_config.h    DUETOS_FW_TRUST_ROOT_HEADER, or
 *   also treats as Release)               nullptr: no root, no privileged
 *                                         origin, whatever the image carries.
 *
 * The selection is preprocessor-level on purpose: a release TU does not even
 * name kFwDevTrustRoot here, and the static_asserts below fail the build if a
 * future edit lets the dev key (by id OR by modulus) back into the release
 * privileged-origin trust set.
 *
 * Context: compile-time constants only; no state, any thread.
 */

namespace duetos::web::priv
{

#if defined(DUETOS_BUILD_FLAVOR) && DUETOS_BUILD_FLAVOR == 1
inline constexpr bool kPrivOriginDevRootFlavour = true;
inline constexpr bool kPrivOriginHasTrustRoot = true;
inline constexpr const core::FwTrustRoot* kPrivOriginTrustRoot = &core::kFwDevTrustRoot;
#elif defined(DUETOS_FW_TRUST_ROOT_HEADER)
inline constexpr bool kPrivOriginDevRootFlavour = false;
inline constexpr bool kPrivOriginHasTrustRoot = true;
inline constexpr const core::FwTrustRoot* kPrivOriginTrustRoot = &core::kFwProductionTrustRoot;
#else
inline constexpr bool kPrivOriginDevRootFlavour = false;
inline constexpr bool kPrivOriginHasTrustRoot = false;
inline constexpr const core::FwTrustRoot* kPrivOriginTrustRoot = nullptr;
#endif

/// True when `root` is the in-tree dev key, compared by id AND by modulus (a
/// production header that copied the dev modulus under another id counts).
///
/// Callers test kPrivOriginHasTrustRoot rather than `kPrivOriginTrustRoot ==
/// nullptr`: GCC rejects a null test on the address of an inline constexpr
/// object as a constant expression and warns (-Waddress) on it at run time.
/// constexpr, not consteval: an immediate invocation must be constant even in
/// the short-circuited arm of `||`, so a consteval body would be evaluated
/// with the null root of a no-root release build. `root` must be non-null.
constexpr bool PrivOriginRootIsDevKey(const core::FwTrustRoot* root)
{
    if (root->pubkey_id == core::kFwPubkeyIdDev)
        return true;
    if (root->modulus_len != core::kFwTrustRootModulusLen)
        return false;
    for (u32 i = 0; i < core::kFwTrustRootModulusLen; ++i)
        if (root->modulus_be[i] != core::kFwTrustRootModulusBE[i])
            return false;
    return true;
}

static_assert(kPrivOriginDevRootFlavour || !kPrivOriginHasTrustRoot || !PrivOriginRootIsDevKey(kPrivOriginTrustRoot),
              "release build: the committed dev key must not be a privileged-origin trust root");
static_assert(!kPrivOriginDevRootFlavour || (kPrivOriginHasTrustRoot && PrivOriginRootIsDevKey(kPrivOriginTrustRoot)),
              "debug build: the privileged-origin root is the dev key");

} // namespace duetos::web::priv
