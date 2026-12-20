#pragma once

#include "crypto/sha256.h"
#include "util/types.h"

/*
 * DuetOS — `duet-pkg` signed package index & SemVer dependency solver.
 *
 * Provides a freestanding, bounded package index parser and deterministic
 * topological install planner:
 *   - Strict SemVer 2.0.0 `major.minor.patch` parser and constraint matcher
 *     (`*`, `=`, `>=`, `^` caret, `~` tilde).
 *   - Fail-closed HMAC-SHA256 verification via `crypto::HmacSha256Verify`
 *     BEFORE trusting or parsing any package index payload.
 *   - Bounded fixed-capacity index (`kMaxPkgEntries = 32`,
 *     `kMaxDepsPerPkg = 4`, `kMaxConflictsPerPkg = 4`).
 *   - Iterative, non-recursive topological install planner (`PkgPlanInstall`)
 *     that resolves transitive dependencies, detects missing dependencies,
 *     version conflicts, explicit package conflicts, and dependency cycles
 *     without risk of infinite loops or deep recursion.
 */

namespace duetos::fs::pkg
{

inline constexpr u32 kMaxPkgEntries = 32u;
inline constexpr u32 kMaxDepsPerPkg = 4u;
inline constexpr u32 kMaxConflictsPerPkg = 4u;
inline constexpr u32 kMaxPkgNameLen = 32u;

struct SemVer
{
    u32 major;
    u32 minor;
    u32 patch;
};

enum class ConstraintOp : u8
{
    Any = 0u,
    Exact = 1u,
    GreaterEq = 2u,
    Caret = 3u,
    Tilde = 4u,
};

struct VersionConstraint
{
    ConstraintOp op;
    SemVer version;
};

struct PkgDep
{
    char name[kMaxPkgNameLen];
    VersionConstraint constraint;
};

struct PkgEntry
{
    char name[kMaxPkgNameLen];
    SemVer version;
    u32 dep_count;
    PkgDep deps[kMaxDepsPerPkg];
    u32 conflict_count;
    PkgDep conflicts[kMaxConflictsPerPkg];
    u8 sha256[crypto::kSha256DigestBytes];
    u32 payload_size;
    bool valid;
};

struct PkgIndex
{
    PkgEntry entries[kMaxPkgEntries];
    u32 count;
    bool verified;
};

enum class PkgParseStatus : u8
{
    Ok = 0u,
    InvalidArgs = 1u,
    InvalidSignature = 2u,
    MalformedLine = 3u,
    InvalidName = 4u,
    InvalidVersion = 5u,
    InvalidConstraint = 6u,
    InvalidDigest = 7u,
    TooManyPackages = 8u,
    TooManyDeps = 9u,
    TooManyConflicts = 10u,
    DuplicatePackage = 11u,
};

enum class PkgPlanStatus : u8
{
    Ok = 0u,
    InvalidArgs = 1u,
    IndexNotVerified = 2u,
    PackageNotFound = 3u,
    MissingDependency = 4u,
    VersionConflict = 5u,
    PackageConflict = 6u,
    DependencyCycle = 7u,
    PlanOverflow = 8u,
};

struct PkgInstallPlan
{
    u32 indices[kMaxPkgEntries];
    u32 count;
    char error_pkg[kMaxPkgNameLen];
};

/// Parse strict `major.minor.patch` SemVer from `str[0..len)`.
bool ParseSemVer(const char* str, usize len, SemVer* out);

/// Convenience NUL-terminated overload of `ParseSemVer`.
bool ParseSemVerCstr(const char* str, SemVer* out);

/// Compare two SemVer values: returns -1 if a < b, 0 if a == b, +1 if a > b.
i32 CompareSemVer(const SemVer& a, const SemVer& b);

/// Parse a SemVer constraint (`*`, `=M.m.p`, `>=M.m.p`, `^M.m.p`, `~M.m.p`, or bare `M.m.p`).
bool ParseVersionConstraint(const char* str, usize len, VersionConstraint* out);

/// Convenience NUL-terminated overload of `ParseVersionConstraint`.
bool ParseVersionConstraintCstr(const char* str, VersionConstraint* out);

/// Return true iff `v` satisfies `c`.
bool SatisfiesConstraint(const SemVer& v, const VersionConstraint& c);

/// Parse the index body text WITHOUT authenticating it: `verified` stays false.
/// Only the signature verifiers (ParseSignedPkgIndex, ParseEd25519SignedPkgIndex)
/// call this, after authenticating `index_data`; nothing else may use it.
PkgParseStatus ParseAuthenticatedPkgIndexBody(const u8* index_data, u32 index_len, PkgIndex* out_index);

/// Ed25519 package-index signature (production trust path, pkg_index_sig.cpp).
/// Signed message: "DUETOS-PKGIDX-SIG-V1\0" (21 bytes) || SHA-256(index) = 53 bytes.
inline constexpr u32 kPkgIndexKeyIdBytes = 8u;
inline constexpr u32 kPkgIndexSigBytes = 64u;
inline constexpr u32 kPkgIndexSigDomainBytes = 21u;
inline constexpr u32 kPkgIndexSigMessageBytes = kPkgIndexSigDomainBytes + 32u;

/// Verify `sig` (Ed25519 over the domain-separated SHA-256 of the index) against the
/// compiled-in release keys of the Package trust domain
/// (security/release_keys.h) matched on `key_id`, then parse the index. A key
/// provisioned for any other domain (SystemUpdate) or an RFC 8032 test key never
/// verifies. Signature is checked before any index byte is inspected; on any
/// failure `*out_index` is cleared and `verified == false`. Empty release table:
/// InvalidSignature (fail closed).
PkgParseStatus ParseEd25519SignedPkgIndex(const u8* index_data, u32 index_len, const u8 key_id[kPkgIndexKeyIdBytes],
                                          const u8 sig[kPkgIndexSigBytes], PkgIndex* out_index);

/// Compute HMAC-SHA256 authentication tag over an index payload.
///
/// HMAC index authentication is a symmetric PARSER VECTOR for self-tests and the
/// lab-only demo seed, never a trust anchor: the verifier holds the signing key.
/// Production installs (GlobalPkgInstallFromSignedIndex) use only the Ed25519 path.
bool ComputePkgIndexHmac(const u8* index_data, u32 index_len, const u8* hmac_key, u32 hmac_key_len,
                         u8 out_hmac[crypto::kSha256DigestBytes]);

/// Verify `expected_hmac` via `crypto::HmacSha256Verify` before parsing `index_data`
/// into `out_index`. Fail-closed: on any error `*out_index` is cleared and `verified == false`.
///
/// Line format (empty lines and `#` comments ignored):
///   pkg <name> <major.minor.patch> <sha256_64hex> [size=<u32>]
///       [dep=<name>:<constraint>]... [conflict=<name>:<constraint>]...
PkgParseStatus ParseSignedPkgIndex(const u8* index_data, u32 index_len, const u8* hmac_key, u32 hmac_key_len,
                                   const u8 expected_hmac[crypto::kSha256DigestBytes], PkgIndex* out_index);

/// Parse an index envelope whose final non-empty line is `HMAC:<64-hex-chars>`,
/// verifying the HMAC-SHA256 over all preceding bytes before parsing entries.
PkgParseStatus ParseSignedPkgIndexEnvelope(const u8* envelope_data, u32 envelope_len, const u8* hmac_key,
                                           u32 hmac_key_len, PkgIndex* out_index);

/// Verify a package payload against `entry.sha256` (and `entry.payload_size` if non-zero)
/// using constant-time digest comparison.
bool VerifyPkgPayloadDigest(const PkgEntry& entry, const u8* payload, u32 payload_len);

/// Compute a deterministic topological install order (dependencies before dependents)
/// for one or more root package requests. `target_constraints` may be nullptr to mean
/// `ConstraintOp::Any` for all targets.
PkgPlanStatus PkgPlanInstall(const PkgIndex& index, const char* const* target_names,
                             const VersionConstraint* target_constraints, u32 target_count, PkgInstallPlan* out_plan);

/// Convenience single-target planner (selects highest compatible version).
PkgPlanStatus PkgPlanInstallSingle(const PkgIndex& index, const char* target_name, PkgInstallPlan* out_plan);

} // namespace duetos::fs::pkg
