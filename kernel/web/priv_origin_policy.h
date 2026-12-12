#pragma once

#include "apps/browser/privileged/origin_predicate.h"
#include "util/types.h"

/*
 * DuetOS - signed privileged-origin policy (design decision DP-22).
 *
 * The set of origins that may be armed for the `window.duetos.*` privileged
 * bindings, and which binding classes each origin may use, is NOT compiled
 * into the kernel source. It is a signed policy file verified with the
 * firmware-package envelope (DUETFWPK + FWSG RSA-PKCS1-v1.5 trailer,
 * `kernel/loader/firmware_package.*`) and accepted only when the trailer's
 * key is THE privileged-origin root for this build
 * (`priv_origin_policy_trust.h`: dev key in Debug, production key or none in
 * Release). No new crypto primitive and no new key format: the policy IS a
 * firmware package whose payload is the policy table below.
 *
 * Where the policy lives: ONLY in the boot image. The build embeds the file
 * named by the CMake cache var DUETOS_PRIV_ORIGIN_POLICY into the kernel
 * ELF's .rodata (read-only at runtime, loaded and measured with the kernel
 * image). There is no runtime file path: no FAT32 volume, ramfs scratch dir
 * or any other guest-writable store is consulted, so no process can install
 * or replace a policy. A build without the var carries no policy, i.e. no
 * privileged origins.
 *
 * Wire format: wiki/kernel/Privileged-Origin.md "Signed origin policy".
 *
 *   envelope : DUETFWPK v1, header_bytes=160, payload_offset=160,
 *              family=0, source_kind=0, flags=0,
 *              short_name == "duetos-priv-origins" (type tag, signed)
 *   payload  : 32-byte header + origin_count * 232-byte entries (LE)
 *   trailer  : FWSG, REQUIRED, must verify, must end the file exactly
 *
 * Fail-closed contract: every rejection (missing file, read error, size,
 * envelope, unsigned, bad signature, wrong type tag, malformed table,
 * version below the floor) leaves NO privileged origin. There is no
 * compiled-in fallback list in any build flavour.
 *
 * Ownership: `PrivOriginPolicy` owns all its strings (fixed arrays); it never
 * points into the source blob, so the blob may be freed after parsing.
 * Threading: the parse / match / describe functions are pure (no globals, no
 * heap). The active-policy functions are latched once (first call wins,
 * atomics) and read-only afterwards; any kernel thread may call them. The
 * load does no I/O (the blob is in .rodata), only one parse with one RSA
 * verify, so it is cheap but should still not run under CompositorLock.
 */

namespace duetos::web::priv
{
inline constexpr duetos::u32 kPolicyMaxOrigins = 4;
inline constexpr duetos::u32 kPolicyHostBytes = 64;   // NUL-padded field
inline constexpr duetos::u32 kPolicyPrefixBytes = 32; // NUL-padded field
inline constexpr duetos::u32 kPolicyHeaderBytes = 32;
inline constexpr duetos::u32 kPolicyEntryBytes = 232;
// Hard ceiling on the policy file (envelope + payload + trailer). Anything
// larger is rejected before a single byte is parsed.
inline constexpr duetos::u32 kPolicyFileMaxBytes = 4096;
inline constexpr duetos::u16 kPolicyFormatVersion = 1;
// Anti-rollback floor compiled into this kernel: a correctly signed policy
// whose policy_version is below this is rejected. Bump it when a policy
// must be revoked (e.g. an origin removed for cause).
// GAP: the policy is part of the boot image, so replaying an older signed
// policy means booting an older or re-built image; telling those apart is the
// job of measured boot / sealing (PCR-bound baselines), not of this parser.
// This floor is the only in-kernel check (no persistent counter by design) -
// revisit when boot-image measurement is enforced rather than a tripwire.
inline constexpr duetos::u32 kPolicyMinVersion = 1;
// Type tag carried in the signed envelope header's short_name field.
inline constexpr const char* kPolicyTypeTag = "duetos-priv-origins";

// Per-origin binding-class bits. Bit i == 1 << security::privilege::Cap(i), so
// the mask ANDs directly into the arm scope's CapSet::bits.
inline constexpr duetos::u16 kPolicyCapFsRead = 1u << 0;
inline constexpr duetos::u16 kPolicyCapFsWrite = 1u << 1;
inline constexpr duetos::u16 kPolicyCapProcSpawn = 1u << 2;
inline constexpr duetos::u16 kPolicyCapKernelRead = 1u << 3;
inline constexpr duetos::u16 kPolicyCapNet = 1u << 4;
inline constexpr duetos::u16 kPolicyCapMask = 0x1Fu;

enum class PolicyStatus : duetos::u8
{
    Ok = 0,
    Missing,      // the boot image carries no policy
    ReadError,    // file present but the read failed or came up short
    BadSize,      // smaller than the minimum or larger than kPolicyFileMaxBytes
    BadEnvelope,  // DUETFWPK parse failed (magic/version/bounds/digest)
    Unsigned,     // no FWSG trailer
    BadSignature, // trailer present but malformed / unknown key / verify failed
    WrongType,    // envelope is not a privileged-origin policy (type tag etc.)
    BadLayout,    // header_bytes/payload_offset/trailing bytes not exact
    BadPayload,   // payload magic / format version / counts / reserved bytes
    BadEntry,     // an origin entry failed validation
    Rollback,     // policy_version below the floor
    FeatureOff,   // boot flag absent: policy never loaded (not an error)
    UntrustedKey, // signed and verified by a firmware root that is not THE
                  // privileged-origin root (e.g. a production-signed policy in a
                  // Debug build); outside Debug the dev key is no root at all, so
                  // a dev-signed policy there is BadSignature
};

const char* PolicyStatusName(PolicyStatus s);

struct PolicyOrigin
{
    char host[kPolicyHostBytes + 1];     // lowercase ASCII, NUL-terminated
    char prefix[kPolicyPrefixBytes + 1]; // "/..." path prefix, NUL-terminated
    duetos::u16 port;
    duetos::u16 bindings; // kPolicyCap* binding-class bits, never 0 (not Process caps)
    apps::browser::priv::SpkiPinSet pins;
    // "https://host[:port]prefix" (port omitted when 443): audit + chrome label.
    char label[8 + kPolicyHostBytes + 6 + kPolicyPrefixBytes + 1];
};

struct PrivOriginPolicy
{
    bool valid;
    duetos::u32 version;
    duetos::u32 count;
    PolicyOrigin origins[kPolicyMaxOrigins];
};

/// Parse + authenticate a policy file image. `minVersion` is the rollback
/// floor (callers pass kPolicyMinVersion). On anything but Ok, `*out` is
/// zeroed (valid=false, count=0). Pure.
PolicyStatus PrivOriginPolicyParse(const duetos::u8* blob, duetos::u32 size, duetos::u32 minVersion,
                                   PrivOriginPolicy* out);

/// Match `c` against `policy`. Full mode checks scheme/port/host/path AND the
/// no-redirect flag AND the leaf SPKI pin; lexical mode checks only
/// scheme/port/host/path (used for "did this navigation leave the origin").
/// The parser refuses two entries for the same host+port whose path prefixes
/// overlap (equal, or one is a segment-boundary prefix of the other), so at
/// most one entry can ever match a URL and "first match" is never a tie-break.
/// On a match returns its index and writes its binding-class bits (kPolicyCap*)
/// to *outBindings (if non-null). Returns -1 on no match or an invalid policy.
/// Pure.
duetos::i32 PrivOriginPolicyMatch(const PrivOriginPolicy& policy, const apps::browser::priv::OriginCheck& c,
                                  bool lexicalOnly, duetos::u16* outBindings);

/// Human-readable grant for the arm confirmation dialog: `origin` gets the
/// exact origin "https://host:port" (port ALWAYS spelled out) followed by the
/// path prefix; `words` gets the binding classes in `bindings` as words
/// ("read files, write files, ..."), or "nothing" for 0. Both are always
/// NUL-terminated; false if either buffer was too small (output truncated).
bool PrivOriginPolicyDescribe(const PolicyOrigin& o, duetos::u16 bindings, char* origin, duetos::u32 originCap,
                              char* words, duetos::u32 wordsCap);

/// Parse the policy embedded in the boot image exactly once per boot (later
/// calls return the latched status). While the --allow-claude-system-access
/// boot flag is absent it returns FeatureOff WITHOUT latching. Any failure
/// leaves the active policy empty and emits one KLOG_WARN + a probe fire.
/// Latching a failure for the whole boot is deliberate: the source is
/// immutable .rodata that is always present, so a retry would parse the same
/// bytes and get the same answer. Called from the browser fetch worker before
/// a page is fetched (never under CompositorLock).
PolicyStatus PrivOriginPolicyLoadOnce();

/// Parse `blob` (the embedded image policy; null/0 => Missing) into `*out`.
/// No globals, no logging; the building block of PrivOriginPolicyLoadOnce,
/// exposed for the self-test.
PolicyStatus PrivOriginPolicyFromImage(const duetos::u8* blob, duetos::u32 size, PrivOriginPolicy* out);

/// The active (verified) policy, or an empty invalid one. Never loads.
const PrivOriginPolicy& PrivOriginPolicyActive();

/// Boot self-test: verifies the dev-signed fixture end to end (accept, tamper,
/// truncation, rollback floor, per-origin bindings, look-alike rejection).
void PrivOriginPolicySelfTest();

} // namespace duetos::web::priv
