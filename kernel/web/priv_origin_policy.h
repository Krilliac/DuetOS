#pragma once

#include "apps/browser/privileged/origin_predicate.h"
#include "util/types.h"

/*
 * DuetOS - signed privileged-origin policy (design decision DP-22).
 *
 * The set of origins that may be armed for the `window.duetos.*` privileged
 * bindings, and which binding classes each origin may use, is NOT compiled
 * into the kernel. It is loaded from a signed policy file and verified with
 * the firmware-package trust root (DUETFWPK envelope + FWSG RSA-PKCS1-v1.5
 * trailer, `kernel/loader/firmware_package.*`, `firmware_package_trust.h`).
 * No new crypto primitive and no new key format: the policy IS a firmware
 * package whose payload is the policy table below.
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
 * Threading: the parse / match functions are pure (no globals, no heap). The
 * active-policy functions are latched once (first call wins, atomics) and
 * read-only afterwards; callers may run on any kernel thread but must not
 * hold a spinlock across `PrivOriginPolicyLoadOnce` (it reads FAT32).
 */

namespace duetos::fs::fat32
{
struct Volume;
} // namespace duetos::fs::fat32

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
// GAP: no persistent highest-accepted-version counter, so an older signed
// policy at or above this floor is accepted after a reboot - revisit when a
// tamper-resistant monotonic store (TPM NV / authenticated UEFI var) exists.
inline constexpr duetos::u32 kPolicyMinVersion = 1;
// Fixed path on the system FAT32 volume (Fat32Volume(0)). Under /boot so the
// privileged binding's own scope (CanonicalizeAndContain refuses /boot) can
// never read or replace it.
inline constexpr const char* kPolicyPath = "/boot/duetos/privorig.pol";
// Type tag carried in the signed envelope header's short_name field.
inline constexpr const char* kPolicyTypeTag = "duetos-priv-origins";

// Per-origin capability bits. Bit i == 1 << security::privilege::Cap(i), so
// the mask ANDs directly into CapSet::bits.
inline constexpr duetos::u16 kPolicyCapFsRead = 1u << 0;
inline constexpr duetos::u16 kPolicyCapFsWrite = 1u << 1;
inline constexpr duetos::u16 kPolicyCapProcSpawn = 1u << 2;
inline constexpr duetos::u16 kPolicyCapKernelRead = 1u << 3;
inline constexpr duetos::u16 kPolicyCapNet = 1u << 4;
inline constexpr duetos::u16 kPolicyCapMask = 0x1Fu;

enum class PolicyStatus : duetos::u8
{
    Ok = 0,
    Missing,      // no file at kPolicyPath / no system volume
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
/// First matching entry (file order) wins. On a match returns its index and
/// writes its caps to *outCaps (if non-null). Returns -1 on no match or an
/// invalid policy. Pure.
duetos::i32 PrivOriginPolicyMatch(const PrivOriginPolicy& policy, const apps::browser::priv::OriginCheck& c,
                                  bool lexicalOnly, duetos::u16* outCaps);

/// Load the policy from kPolicyPath on the system volume exactly once per
/// boot (later calls return the latched status). While the
/// --allow-claude-system-access boot flag is absent it returns FeatureOff
/// WITHOUT latching or touching the disk. Any failure leaves the active policy
/// empty and emits one KLOG_WARN + a probe fire. Called from the browser fetch
/// worker before a page is fetched (never under CompositorLock).
PolicyStatus PrivOriginPolicyLoadOnce();

/// Read + parse kPolicyPath from the FAT32 volume `vol` (null => Missing) into
/// `*out`. No globals, no logging; the building block of
/// PrivOriginPolicyLoadOnce, exposed for the self-test.
PolicyStatus PrivOriginPolicyReadFromVolume(const fs::fat32::Volume* vol, PrivOriginPolicy* out);

/// The active (verified) policy, or an empty invalid one. Never loads.
const PrivOriginPolicy& PrivOriginPolicyActive();

/// Boot self-test: verifies the dev-signed fixture end to end (accept, tamper,
/// truncation, rollback floor, per-origin caps, look-alike rejection).
void PrivOriginPolicySelfTest();

} // namespace duetos::web::priv
