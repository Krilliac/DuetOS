#include "debug/probes.h"
#include "log/klog.h"
#include "security/privilege/config.h"
#include "web/priv_origin_policy.h"
#include "web/priv_origin_policy_trust.h"

#if defined(DUETOS_PRIV_ORIGIN_POLICY_BLOB_HEADER)
// Generated at configure time by the root CMakeLists.txt from the signed file
// named by DUETOS_PRIV_ORIGIN_POLICY. Defines, in duetos::web::priv::image,
// `kPolicyBlob[]` and `kPolicyBlobBytes` (<= kPolicyFileMaxBytes).
#include DUETOS_PRIV_ORIGIN_POLICY_BLOB_HEADER
#endif

/*
 * Active privileged-origin policy (DP-22): one latched parse per boot of the
 * policy embedded in the kernel image, then read-only.
 *
 * Source: the blob is `inline constexpr` data in this kernel's .rodata. It is
 * mapped read-only (W^X) for the whole boot, is part of the kernel ELF that
 * the boot chain loads (and measures, where measurement is enabled), and has
 * no file-system path, so no guest - Linux, Win32 or native, with or without
 * FS-write - can create, replace or delete it. Changing it means building
 * and booting a different image.
 *
 * Latch: g_state goes Unloaded -> Loading -> Done exactly once (CAS). Only
 * the CAS winner writes g_active / g_status, and it publishes them with a
 * release store of Done; readers acquire-load g_state and see an empty
 * policy until then. A reader racing the loader therefore fails CLOSED.
 *
 * Latching a failure for the whole boot is deliberate (not a missed retry):
 * the source is immutable and always present from the first instruction, so a
 * later attempt would parse the same bytes to the same verdict.
 *
 * Context: kernel thread (the browser fetch worker). No I/O and no heap; one
 * parse (a SHA-256 over <= 4 KiB and one RSA-2048 verify), once per boot.
 */

namespace duetos::web::priv
{
namespace
{
constexpr duetos::u32 kStateUnloaded = 0;
constexpr duetos::u32 kStateLoading = 1;
constexpr duetos::u32 kStateDone = 2;
// Probe value tag: 0xD922'00ss where ss = PolicyStatus. probes.{h,cpp} has no
// dedicated policy probe; kSandboxDenialCap (ArmedLog) is the closest
// "privilege refused" probe.
constexpr duetos::u64 kProbeTag = 0xD9220000ull;

duetos::u32 g_state = kStateUnloaded;
PolicyStatus g_status = PolicyStatus::Missing;
PrivOriginPolicy g_active{};
const PrivOriginPolicy k_emptyPolicy{};

#if defined(DUETOS_PRIV_ORIGIN_POLICY_BLOB_HEADER)
// Build-time check (so a wrong-key policy fails the build, not the boot): the
// embedded file's FWSG trailer must name THIS build's privileged-origin root.
// Reads the envelope's payload_size (LE32 at 24) and payload_offset (LE32 at
// 20); the trailer starts right after the payload and holds pubkey_id at +12.
// Anything malformed returns 0, which is never a valid root id. The boot-time
// parse still does the full verify.
consteval duetos::u32 EmbeddedPolicyPubkeyId()
{
    constexpr duetos::u32 n = image::kPolicyBlobBytes;
    auto le32 = [](duetos::u32 off)
    {
        return static_cast<duetos::u32>(image::kPolicyBlob[off]) |
               (static_cast<duetos::u32>(image::kPolicyBlob[off + 1u]) << 8) |
               (static_cast<duetos::u32>(image::kPolicyBlob[off + 2u]) << 16) |
               (static_cast<duetos::u32>(image::kPolicyBlob[off + 3u]) << 24);
    };
    if (n < 28u)
        return 0u;
    const duetos::u32 off = le32(20u);
    const duetos::u32 size = le32(24u);
    if (off > n || size > n - off || n - off - size < 16u)
        return 0u;
    const duetos::u32 trailer = off + size;
    return static_cast<duetos::u32>(image::kPolicyBlob[trailer + 12u]) |
           (static_cast<duetos::u32>(image::kPolicyBlob[trailer + 13u]) << 8);
}
static_assert(kPrivOriginTrustRoot != nullptr,
              "DUETOS_PRIV_ORIGIN_POLICY is set but this build has no privileged-origin root (a release build "
              "needs DUETOS_FW_TRUST_ROOT_HEADER)");
static_assert(kPrivOriginTrustRoot == nullptr || EmbeddedPolicyPubkeyId() == kPrivOriginTrustRoot->pubkey_id,
              "DUETOS_PRIV_ORIGIN_POLICY is not signed by this build's privileged-origin root (dev key id 1 in "
              "Debug, the DUETOS_FW_TRUST_ROOT_HEADER root otherwise)");
#endif

// The policy bytes this kernel image carries (DUETOS_PRIV_ORIGIN_POLICY), or
// null with *size = 0 when the build embedded none.
const duetos::u8* ImagePolicyBlob(duetos::u32* size)
{
#if defined(DUETOS_PRIV_ORIGIN_POLICY_BLOB_HEADER)
    static_assert(image::kPolicyBlobBytes > 0u && image::kPolicyBlobBytes <= kPolicyFileMaxBytes,
                  "embedded privileged-origin policy exceeds the parser ceiling");
    static_assert(sizeof(image::kPolicyBlob) == image::kPolicyBlobBytes, "embedded policy size mismatch");
    if (size != nullptr)
        *size = image::kPolicyBlobBytes;
    return image::kPolicyBlob;
#else
    if (size != nullptr)
        *size = 0;
    return nullptr;
#endif
}
} // namespace

PolicyStatus PrivOriginPolicyLoadOnce()
{
    const duetos::u32 state = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (state == kStateDone)
        return g_status;
    if (state == kStateLoading)
        return PolicyStatus::Missing; // another thread is loading: no policy yet (fail closed)
    // Feature off: nothing can be armed, so do not parse and do not latch
    // (the boot flag is published after BrowserInit).
    if (!duetos::security::privilege::PrivConfigCurrent().available)
        return PolicyStatus::FeatureOff;

    duetos::u32 expected = kStateUnloaded;
    if (!__atomic_compare_exchange_n(&g_state, &expected, kStateLoading, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return (expected == kStateDone) ? g_status : PolicyStatus::Missing;

    duetos::u32 blobBytes = 0;
    const duetos::u8* blob = ImagePolicyBlob(&blobBytes);
    const PolicyStatus st = PrivOriginPolicyFromImage(blob, blobBytes, &g_active);
    g_status = st;
    if (st == PolicyStatus::Ok)
    {
        KLOG_INFO_2V("web/priv-policy", "signed privileged-origin policy accepted", "version", g_active.version,
                     "origins", g_active.count);
    }
    else
    {
        g_active = PrivOriginPolicy{};
        KLOG_WARN_S("web/priv-policy", "privileged-origin policy rejected; no privileged origins (fail closed)",
                    "reason", PolicyStatusName(st));
        KLOG_DEBUG_V("web/priv-policy", "embedded policy bytes", blobBytes);
        KBP_PROBE_V(duetos::debug::ProbeId::kSandboxDenialCap, kProbeTag | static_cast<duetos::u64>(st));
    }
    __atomic_store_n(&g_state, kStateDone, __ATOMIC_RELEASE);
    return st;
}

const PrivOriginPolicy& PrivOriginPolicyActive()
{
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) != kStateDone)
        return k_emptyPolicy;
    return g_active;
}

} // namespace duetos::web::priv
