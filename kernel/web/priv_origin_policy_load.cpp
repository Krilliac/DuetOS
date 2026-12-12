#include "debug/probes.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/privilege/config.h"
#include "web/priv_origin_policy.h"

/*
 * Active privileged-origin policy (DP-22): one latched load per boot from
 * kPolicyPath on the system FAT32 volume, then read-only.
 *
 * Latch: g_state goes Unloaded -> Loading -> Done exactly once (CAS). Only
 * the CAS winner writes g_active / g_status, and it publishes them with a
 * release store of Done; readers acquire-load g_state and see an empty
 * policy until then. A reader racing the loader therefore fails CLOSED.
 *
 * Context: kernel thread (the browser fetch worker). Reads FAT32, so it must
 * not run under a spinlock or CompositorLock. One KMalloc (<= 4 KiB) freed
 * before return.
 */

namespace duetos::web::priv
{
namespace
{
namespace fat = duetos::fs::fat32;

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
} // namespace

PolicyStatus PrivOriginPolicyReadFromVolume(const fs::fat32::Volume* vol, PrivOriginPolicy* out)
{
    if (out == nullptr)
        return PolicyStatus::ReadError;
    *out = PrivOriginPolicy{};
    if (vol == nullptr)
        return PolicyStatus::Missing;
    fat::DirEntry e{};
    if (!fat::Fat32LookupPath(vol, kPolicyPath, &e))
        return PolicyStatus::Missing;
    if ((e.attributes & 0x10u) != 0u)
        return PolicyStatus::ReadError; // a directory squatting on the path
    if (e.size_bytes == 0u || e.size_bytes > kPolicyFileMaxBytes)
        return PolicyStatus::BadSize;
    const duetos::u32 size = e.size_bytes;
    auto* buf = static_cast<duetos::u8*>(mm::KMalloc(size));
    if (buf == nullptr)
        return PolicyStatus::ReadError;
    const duetos::i64 got = fat::Fat32ReadFile(vol, &e, buf, size);
    PolicyStatus st = PolicyStatus::ReadError;
    if (got == static_cast<duetos::i64>(size))
        st = PrivOriginPolicyParse(buf, size, kPolicyMinVersion, out);
    mm::KFree(buf);
    return st;
}

PolicyStatus PrivOriginPolicyLoadOnce()
{
    const duetos::u32 state = __atomic_load_n(&g_state, __ATOMIC_ACQUIRE);
    if (state == kStateDone)
        return g_status;
    if (state == kStateLoading)
        return PolicyStatus::Missing; // another thread is loading: no policy yet (fail closed)
    // Feature off: nothing can be armed, so do not touch the disk and do not
    // latch (the boot flag is published after BrowserInit).
    if (!duetos::security::privilege::PrivConfigCurrent().available)
        return PolicyStatus::FeatureOff;

    duetos::u32 expected = kStateUnloaded;
    if (!__atomic_compare_exchange_n(&g_state, &expected, kStateLoading, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return (expected == kStateDone) ? g_status : PolicyStatus::Missing;

    const PolicyStatus st = PrivOriginPolicyReadFromVolume(fat::Fat32Volume(0), &g_active);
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
        KLOG_DEBUG_S("web/priv-policy", "policy path", "path", kPolicyPath);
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
