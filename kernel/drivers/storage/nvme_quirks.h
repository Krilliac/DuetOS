#pragma once

#include "drivers/storage/nvme_ns.h"
#include "util/types.h"

/*
 * DuetOS — NVMe 1.2–2.0 Real-Hardware Quirks, Capabilities, SMART/Health
 * Log Parser, and FL-04 Timeout / Deadline-Recheck Helpers.
 *
 * Pure freestanding C++23: depends ONLY on `util/types.h` and `nvme_ns.h`
 * so both the bare-metal kernel driver and host unit tests compile the
 * exact same logic with zero warnings on Clang-18 (-Werror) and MSVC (/W4 /WX).
 */

namespace duetos::drivers::storage
{

inline constexpr u32 kMaxNvmeControllers = 4u;

// --- FL-04 Timeout Budget & Post-Deadline Recheck Helpers --------------------

inline constexpr u64 kNvmeTimeoutCushionMs = 500u;
inline constexpr u64 kNvmeEmulatorMinTimeoutMs = 30000u;

/// Compute the wall-clock command / CSTS.RDY timeout budget in milliseconds.
/// On bare metal (`is_emulator == false`), honors silicon `CAP.TO * 500 ms`
/// plus a 500 ms tick-boundary cushion (`cap_to_ms + 500`, saturating).
/// Under an emulator / hypervisor (`is_emulator == true`, e.g. QEMU TCG under
/// heavy host scheduling jitter), raises the floor to `kNvmeEmulatorMinTimeoutMs`
/// (30000 ms, Linux's default NVMe I/O timeout; a host-side Flush stall of
/// 20-23 s was measured under load) while preserving any larger `CAP.TO + 500` budget.
constexpr u64 NvmeEvaluateTimeoutBudget(u64 cap_to_ms, bool is_emulator)
{
    const u64 base_ms = (cap_to_ms > (~0ULL - kNvmeTimeoutCushionMs)) ? ~0ULL : (cap_to_ms + kNvmeTimeoutCushionMs);
    if (is_emulator && base_ms < kNvmeEmulatorMinTimeoutMs)
    {
        return kNvmeEmulatorMinTimeoutMs;
    }
    return base_ms;
}

enum class NvmeDeadlineOutcome : u8
{
    StillPending = 0,
    CompletedOnRecheck,
    TimedOut,
};

/// Pure FL-04 post-deadline completion check.
/// When `deadline_passed` is false, returns `StillPending`.
/// When `deadline_passed` is true, inspects the post-barrier CQ dword 3
/// (`final_cq_dw3`) phase bit (bit 16) against `expected_phase`: if the
/// controller's DMA completion landed before or during a host scheduling
/// stall, returns `CompletedOnRecheck` so `SubmitAndWait` consumes the
/// completion instead of reporting a false timeout; otherwise `TimedOut`.
constexpr NvmeDeadlineOutcome NvmeCompletionCheckAfterDeadline(bool deadline_passed, u32 final_cq_dw3,
                                                               u32 expected_phase)
{
    if (!deadline_passed)
    {
        return NvmeDeadlineOutcome::StillPending;
    }
    const u32 phase = (final_cq_dw3 >> 16u) & 0x1u;
    if (phase == (expected_phase & 0x1u))
    {
        return NvmeDeadlineOutcome::CompletedOnRecheck;
    }
    return NvmeDeadlineOutcome::TimedOut;
}

/// Fail-closed write-mutation policy helper for `no-disk-write=1`.
constexpr bool NvmeWriteMutationAllowed(bool no_disk_write_enabled)
{
    return !no_disk_write_enabled;
}

// --- NVMe Admin Feature & Log Identifiers (NVMe Base Spec 1.2–2.0) -----------

inline constexpr u8 kNvmeLogIdSmartHealth = 0x02u;
inline constexpr u32 kNvmeSmartLogBytes = 512u;

inline constexpr u8 kNvmeFeatPowerMgmt = 0x02u;
inline constexpr u8 kNvmeFeatNumberOfQueues = 0x07u;
inline constexpr u8 kNvmeFeatApst = 0x0Cu;
inline constexpr u8 kNvmeFeatHmb = 0x0Du;

// --- NVMe CMB (Controller Memory Buffer) Decoder -----------------------------

struct NvmeCmbInfo
{
    bool present;
    u8 bar_index;       // CMBLOC.BIR (0..5)
    u8 size_units_code; // CMBSZ.SZU (0..6)
    bool sq_support;
    bool cq_support;
    bool lists_support;
    bool read_data_support;
    bool write_data_support;
    u64 offset_bytes;
    u64 size_bytes;
};

/// Decode NVMe 1.2+ CMBLOC (offset 0x38) and CMBSZ (offset 0x3C) registers.
/// Rejects invalid SZU (> 6), invalid BIR (> 5), zero size, or 64-bit
/// overflow cleanly with `out->present = false` and returns false.
constexpr bool NvmeDecodeCmb(u32 cmbloc, u32 cmbsz, NvmeCmbInfo* out)
{
    if (out != nullptr)
    {
        *out = NvmeCmbInfo{};
    }
    if (out == nullptr)
    {
        return false;
    }

    const u32 sz = (cmbsz >> 12u) & 0xFFFFFu;
    if (sz == 0u)
    {
        return false;
    }
    const u32 szu = (cmbsz >> 8u) & 0xFu;
    if (szu > 6u)
    {
        return false;
    }
    const u32 bir = cmbloc & 0x7u;
    if (bir > 5u)
    {
        return false;
    }

    const u64 unit_bytes = 4096ULL << (szu * 4u);
    const u32 ofst = (cmbloc >> 12u) & 0xFFFFFu;
    if (static_cast<u64>(sz) > (~0ULL / unit_bytes) || static_cast<u64>(ofst) > (~0ULL / unit_bytes))
    {
        return false;
    }

    out->present = true;
    out->bar_index = static_cast<u8>(bir);
    out->size_units_code = static_cast<u8>(szu);
    out->sq_support = (cmbsz & (1u << 0u)) != 0u;
    out->cq_support = (cmbsz & (1u << 1u)) != 0u;
    out->lists_support = (cmbsz & (1u << 2u)) != 0u;
    out->read_data_support = (cmbsz & (1u << 3u)) != 0u;
    out->write_data_support = (cmbsz & (1u << 4u)) != 0u;
    out->offset_bytes = static_cast<u64>(ofst) * unit_bytes;
    out->size_bytes = static_cast<u64>(sz) * unit_bytes;
    return true;
}

// --- Identify Controller (CNS=0x01) Capability Parser ------------------------

struct NvmeControllerCaps
{
    u16 vendor_id;
    u16 subsys_vendor_id;
    u8 mdts;
    u32 mdts_max_bytes; // 0 = unlimited
    u32 num_namespaces; // NN (bytes 516..519)
    u8 npss;            // Number of Power States Support (0-based, byte 263)
    bool apst_supported;
    bool volatile_write_cache;
    u32 hmb_preferred_pages; // HMPRE (4 KiB units, bytes 272..275)
    u32 hmb_min_pages;       // HMMIN (4 KiB units, bytes 276..279)
    u64 hmb_preferred_bytes;
    u64 hmb_min_bytes;
    bool hmb_supported;
    u32 sanitize_caps; // SANICAP (bytes 328..331)
    char model[41];    // MN (bytes 24..63), printable ASCII, right-trimmed
    char firmware[9];  // FR (bytes 64..71), printable ASCII, right-trimmed
};

namespace detail
{

inline void NvmeCopyTrimmedAscii(const u8* src, u32 len, char* dst)
{
    u32 end = len;
    while (end > 0u && (src[end - 1u] == 0x20u || src[end - 1u] == 0x00u))
    {
        --end;
    }
    for (u32 i = 0u; i < end; ++i)
    {
        const u8 c = src[i];
        dst[i] = (c >= 0x20u && c < 0x7Fu) ? static_cast<char>(c) : '.';
    }
    dst[end] = '\0';
}

inline bool NvmeAsciiContainsIgnoreCase(const char* haystack, const char* needle)
{
    if (haystack == nullptr || needle == nullptr || needle[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0u; haystack[i] != '\0'; ++i)
    {
        u32 j = 0u;
        while (needle[j] != '\0' && haystack[i + j] != '\0')
        {
            char a = haystack[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z')
            {
                a = static_cast<char>(a - 'A' + 'a');
            }
            if (b >= 'A' && b <= 'Z')
            {
                b = static_cast<char>(b - 'A' + 'a');
            }
            if (a != b)
            {
                break;
            }
            ++j;
        }
        if (needle[j] == '\0')
        {
            return true;
        }
    }
    return false;
}

} // namespace detail

/// Decode Identify Controller (CNS=0x01) 4 KiB page into `NvmeControllerCaps`.
/// Extracts VID/SSVID, Model/Firmware strings, MDTS (shift-overflow-safe),
/// HMB (HMPRE/HMMIN), APST (APSTA), NPSS, SANICAP, VWC, and NN.
inline bool NvmeParseIdentifyControllerCaps(const u8 page[kNvmeIdentifyPageBytes], NvmeControllerCaps* out,
                                            u32 host_page_bytes = 4096u)
{
    if (out != nullptr)
    {
        *out = NvmeControllerCaps{};
    }
    if (page == nullptr || out == nullptr || host_page_bytes == 0u)
    {
        return false;
    }

    out->vendor_id = detail::NvmeReadLe16(page + 0u);
    out->subsys_vendor_id = detail::NvmeReadLe16(page + 2u);
    detail::NvmeCopyTrimmedAscii(page + 24u, 40u, out->model);
    detail::NvmeCopyTrimmedAscii(page + 64u, 8u, out->firmware);

    out->mdts = page[77u];
    if (out->mdts == 0u)
    {
        out->mdts_max_bytes = 0u;
    }
    else if (out->mdts >= 20u)
    {
        out->mdts_max_bytes = 0x80000000u;
    }
    else
    {
        const u64 scaled = static_cast<u64>(host_page_bytes) << out->mdts;
        out->mdts_max_bytes = (scaled > 0x80000000ULL) ? 0x80000000u : static_cast<u32>(scaled);
    }

    out->npss = page[263u];
    out->apst_supported = (page[265u] & 0x01u) != 0u;

    out->hmb_preferred_pages = detail::NvmeReadLe32(page + 272u);
    out->hmb_min_pages = detail::NvmeReadLe32(page + 276u);
    out->hmb_preferred_bytes = static_cast<u64>(out->hmb_preferred_pages) * 4096ULL;
    out->hmb_min_bytes = static_cast<u64>(out->hmb_min_pages) * 4096ULL;
    out->hmb_supported = (out->hmb_preferred_pages != 0u);

    out->sanitize_caps = detail::NvmeReadLe32(page + 328u);
    out->num_namespaces = detail::NvmeReadLe32(page + 516u);
    out->volatile_write_cache = (page[525u] & 0x01u) != 0u;
    return true;
}

// --- NVMe Real-Hardware Quirk Table ------------------------------------------

inline constexpr u32 kNvmeQuirkNone = 0u;
inline constexpr u32 kNvmeQuirkDisableApst = 1u << 0u;
inline constexpr u32 kNvmeQuirkNoSanitize = 1u << 1u;
inline constexpr u32 kNvmeQuirkCapQueueDepth = 1u << 2u;
inline constexpr u32 kNvmeQuirkDisableHmb = 1u << 3u;
inline constexpr u32 kNvmeQuirkForcePmActive = 1u << 4u;
inline constexpr u32 kNvmeQuirkCapHmb = 1u << 5u;
inline constexpr u32 kNvmeQuirkApstMaxLatency = 1u << 6u;

inline constexpr u64 kNvmeHmbDefaultBudgetBytes = 64ULL * 1024ULL * 1024ULL; // 64 MiB safe default cap
inline constexpr u64 kNvmeHmbPageBytes = 4096ULL;

inline constexpr u16 kNvmeVidSamsung = 0x144Du;
inline constexpr u16 kNvmeVidWdSandisk = 0x15B7u;
inline constexpr u16 kNvmeVidCrucialMicron = 0xC0A9u;
inline constexpr u16 kNvmeVidSkHynix = 0x1C5Cu;
inline constexpr u16 kNvmeVidPhison = 0x1987u;
inline constexpr u16 kNvmeVidKingston = 0x2646u;
inline constexpr u16 kNvmeVidIntel = 0x8086u;
inline constexpr u16 kNvmeDidWildcard = 0xFFFFu;

struct NvmeQuirkEntry
{
    u16 vendor_id;
    u16 device_id;           // kNvmeDidWildcard = any DID for vendor_id
    const char* model_match; // optional case-insensitive substring match
    u32 flags;
    u32 max_queue_depth; // 0 = no cap
    const char* name;
    u32 apst_max_latency_us; // 0 = APST disabled (with DisableApst) or controller default
    u64 hmb_max_bytes;       // 0 = HMB disabled (with DisableHmb) or no quirk cap
};

struct NvmeQuirkMatch
{
    u32 flags;
    u32 max_queue_depth;
    const char* name;
    bool matched;
    u32 apst_max_latency_us;
    u64 hmb_max_bytes;
};

inline constexpr NvmeQuirkEntry kNvmeQuirkTable[] = {
    // Samsung 970 / 980 / 990 families
    {kNvmeVidSamsung, 0xA808u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkForcePmActive, 64u, "Samsung 970 EVO/PRO", 0u,
     0u},
    {kNvmeVidSamsung, 0xA809u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkDisableHmb | kNvmeQuirkCapQueueDepth, 32u,
     "Samsung 980", 0u, 0u},
    {kNvmeVidSamsung, 0xA80Au, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize, 64u, "Samsung 980 PRO", 0u, 0u},
    {kNvmeVidSamsung, 0xA80Cu, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkForcePmActive, 64u, "Samsung 990 PRO", 0u,
     0u},
    {kNvmeVidSamsung, 0xA80Du, nullptr,
     kNvmeQuirkDisableApst | kNvmeQuirkCapHmb | kNvmeQuirkApstMaxLatency | kNvmeQuirkCapQueueDepth, 32u,
     "Samsung 990 EVO", 25000u, 64ULL * 1024ULL * 1024ULL},
    {kNvmeVidSamsung, kNvmeDidWildcard, nullptr, kNvmeQuirkDisableApst, 0u, "Samsung NVMe (generic)", 0u, 0u},

    // Western Digital / SanDisk SN770 / SN850 / SN850X
    {kNvmeVidWdSandisk, 0x5017u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkDisableHmb | kNvmeQuirkCapQueueDepth, 32u,
     "WD Black SN770", 0u, 0u},
    {kNvmeVidWdSandisk, 0x5011u, nullptr, kNvmeQuirkDisableApst, 64u, "WD Black SN850", 0u, 0u},
    {kNvmeVidWdSandisk, 0x5030u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkForcePmActive, 64u, "WD Black SN850X", 0u,
     0u},
    {kNvmeVidWdSandisk, kNvmeDidWildcard, nullptr, kNvmeQuirkDisableApst, 0u, "WD/SanDisk NVMe (generic)", 0u, 0u},

    // Crucial / Micron consumer NVMe (P3 / P3 Plus / P5 / P5 Plus / T500)
    {kNvmeVidCrucialMicron, 0x540Au, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkCapHmb | kNvmeQuirkCapQueueDepth, 32u,
     "Crucial P3/P3 Plus", 0u, 64ULL * 1024ULL * 1024ULL},
    {kNvmeVidCrucialMicron, 0x5403u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkApstMaxLatency, 64u, "Crucial P5",
     25000u, 0u},
    {kNvmeVidCrucialMicron, 0x5407u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize, 64u, "Crucial P5 Plus", 0u,
     0u},
    {kNvmeVidCrucialMicron, 0x5415u, nullptr,
     kNvmeQuirkDisableApst | kNvmeQuirkApstMaxLatency | kNvmeQuirkForcePmActive, 64u, "Crucial T500", 25000u, 0u},
    {kNvmeVidCrucialMicron, kNvmeDidWildcard, nullptr, kNvmeQuirkDisableApst, 0u, "Crucial NVMe (generic)", 0u, 0u},

    // SK hynix Platinum P41 / Gold P31
    {kNvmeVidSkHynix, 0x1959u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkApstMaxLatency, 64u,
     "SK hynix Platinum P41", 25000u, 0u},
    {kNvmeVidSkHynix, 0x174Au, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkApstMaxLatency, 64u, "SK hynix Gold P31",
     25000u, 0u},
    {kNvmeVidSkHynix, kNvmeDidWildcard, nullptr, kNvmeQuirkDisableApst, 0u, "SK hynix NVMe (generic)", 0u, 0u},

    // Phison E18 / E26 reference & OEM controllers
    {kNvmeVidPhison, 0x5018u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth, 32u,
     "Phison E18", 0u, 0u},
    {kNvmeVidPhison, 0x5026u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth, 32u,
     "Phison E26", 0u, 0u},
    {kNvmeVidPhison, kNvmeDidWildcard, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkCapQueueDepth, 32u,
     "Phison NVMe (generic)", 0u, 0u},

    // Kingston KC3000 (Phison E18-based PCIe 4.0) & generic Kingston NVMe
    {kNvmeVidKingston, 0x5013u, nullptr,
     kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth | kNvmeQuirkApstMaxLatency, 32u,
     "Kingston KC3000", 25000u, 0u},
    {kNvmeVidKingston, kNvmeDidWildcard, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkCapHmb | kNvmeQuirkCapQueueDepth,
     32u, "Kingston NVMe (generic)", 0u, 64ULL * 1024ULL * 1024ULL},

    // Intel 670p / 660p QLC NVMe
    {kNvmeVidIntel, 0xF1AAu, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth, 32u,
     "Intel 670p", 0u, 0u},
    {kNvmeVidIntel, 0xF1A8u, nullptr, kNvmeQuirkDisableApst | kNvmeQuirkCapQueueDepth, 32u, "Intel 660p", 0u, 0u},

    // OEM-rebranded model-string fallbacks (when PCI VID/DID is OEM-assigned)
    {0xFFFFu, kNvmeDidWildcard, "SN770", kNvmeQuirkDisableApst | kNvmeQuirkDisableHmb | kNvmeQuirkCapQueueDepth, 32u,
     "WD Black SN770 (model)", 0u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "SN850X", kNvmeQuirkDisableApst | kNvmeQuirkForcePmActive, 64u,
     "WD Black SN850X (model)", 0u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "T500", kNvmeQuirkDisableApst | kNvmeQuirkApstMaxLatency | kNvmeQuirkForcePmActive, 64u,
     "Crucial T500 (model)", 25000u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "SHPP41", kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkApstMaxLatency, 64u,
     "SK hynix Platinum P41 (model)", 25000u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "SHGP31", kNvmeQuirkDisableApst | kNvmeQuirkApstMaxLatency, 64u,
     "SK hynix Gold P31 (model)", 25000u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "KC3000",
     kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth | kNvmeQuirkApstMaxLatency, 32u,
     "Kingston KC3000 (model)", 25000u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "E18", kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth, 32u,
     "Phison E18 (model)", 0u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "E26", kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth, 32u,
     "Phison E26 (model)", 0u, 0u},
    {0xFFFFu, kNvmeDidWildcard, "SSDPEKNU", kNvmeQuirkDisableApst | kNvmeQuirkNoSanitize | kNvmeQuirkCapQueueDepth, 32u,
     "Intel 670p (model)", 0u, 0u},
};

/// Look up real-hardware NVMe quirks by PCI `(vendor_id, device_id)` and
/// optional Identify Controller model string. Precedence:
///   1. Exact `(vendor_id, device_id)` match.
///   2. Vendor-wide `(vendor_id, kNvmeDidWildcard)` fallback.
///   3. OEM model-substring fallback when `model` is non-null.
inline NvmeQuirkMatch NvmeLookupQuirks(u16 vendor_id, u16 device_id, const char* model = nullptr)
{
    constexpr usize kCount = sizeof(kNvmeQuirkTable) / sizeof(kNvmeQuirkTable[0]);

    // Pass 1: exact VID + DID match.
    for (usize i = 0u; i < kCount; ++i)
    {
        const NvmeQuirkEntry& e = kNvmeQuirkTable[i];
        if (e.vendor_id == vendor_id && e.device_id != kNvmeDidWildcard && e.device_id == device_id)
        {
            return NvmeQuirkMatch{e.flags, e.max_queue_depth, e.name, true, e.apst_max_latency_us, e.hmb_max_bytes};
        }
    }

    // Pass 2: vendor-wide wildcard match.
    for (usize i = 0u; i < kCount; ++i)
    {
        const NvmeQuirkEntry& e = kNvmeQuirkTable[i];
        if (e.vendor_id != 0xFFFFu && e.vendor_id == vendor_id && e.device_id == kNvmeDidWildcard)
        {
            return NvmeQuirkMatch{e.flags, e.max_queue_depth, e.name, true, e.apst_max_latency_us, e.hmb_max_bytes};
        }
    }

    // Pass 3: OEM model-substring match.
    if (model != nullptr && model[0] != '\0')
    {
        for (usize i = 0u; i < kCount; ++i)
        {
            const NvmeQuirkEntry& e = kNvmeQuirkTable[i];
            if (e.model_match != nullptr && detail::NvmeAsciiContainsIgnoreCase(model, e.model_match))
            {
                return NvmeQuirkMatch{e.flags, e.max_queue_depth, e.name, true, e.apst_max_latency_us, e.hmb_max_bytes};
            }
        }
    }

    return NvmeQuirkMatch{kNvmeQuirkNone, 0u, "none", false, 0u, 0u};
}

/// Singular alias for `NvmeLookupQuirks`.
inline NvmeQuirkMatch NvmeLookupQuirk(u16 vendor_id, u16 device_id, const char* model = nullptr)
{
    return NvmeLookupQuirks(vendor_id, device_id, model);
}

/// Compute the recommended Host Memory Buffer (HMB) allocation size in bytes
/// given Identify Controller capabilities (`HMPRE`/`HMMIN`), the matched drive
/// quirk profile, and the host's per-controller HMB budget.
/// Returns 0 (fail-closed, do not enable HMB) when:
///   - the controller does not advertise HMB (`!hmb_supported` or `HMPRE == 0`),
///   - the quirk profile forbids HMB (`kNvmeQuirkDisableHmb`, e.g. WD SN770 / Samsung 980),
///   - `host_budget_bytes == 0`, or
///   - the clamped 4 KiB-aligned size falls below the controller's required `HMMIN`.
constexpr u64 NvmeHmbRecommendedBytes(const NvmeControllerCaps& caps, const NvmeQuirkMatch& quirk,
                                      u64 host_budget_bytes = kNvmeHmbDefaultBudgetBytes)
{
    if (!caps.hmb_supported || caps.hmb_preferred_pages == 0u || host_budget_bytes == 0u)
    {
        return 0ULL;
    }
    if ((quirk.flags & kNvmeQuirkDisableHmb) != 0u)
    {
        return 0ULL;
    }

    const u64 pref_bytes = (caps.hmb_preferred_bytes != 0u)
                               ? caps.hmb_preferred_bytes
                               : (static_cast<u64>(caps.hmb_preferred_pages) * kNvmeHmbPageBytes);
    const u64 min_bytes =
        (caps.hmb_min_bytes != 0u) ? caps.hmb_min_bytes : (static_cast<u64>(caps.hmb_min_pages) * kNvmeHmbPageBytes);

    u64 desired = pref_bytes;
    if ((quirk.flags & kNvmeQuirkCapHmb) != 0u && quirk.hmb_max_bytes != 0u && desired > quirk.hmb_max_bytes)
    {
        desired = quirk.hmb_max_bytes;
    }
    if (desired > host_budget_bytes)
    {
        desired = host_budget_bytes;
    }
    desired &= ~(kNvmeHmbPageBytes - 1ULL);
    if (desired == 0ULL || desired < min_bytes)
    {
        return 0ULL;
    }
    return desired;
}

/// True when the driver should disable APST (FID 0x0C, APSTE=0) for this drive.
constexpr bool NvmeApstShouldDisable(const NvmeControllerCaps& caps, const NvmeQuirkMatch& quirk)
{
    return caps.apst_supported || ((quirk.flags & kNvmeQuirkDisableApst) != 0u);
}

/// Apply controller CAP.MQES+1 ceiling and any quirk queue-depth cap safely,
/// guaranteeing at least 2 entries when the controller itself supports >= 2.
constexpr u32 NvmeApplyQueueDepthQuirk(u32 default_cap, u32 controller_max_entries, const NvmeQuirkMatch& quirk)
{
    u32 depth = default_cap;
    if (depth > controller_max_entries)
    {
        depth = controller_max_entries;
    }
    if ((quirk.flags & kNvmeQuirkCapQueueDepth) != 0u && quirk.max_queue_depth >= 2u && depth > quirk.max_queue_depth)
    {
        depth = quirk.max_queue_depth;
    }
    return depth;
}

// --- NVMe SMART / Health Information Log (LID 0x02) Parser -------------------

struct NvmeSmartLog
{
    u8 critical_warning;
    u16 temperature_kelvin;
    i32 temperature_celsius;
    bool temperature_valid;
    u8 available_spare;
    u8 available_spare_threshold;
    u8 percentage_used;
    u64 data_units_read_lo;
    u64 data_units_written_lo;
    u64 power_cycles_lo;
    u64 power_on_hours_lo;
    u64 unsafe_shutdowns_lo;
    u64 media_errors_lo;
    u64 media_errors_hi;
    u64 num_err_log_entries_lo;
    bool valid;
};

/// Convert NVMe SMART composite temperature (Kelvin) to integer Celsius.
constexpr i32 NvmeKelvinToCelsius(u16 kelvin)
{
    return static_cast<i32>(kelvin) - 273;
}

/// Decode NVMe Base Spec §5.14.1.2 SMART / Health Information Log (LID 0x02,
/// 512 bytes) into `NvmeSmartLog`. Pure read-only parser; never mutates input.
inline bool NvmeParseSmartHealthLog(const u8 page[kNvmeSmartLogBytes], NvmeSmartLog* out)
{
    if (out != nullptr)
    {
        *out = NvmeSmartLog{};
    }
    if (page == nullptr || out == nullptr)
    {
        return false;
    }

    out->critical_warning = page[0u];
    out->temperature_kelvin = detail::NvmeReadLe16(page + 1u);
    out->temperature_valid = (out->temperature_kelvin != 0u);
    out->temperature_celsius = out->temperature_valid ? NvmeKelvinToCelsius(out->temperature_kelvin) : 0;
    out->available_spare = page[3u];
    out->available_spare_threshold = page[4u];
    out->percentage_used = page[5u];

    out->data_units_read_lo = detail::NvmeReadLe64(page + 32u);
    out->data_units_written_lo = detail::NvmeReadLe64(page + 48u);
    out->power_cycles_lo = detail::NvmeReadLe64(page + 112u);
    out->power_on_hours_lo = detail::NvmeReadLe64(page + 128u);
    out->unsafe_shutdowns_lo = detail::NvmeReadLe64(page + 144u);
    out->media_errors_lo = detail::NvmeReadLe64(page + 160u);
    out->media_errors_hi = detail::NvmeReadLe64(page + 168u);
    out->num_err_log_entries_lo = detail::NvmeReadLe64(page + 176u);
    out->valid = true;
    return true;
}

/// True when a valid SMART log reports any critical warning bit, media error,
/// or available spare below threshold.
constexpr bool NvmeSmartIsCritical(const NvmeSmartLog& log)
{
    if (!log.valid)
    {
        return false;
    }
    if (log.critical_warning != 0u)
    {
        return true;
    }
    if (log.media_errors_lo != 0u || log.media_errors_hi != 0u)
    {
        return true;
    }
    if (log.available_spare_threshold > 0u && log.available_spare < log.available_spare_threshold)
    {
        return true;
    }
    return false;
}

} // namespace duetos::drivers::storage
