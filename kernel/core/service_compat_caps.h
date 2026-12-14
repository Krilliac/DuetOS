#pragma once

#include "core/service_manifest.h"
#include "util/types.h"

/*
 * Compatibility-manager launch policy (DP-23 least-privilege follow-up).
 *
 * WHAT
 *   The legacy compatibility manager (core/service.cpp) spawns its programs
 *   with the trusted profile.  Some of its names (netd) are also rows of the
 *   authenticated service manifest.  A service must never run with more
 *   authority than its manifest row grants, on any path, so before a
 *   compatibility spawn the manager classifies the name and resolves the
 *   whole launch policy:
 *
 *     Governed                  - the runtime's manifest has the row: caps and
 *                                 grant ceiling = legacy AND row ceiling;
 *                                 frame/tick budgets = min(legacy, row);
 *                                 Section ceilings = the row's; the image
 *                                 must hash to the row's content hash.  Only
 *                                 the authenticated-service resource profile
 *                                 is accepted, which the authenticated runtime
 *                                 maps to the trusted namespace root
 *                                 (ProductionTrustedRoot); any other profile
 *                                 is refused, as the runtime refuses it.
 *     NotGoverned               - the runtime's manifest has no such row: a
 *                                 legacy-only program; its policy is unchanged
 *                                 (it never had a manifest to widen past).
 *     GovernedRuntimeUnbound    - the runtime is not bound, but the manifest
 *                                 compiled into the image has the row: refused
 *                                 (no runtime authority to launch it under).
 *     NotGovernedRuntimeUnbound - the runtime is not bound and the image
 *                                 manifest has no such row: legacy policy, and
 *                                 the caller WARNs that the runtime is unbound.
 *     Unavailable               - neither manifest is readable, or a row is
 *                                 malformed: membership cannot be decided, so
 *                                 the launch is refused (fail closed).
 *
 * WHY
 *   Before this, a manifest service the runtime had not started (blocked,
 *   failed, or runtime down) was relaunched by the compatibility manager with
 *   CapSetTrusted() and the trusted budgets.
 *
 * Context: pure helpers over caller-owned manifest documents; no locking,
 * allocation, or logging.  A returned row pointer borrows the document, which
 * must outlive the result (both kernel documents are static-lifetime).  Cap
 * bits are CapSet bits.
 */

namespace duetos::core
{

enum class ServiceCompatManifestLookup : u8
{
    NotGoverned = 0,
    Governed = 1,
    NotGovernedRuntimeUnbound = 2,
    GovernedRuntimeUnbound = 3,
    Unavailable = 4,
};

struct ServiceCompatManifestRow
{
    ServiceCompatManifestLookup lookup;
    const ServiceManifestServiceV1* row; // non-null only for Governed / GovernedRuntimeUnbound
};

/// The legacy manager's own launch profile for a program.
struct ServiceCompatLegacyProfile
{
    u64 capability_bits;
    u64 frame_budget_pages;
    u64 tick_budget;
};

enum class ServiceCompatLaunchDecision : u8
{
    LegacyProfile = 0,               // ungoverned legacy program: policy unchanged
    LegacyProfileRuntimeUnbound = 1, // same, but the caller WARNs: runtime unbound
    ManifestClamped = 2,             // governed: every field within the row
    Refused = 3,                     // do not launch; `refusal` says why
};

enum class ServiceCompatRefusal : u8
{
    None = 0,
    ManifestUnavailable = 1,
    RuntimeUnbound = 2,
    UnsupportedResourceProfile = 3,
    InvalidSectionLimits = 4,
    ImageHashMismatch = 5,
};

/// Complete launch policy.  For ManifestClamped the caller must use every
/// field (caps for both live caps and grant ceiling, both budgets, and a
/// resource domain bounded by the Section fields).  For the legacy decisions
/// the Section fields are zero and the caller keeps its legacy domain.
struct ServiceCompatLaunchPolicy
{
    ServiceCompatLaunchDecision decision;
    ServiceCompatRefusal refusal;
    u64 capability_bits;
    u64 frame_budget_pages;
    u64 tick_budget;
    u32 section_objects;
    u32 section_pages;
};

constexpr const char* ServiceCompatRefusalName(ServiceCompatRefusal refusal)
{
    switch (refusal)
    {
    case ServiceCompatRefusal::None:
        return "none";
    case ServiceCompatRefusal::ManifestUnavailable:
        return "manifest-unavailable";
    case ServiceCompatRefusal::RuntimeUnbound:
        return "runtime-unbound";
    case ServiceCompatRefusal::UnsupportedResourceProfile:
        return "unsupported-resource-profile";
    case ServiceCompatRefusal::InvalidSectionLimits:
        return "invalid-section-limits";
    case ServiceCompatRefusal::ImageHashMismatch:
        return "image-hash-mismatch";
    }
    return "corrupt";
}

namespace compat_detail
{

inline ServiceCompatManifestRow Find(const ServiceManifestDocumentV1& document, const char* name,
                                     ServiceCompatManifestLookup found, ServiceCompatManifestLookup missing)
{
    if (document.service_count > kServiceManifestMaximumServices)
        return ServiceCompatManifestRow{ServiceCompatManifestLookup::Unavailable, nullptr};
    for (u32 index = 0; index < document.service_count; ++index)
    {
        const ServiceManifestServiceV1& row = document.services[index];
        if (row.name_length > kServiceManifestServiceNameCapacity)
            return ServiceCompatManifestRow{ServiceCompatManifestLookup::Unavailable, nullptr};
        u32 length = 0;
        while (length < row.name_length && name[length] != '\0' && static_cast<u8>(name[length]) == row.name[length])
            ++length;
        if (length == row.name_length && name[length] == '\0')
            return ServiceCompatManifestRow{found, &row};
    }
    return ServiceCompatManifestRow{missing, nullptr};
}

constexpr u64 Min(u64 a, u64 b)
{
    return a < b ? a : b;
}

constexpr ServiceCompatLaunchPolicy Refuse(ServiceCompatRefusal refusal)
{
    return ServiceCompatLaunchPolicy{ServiceCompatLaunchDecision::Refused, refusal, 0, 0, 0, 0, 0};
}

constexpr ServiceCompatLaunchPolicy Legacy(ServiceCompatLaunchDecision decision,
                                           const ServiceCompatLegacyProfile& legacy)
{
    return ServiceCompatLaunchPolicy{
        decision, ServiceCompatRefusal::None, legacy.capability_bits, legacy.frame_budget_pages, legacy.tick_budget, 0,
        0};
}

} // namespace compat_detail

/// Classify `name` (NUL-terminated).  `runtime_document` is the bound
/// runtime's manifest (null when the runtime is not bound); `image_document`
/// is the manifest compiled into the kernel image (null when it failed to
/// decode).  The runtime document wins whenever it is present.
inline ServiceCompatManifestRow ServiceCompatClassify(const ServiceManifestDocumentV1* runtime_document,
                                                      const ServiceManifestDocumentV1* image_document, const char* name)
{
    if (name == nullptr)
        return ServiceCompatManifestRow{ServiceCompatManifestLookup::Unavailable, nullptr};
    if (runtime_document != nullptr)
        return compat_detail::Find(*runtime_document, name, ServiceCompatManifestLookup::Governed,
                                   ServiceCompatManifestLookup::NotGoverned);
    if (image_document != nullptr)
        return compat_detail::Find(*image_document, name, ServiceCompatManifestLookup::GovernedRuntimeUnbound,
                                   ServiceCompatManifestLookup::NotGovernedRuntimeUnbound);
    return ServiceCompatManifestRow{ServiceCompatManifestLookup::Unavailable, nullptr};
}

/// Resolve the launch policy.  `image_hash` is the SHA-256 of the exact bytes
/// the caller is about to load.  Exhaustive over the lookup; a
/// ManifestClamped result is within the row for every field by construction.
inline ServiceCompatLaunchPolicy ServiceCompatResolveLaunch(const ServiceCompatManifestRow& classified,
                                                            const ServiceCompatLegacyProfile& legacy,
                                                            const loader::Hash256& image_hash, u32 section_object_limit,
                                                            u32 section_page_limit)
{
    switch (classified.lookup)
    {
    case ServiceCompatManifestLookup::NotGoverned:
        return compat_detail::Legacy(ServiceCompatLaunchDecision::LegacyProfile, legacy);
    case ServiceCompatManifestLookup::NotGovernedRuntimeUnbound:
        return compat_detail::Legacy(ServiceCompatLaunchDecision::LegacyProfileRuntimeUnbound, legacy);
    case ServiceCompatManifestLookup::GovernedRuntimeUnbound:
        return compat_detail::Refuse(ServiceCompatRefusal::RuntimeUnbound);
    case ServiceCompatManifestLookup::Unavailable:
        return compat_detail::Refuse(ServiceCompatRefusal::ManifestUnavailable);
    case ServiceCompatManifestLookup::Governed:
        break;
    }

    const ServiceManifestServiceV1* row = classified.row;
    if (classified.lookup != ServiceCompatManifestLookup::Governed || row == nullptr)
        return compat_detail::Refuse(ServiceCompatRefusal::ManifestUnavailable);
    if (row->resource_profile != ServiceManifestResourceProfile::AuthenticatedService)
        return compat_detail::Refuse(ServiceCompatRefusal::UnsupportedResourceProfile);
    if (row->requested_section_objects == 0 || row->requested_section_objects > section_object_limit ||
        row->requested_section_pages == 0 || row->requested_section_pages > section_page_limit)
    {
        return compat_detail::Refuse(ServiceCompatRefusal::InvalidSectionLimits);
    }
    for (u32 index = 0; index < static_cast<u32>(sizeof(image_hash.bytes)); ++index)
    {
        if (image_hash.bytes[index] != row->executable_content_hash.bytes[index])
            return compat_detail::Refuse(ServiceCompatRefusal::ImageHashMismatch);
    }
    return ServiceCompatLaunchPolicy{ServiceCompatLaunchDecision::ManifestClamped,
                                     ServiceCompatRefusal::None,
                                     legacy.capability_bits & row->requested_capability_ceiling,
                                     compat_detail::Min(legacy.frame_budget_pages, row->requested_frame_budget_pages),
                                     compat_detail::Min(legacy.tick_budget, row->requested_tick_budget),
                                     row->requested_section_objects,
                                     row->requested_section_pages};
}

} // namespace duetos::core
