#pragma once

#include "core/service_manifest.h"
#include "util/types.h"

/*
 * Compatibility-manager launch caps (DP-23 least-privilege follow-up).
 *
 * WHAT
 *   The legacy compatibility manager (core/service.cpp) spawns its programs
 *   with the trusted profile.  Some of its names (netd) are also rows of the
 *   authenticated service manifest.  A service must never run with more caps
 *   than its manifest row grants, on any path, so before a compatibility
 *   spawn the manager classifies the name against the manifest and resolves
 *   the caps it may launch with:
 *
 *     NotGoverned  - the manifest is readable and has no row of that name:
 *                    a legacy-only program; the legacy profile is unchanged.
 *     Governed     - the manifest has the row: launch caps (and the grant
 *                    ceiling) are legacy profile AND row ceiling, so never
 *                    wider than the row.
 *     Unavailable  - the manifest cannot be read (runtime not open, bind
 *                    failed): the name cannot be proven ungoverned, so the
 *                    launch is refused (fail closed; the caller WARNs).
 *
 * WHY
 *   Before this, a manifest service that the authenticated runtime had not
 *   started (blocked, failed, or runtime down) was relaunched by the
 *   compatibility manager with CapSetTrusted(): netd then held every cap
 *   instead of serial-console + net + net-admin.
 *
 * Context: pure helpers over a caller-owned manifest document; no locking,
 * allocation, or logging.  The caller holds whatever keeps the document
 * alive (the runtime's bound authority).  Cap bits are CapSet bits.
 */

namespace duetos::core
{

enum class ServiceCompatManifestLookup : u8
{
    NotGoverned = 0,
    Governed = 1,
    Unavailable = 2,
};

struct ServiceCompatManifestRow
{
    ServiceCompatManifestLookup lookup;
    u64 capability_ceiling; // meaningful only when Governed
};

enum class ServiceCompatLaunchDecision : u8
{
    LegacyProfile = 0,   // ungoverned legacy program: caps unchanged
    ManifestClamped = 1, // governed: caps = legacy AND manifest ceiling
    Refused = 2,         // manifest unreadable: do not launch
};

struct ServiceCompatLaunchCaps
{
    ServiceCompatLaunchDecision decision;
    u64 caps; // zero when Refused
};

/// Classify `name` (NUL-terminated) against a decoded manifest document.
/// A null document or name is Unavailable: absence cannot be proven.
inline ServiceCompatManifestRow ServiceCompatFindManifestRow(const ServiceManifestDocumentV1* document,
                                                             const char* name)
{
    if (document == nullptr || name == nullptr || document->service_count > kServiceManifestMaximumServices)
        return ServiceCompatManifestRow{ServiceCompatManifestLookup::Unavailable, 0};
    for (u32 index = 0; index < document->service_count; ++index)
    {
        const ServiceManifestServiceV1& row = document->services[index];
        if (row.name_length > kServiceManifestServiceNameCapacity)
            return ServiceCompatManifestRow{ServiceCompatManifestLookup::Unavailable, 0};
        u32 length = 0;
        while (length < row.name_length && name[length] != '\0' && static_cast<u8>(name[length]) == row.name[length])
            ++length;
        if (length == row.name_length && name[length] == '\0')
            return ServiceCompatManifestRow{ServiceCompatManifestLookup::Governed, row.requested_capability_ceiling};
    }
    return ServiceCompatManifestRow{ServiceCompatManifestLookup::NotGoverned, 0};
}

/// Resolve the caps a compatibility launch may use.  Exhaustive over the
/// lookup; the Governed result is a subset of the row ceiling by
/// construction.
constexpr ServiceCompatLaunchCaps ServiceCompatResolveLaunchCaps(ServiceCompatManifestRow row, u64 legacy_caps)
{
    switch (row.lookup)
    {
    case ServiceCompatManifestLookup::NotGoverned:
        return ServiceCompatLaunchCaps{ServiceCompatLaunchDecision::LegacyProfile, legacy_caps};
    case ServiceCompatManifestLookup::Governed:
        return ServiceCompatLaunchCaps{ServiceCompatLaunchDecision::ManifestClamped,
                                       legacy_caps & row.capability_ceiling};
    case ServiceCompatManifestLookup::Unavailable:
        return ServiceCompatLaunchCaps{ServiceCompatLaunchDecision::Refused, 0};
    }
    return ServiceCompatLaunchCaps{ServiceCompatLaunchDecision::Refused, 0};
}

} // namespace duetos::core
