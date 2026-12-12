#pragma once

#include "util/types.h"

/*
 * Managed-service readiness (design decision DP-23).
 *
 * WHAT
 *   The readiness half of a lifecycle row, kept separate from the process
 *   phase (ServiceTransitionPhase).  A Running process is in exactly one of:
 *
 *     NotReady  - published (or never published) but has not declared yet,
 *                 or its instance was retired by stop / exit / drain.
 *     Dormant   - registered and healthy, but intentionally NOT serving:
 *                 its backing device is absent, it starts on demand, an
 *                 optional dependency is unmet, or the ingress it serves
 *                 through does not exist yet.  Dormant is settled: waiting
 *                 longer does not make it serve.
 *     Ready     - accepting and serving requests.  Only Ready admits new
 *                 directory Connect calls and counts as "ready" in the
 *                 service-control result, the boot report and health checks.
 *
 *   A manifest `dependencies` edge is a START-ORDER edge: it is satisfied
 *   once the dependency settled healthy, i.e. Dormant OR Ready.  It never
 *   promises the dependency serves; a "requires-serving" edge would be a
 *   separate manifest field (a non-goal today).
 *
 *   Every readiness value carries a reason code, and every transition writes
 *   one, so a boot report or `svc` listing can say *why* a service is in its
 *   state.  The reason determines the class (ServiceReadinessReasonClass); a
 *   state whose reason does not belong to its readiness class is corrupt.
 *
 * WHY A SEPARATE STATE (not "ready" for parked services)
 *   Before DP-23, services whose endpoint ingress did not exist called
 *   MARK_READY and parked.  Dependency admission, the boot report, and the
 *   service-control result all then said "ready" for a process that served
 *   nothing.  Dormant keeps those services visible and healthy without
 *   letting any client admission or "ready" count include them.
 *
 * Context: pure constexpr helpers over trusted kernel values; no locking,
 * allocation, or logging.  Callers own the storage and hold whatever lock
 * protects it.  Raw wire values must pass ServiceReadinessReasonIsKnown before
 * being cast to the enum.
 */

namespace duetos::core
{

enum class ServiceReadiness : u8
{
    NotReady = 0,
    Dormant = 1,
    Ready = 2,
};

enum class ServiceReadinessReason : u8
{
    None = 0,                    // NotReady: no instance published in this generation
    AwaitingDeclaration = 1,     // NotReady: published, has not declared Ready or Dormant
    InstanceEnded = 2,           // NotReady: stop, exit, or drain retired the instance
    Serving = 3,                 // Ready: accepting and serving requests
    IngressUnavailable = 4,      // Dormant: the endpoint ingress it serves through is not implemented
    NoDevice = 5,                // Dormant: its backing device is absent
    OnDemand = 6,                // Dormant: started lazily, serves on first use
    OptionalDependencyUnmet = 7, // Dormant: an optional dependency is not serving
};

inline constexpr u8 kServiceReadinessReasonLast = static_cast<u8>(ServiceReadinessReason::OptionalDependencyUnmet);

struct ServiceReadinessState
{
    ServiceReadiness readiness;
    ServiceReadinessReason reason;
};
static_assert(sizeof(ServiceReadinessState) == 2, "readiness state replaces the old bool+reserved8 row bytes");

inline constexpr ServiceReadinessState kServiceReadinessInitial{ServiceReadiness::NotReady,
                                                                ServiceReadinessReason::None};
inline constexpr ServiceReadinessState kServiceReadinessServing{ServiceReadiness::Ready,
                                                                ServiceReadinessReason::Serving};

constexpr bool operator==(ServiceReadinessState lhs, ServiceReadinessState rhs)
{
    return lhs.readiness == rhs.readiness && lhs.reason == rhs.reason;
}

/// True when a raw (wire or stored) byte names a defined reason.
constexpr bool ServiceReadinessReasonIsKnown(u64 raw)
{
    return raw <= kServiceReadinessReasonLast;
}

/// The readiness class a reason belongs to.  Exhaustive: adding a reason is a
/// compile error here until it is classified.
constexpr ServiceReadiness ServiceReadinessReasonClass(ServiceReadinessReason reason)
{
    switch (reason)
    {
    case ServiceReadinessReason::None:
    case ServiceReadinessReason::AwaitingDeclaration:
    case ServiceReadinessReason::InstanceEnded:
        return ServiceReadiness::NotReady;
    case ServiceReadinessReason::Serving:
        return ServiceReadiness::Ready;
    case ServiceReadinessReason::IngressUnavailable:
    case ServiceReadinessReason::NoDevice:
    case ServiceReadinessReason::OnDemand:
    case ServiceReadinessReason::OptionalDependencyUnmet:
        return ServiceReadiness::Dormant;
    }
    // Only reachable for an out-of-range stored byte; the canonical check
    // rejects those before any decision is taken on them.
    return ServiceReadiness::NotReady;
}

constexpr bool ServiceReadinessStateIsCanonical(ServiceReadinessState state)
{
    if (static_cast<u8>(state.readiness) > static_cast<u8>(ServiceReadiness::Ready) ||
        !ServiceReadinessReasonIsKnown(static_cast<u8>(state.reason)))
    {
        return false;
    }
    return ServiceReadinessReasonClass(state.reason) == state.readiness;
}

/// Client admission: only Ready means serving.  Directory Connect, the
/// result `ready` flag, the boot report's "ready" count and health checks
/// all use this.  Dormant is healthy but serves nobody.
constexpr bool ServiceReadinessAdmitsClients(ServiceReadiness readiness)
{
    switch (readiness)
    {
    case ServiceReadiness::NotReady:
    case ServiceReadiness::Dormant:
        return false;
    case ServiceReadiness::Ready:
        return true;
    }
    return false;
}

/// Start order: a manifest `dependencies` edge is satisfied once the
/// dependency has started and settled healthy, i.e. declared Dormant OR
/// Ready.  NotReady (still initialising) keeps its dependents waiting.  The
/// edge never implies the dependency serves; a dependent that needs to talk
/// to it still goes through Connect, which requires Ready.
constexpr bool ServiceReadinessSatisfiesStartOrder(ServiceReadiness readiness)
{
    switch (readiness)
    {
    case ServiceReadiness::NotReady:
        return false;
    case ServiceReadiness::Dormant:
    case ServiceReadiness::Ready:
        return true;
    }
    return false;
}

enum class ServiceReadinessDeclareResult : u8
{
    Rejected = 0,
    Applied = 1,
    Replayed = 2, // exact same state already recorded; no mutation
};

/// Preview of a service-initiated declaration (MARK_READY / MARK_DORMANT).
/// Pure: computes the outcome without writing.  Rules:
///   - only Ready- or Dormant-class reasons may be declared; NotReady is
///     kernel-owned (stop / exit / drain);
///   - NotReady -> Ready | Dormant, and Dormant -> Ready, are allowed;
///   - Dormant -> Dormant with a different reason updates the reason;
///   - Ready -> Dormant is refused: Connect admission has already been
///     granted and the directory has no un-ready edge.
constexpr ServiceReadinessDeclareResult ServiceReadinessDeclarePreview(ServiceReadinessState current,
                                                                       ServiceReadinessReason reason)
{
    if (!ServiceReadinessStateIsCanonical(current) || !ServiceReadinessReasonIsKnown(static_cast<u8>(reason)))
        return ServiceReadinessDeclareResult::Rejected;
    const ServiceReadinessState target{ServiceReadinessReasonClass(reason), reason};
    if (current == target)
        return ServiceReadinessDeclareResult::Replayed;
    switch (target.readiness)
    {
    case ServiceReadiness::NotReady:
        return ServiceReadinessDeclareResult::Rejected;
    case ServiceReadiness::Dormant:
        switch (current.readiness)
        {
        case ServiceReadiness::NotReady:
        case ServiceReadiness::Dormant:
            return ServiceReadinessDeclareResult::Applied;
        case ServiceReadiness::Ready:
            return ServiceReadinessDeclareResult::Rejected;
        }
        return ServiceReadinessDeclareResult::Rejected;
    case ServiceReadiness::Ready:
        switch (current.readiness)
        {
        case ServiceReadiness::NotReady:
        case ServiceReadiness::Dormant:
            return ServiceReadinessDeclareResult::Applied;
        case ServiceReadiness::Ready:
            return ServiceReadinessDeclareResult::Replayed;
        }
        return ServiceReadinessDeclareResult::Rejected;
    }
    return ServiceReadinessDeclareResult::Rejected;
}

constexpr const char* ServiceReadinessName(ServiceReadiness readiness)
{
    switch (readiness)
    {
    case ServiceReadiness::NotReady:
        return "not-ready";
    case ServiceReadiness::Dormant:
        return "dormant";
    case ServiceReadiness::Ready:
        return "ready";
    }
    return "corrupt";
}

constexpr const char* ServiceReadinessReasonName(ServiceReadinessReason reason)
{
    switch (reason)
    {
    case ServiceReadinessReason::None:
        return "none";
    case ServiceReadinessReason::AwaitingDeclaration:
        return "awaiting-declaration";
    case ServiceReadinessReason::InstanceEnded:
        return "instance-ended";
    case ServiceReadinessReason::Serving:
        return "serving";
    case ServiceReadinessReason::IngressUnavailable:
        return "ingress-unavailable";
    case ServiceReadinessReason::NoDevice:
        return "no-device";
    case ServiceReadinessReason::OnDemand:
        return "on-demand";
    case ServiceReadinessReason::OptionalDependencyUnmet:
        return "optional-dependency-unmet";
    }
    return "corrupt";
}

} // namespace duetos::core
