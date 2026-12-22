#pragma once

#include "core/service_readiness.h"
#include "core/service_transition.h"
#include "util/types.h"

/*
 * Boot-service report rows and line format (DP-23).
 *
 * One row per authenticated boot service, derived from the lifecycle phase,
 * the readiness state, and what the activation pass decided.  The report
 * keeps "ready" (serving) separate from "dormant" (healthy, intentionally not
 * serving), "pending" (published, not declared yet), and "blocked" (never
 * started because a dependency failed, never declared, or was itself not
 * started).
 *
 * Line format (one per service, then one summary), stable for log greps:
 *
 *   service=<name> state=<outcome> reason=<reason>
 *   report services=<n> ready=<n> dormant=<n> pending=<n> blocked=<n> stopped=<n> exited=<n> failed=<n>
 *
 * Context: pure, allocation-free formatting into caller-owned storage. The
 * kernel caller supplies storage that outlives the klog ring entry.
 */

namespace duetos::core
{

enum class ServiceBootOutcome : u8
{
    Ready = 0,   // Running and serving
    Dormant = 1, // Running, healthy, intentionally not serving
    Pending = 2, // Starting, or Running without a readiness declaration yet
    Blocked = 3, // never started: a dependency failed, timed out NotReady, or was blocked
    Stopped = 4, // not started (pass did not reach it) or stop in progress
    Exited = 5,  // started, then exited
    Failed = 6,  // activation, spawn, or generation failure
};

inline constexpr u32 kServiceBootOutcomeCount = 7;

/// Why the activation pass did not start a service.  None for any service the
/// pass started (its outcome then comes from phase + readiness).
enum class ServiceBootBlockReason : u8
{
    None = 0,
    DependencyFailed = 1,
    DependencyBlocked = 2,
    DependencyTimeout = 3,
    ActivationFailed = 4,
    PassAborted = 5,
    TestOnly = 6, // a test service a release boot does not autostart (core/boot_optins.h)
};

struct ServiceBootReportRow
{
    const char* name; // borrowed; NUL-free bytes of `name_length`
    u32 name_length;
    ServiceTransitionPhase phase;
    ServiceReadinessState readiness;
    ServiceBootBlockReason block;
};

constexpr const char* ServiceBootOutcomeName(ServiceBootOutcome outcome)
{
    switch (outcome)
    {
    case ServiceBootOutcome::Ready:
        return "ready";
    case ServiceBootOutcome::Dormant:
        return "dormant";
    case ServiceBootOutcome::Pending:
        return "pending";
    case ServiceBootOutcome::Blocked:
        return "blocked";
    case ServiceBootOutcome::Stopped:
        return "stopped";
    case ServiceBootOutcome::Exited:
        return "exited";
    case ServiceBootOutcome::Failed:
        return "failed";
    }
    return "corrupt";
}

constexpr const char* ServiceBootBlockReasonName(ServiceBootBlockReason reason)
{
    switch (reason)
    {
    case ServiceBootBlockReason::None:
        return "none";
    case ServiceBootBlockReason::DependencyFailed:
        return "dependency-failed";
    case ServiceBootBlockReason::DependencyBlocked:
        return "dependency-blocked";
    case ServiceBootBlockReason::DependencyTimeout:
        return "dependency-timeout";
    case ServiceBootBlockReason::ActivationFailed:
        return "activation-failed";
    case ServiceBootBlockReason::PassAborted:
        return "pass-aborted";
    case ServiceBootBlockReason::TestOnly:
        return "test-build-only";
    }
    return "corrupt";
}

/// Outcome of a Running row by readiness.  Exhaustive over ServiceReadiness.
constexpr ServiceBootOutcome ServiceBootOutcomeForRunning(ServiceReadiness readiness)
{
    switch (readiness)
    {
    case ServiceReadiness::NotReady:
        return ServiceBootOutcome::Pending;
    case ServiceReadiness::Dormant:
        return ServiceBootOutcome::Dormant;
    case ServiceReadiness::Ready:
        return ServiceBootOutcome::Ready;
    }
    return ServiceBootOutcome::Failed;
}

/// Outcome of a row whose lifecycle phase is still Stopped, by what the boot
/// activation pass recorded.  Exhaustive over ServiceBootBlockReason.
constexpr ServiceBootOutcome ServiceBootOutcomeForStopped(ServiceBootBlockReason block)
{
    switch (block)
    {
    case ServiceBootBlockReason::None:
    case ServiceBootBlockReason::PassAborted:
    case ServiceBootBlockReason::TestOnly:
        return ServiceBootOutcome::Stopped;
    case ServiceBootBlockReason::DependencyFailed:
    case ServiceBootBlockReason::DependencyBlocked:
    case ServiceBootBlockReason::DependencyTimeout:
        return ServiceBootOutcome::Blocked;
    case ServiceBootBlockReason::ActivationFailed:
        return ServiceBootOutcome::Failed;
    }
    return ServiceBootOutcome::Failed;
}

/// Exhaustive over ServiceTransitionPhase.  The boot pass's block reason only
/// matters while the row never left Stopped; once the service runs (for
/// example an operator ACTIVATE after boot) its live phase and readiness win.
constexpr ServiceBootOutcome ServiceBootOutcomeFor(const ServiceBootReportRow& row)
{
    switch (row.phase)
    {
    case ServiceTransitionPhase::Stopped:
        return ServiceBootOutcomeForStopped(row.block);
    case ServiceTransitionPhase::Starting:
        return ServiceBootOutcome::Pending;
    case ServiceTransitionPhase::Running:
        return ServiceBootOutcomeForRunning(row.readiness.readiness);
    case ServiceTransitionPhase::Stopping:
        return ServiceBootOutcome::Stopped;
    case ServiceTransitionPhase::Exited:
        return ServiceBootOutcome::Exited;
    case ServiceTransitionPhase::Failed:
    case ServiceTransitionPhase::GenerationExhausted:
        return ServiceBootOutcome::Failed;
    }
    return ServiceBootOutcome::Failed;
}

/// Reason text for a row: the pass's block reason while the row is Stopped or
/// Failed by that pass, otherwise the readiness reason of the live row.
constexpr const char* ServiceBootReasonText(const ServiceBootReportRow& row)
{
    const bool pass_decided =
        row.phase == ServiceTransitionPhase::Stopped ||
        (row.phase == ServiceTransitionPhase::Failed && row.block == ServiceBootBlockReason::ActivationFailed);
    if (pass_decided && row.block != ServiceBootBlockReason::None)
        return ServiceBootBlockReasonName(row.block);
    return ServiceReadinessReasonName(row.readiness.reason);
}

/// Bounded appender over caller storage.  Truncates (and stays NUL
/// terminated) instead of overrunning; `overflow` records truncation.
struct ServiceBootLineWriter
{
    char* out;
    u32 capacity; // bytes including the NUL
    u32 length;
    bool overflow;

    constexpr void Put(char c)
    {
        if (out == nullptr || capacity == 0)
        {
            overflow = true;
            return;
        }
        if (length + 1 >= capacity)
        {
            overflow = true;
            return;
        }
        out[length++] = c;
        out[length] = '\0';
    }

    constexpr void PutBytes(const char* bytes, u32 count)
    {
        for (u32 index = 0; bytes != nullptr && index < count; ++index)
            Put(bytes[index]);
    }

    constexpr void PutText(const char* text)
    {
        for (u32 index = 0; text != nullptr && text[index] != '\0'; ++index)
            Put(text[index]);
    }

    constexpr void PutDecimal(u32 value)
    {
        char digits[10] = {};
        u32 count = 0;
        do
        {
            digits[count++] = static_cast<char>('0' + value % 10);
            value /= 10;
        } while (value != 0 && count < 10);
        while (count > 0)
            Put(digits[--count]);
    }
};

/// Format one service line. Returns the line length (0 when storage is
/// unusable).  `out` is always NUL terminated when capacity > 0.
constexpr u32 ServiceBootReportFormatLine(const ServiceBootReportRow& row, char* out, u32 capacity)
{
    ServiceBootLineWriter writer{out, capacity, 0, false};
    if (out != nullptr && capacity > 0)
        out[0] = '\0';
    writer.PutText("service=");
    writer.PutBytes(row.name, row.name_length);
    writer.PutText(" state=");
    writer.PutText(ServiceBootOutcomeName(ServiceBootOutcomeFor(row)));
    writer.PutText(" reason=");
    writer.PutText(ServiceBootReasonText(row));
    return writer.length;
}

struct ServiceBootReportTotals
{
    u32 services;
    u32 by_outcome[kServiceBootOutcomeCount];
};

constexpr void ServiceBootReportAccumulate(ServiceBootReportTotals* totals, const ServiceBootReportRow& row)
{
    if (totals == nullptr)
        return;
    ++totals->services;
    ++totals->by_outcome[static_cast<u32>(ServiceBootOutcomeFor(row))];
}

constexpr u32 ServiceBootReportFormatSummary(const ServiceBootReportTotals& totals, char* out, u32 capacity)
{
    ServiceBootLineWriter writer{out, capacity, 0, false};
    if (out != nullptr && capacity > 0)
        out[0] = '\0';
    writer.PutText("report services=");
    writer.PutDecimal(totals.services);
    for (u32 index = 0; index < kServiceBootOutcomeCount; ++index)
    {
        writer.Put(' ');
        writer.PutText(ServiceBootOutcomeName(static_cast<ServiceBootOutcome>(index)));
        writer.Put('=');
        writer.PutDecimal(totals.by_outcome[index]);
    }
    return writer.length;
}

} // namespace duetos::core
