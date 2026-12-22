// DP-23: dormant services. Covers the pure readiness state machine
// (core/service_readiness.h), the boot-report outcome mapping and line format
// (core/service_boot_report.h), the real lifecycle broker driving the boot
// services that park without ingress (serviced, execd) to Dormant (which
// satisfies dependents' start order but never admits clients), and the
// compatibility-launch clamp to the manifest row (core/service_compat_caps.h).

#include "crypto_host_shims.h"
#include "host_test_helper.h"
#include "core/service_boot_report.h"
#include "core/service_compat_caps.h"
#include "core/service_directory.h"
#include "core/service_lifecycle_broker.h"
#include "core/service_readiness.h"
#include "crypto/sha256.h"

#include <array>
#include <cstring>
#include <mutex>
#include <string>

namespace
{

std::mutex g_host_spinlock;

} // namespace

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    g_host_spinlock.lock();
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_host_spinlock.unlock();
}

} // namespace duetos::sync

namespace duetos::core
{

// The broker object also contains the lifecycle->directory joins. This binary
// exercises only the lifecycle half (MarkDormant needs no directory), so the
// directory leaves are inert and must never be reached.
ServiceDirectoryStatus ServiceDirectoryPublishRegistration(ServiceDirectory*, ServiceRegistrationReservation*,
                                                           ServiceInstanceToken)
{
    return ServiceDirectoryStatus::CorruptState;
}

ServiceDirectoryStatus ServiceDirectoryCommitJointReady(ServiceDirectory*, ServiceKey, ServiceInstanceToken,
                                                        ServiceReadinessState*)
{
    return ServiceDirectoryStatus::CorruptState;
}

} // namespace duetos::core

namespace
{

using namespace duetos::core;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---- Pure readiness state machine ------------------------------------

constexpr ServiceReadinessState State(ServiceReadiness readiness, ServiceReadinessReason reason)
{
    return ServiceReadinessState{readiness, reason};
}

void TestReadinessClassesAndCanonicalForm()
{
    EXPECT_TRUE(ServiceReadinessStateIsCanonical(kServiceReadinessInitial));
    EXPECT_TRUE(ServiceReadinessStateIsCanonical(kServiceReadinessServing));
    EXPECT_TRUE(
        ServiceReadinessStateIsCanonical(State(ServiceReadiness::Dormant, ServiceReadinessReason::IngressUnavailable)));
    // The reason decides the class; a mismatched pair is corrupt.
    EXPECT_FALSE(ServiceReadinessStateIsCanonical(State(ServiceReadiness::Ready, ServiceReadinessReason::NoDevice)));
    EXPECT_FALSE(ServiceReadinessStateIsCanonical(State(ServiceReadiness::Dormant, ServiceReadinessReason::Serving)));
    EXPECT_FALSE(ServiceReadinessStateIsCanonical(State(ServiceReadiness::NotReady, ServiceReadinessReason::OnDemand)));
    EXPECT_FALSE(
        ServiceReadinessStateIsCanonical(State(static_cast<ServiceReadiness>(3), ServiceReadinessReason::None)));
    EXPECT_FALSE(ServiceReadinessStateIsCanonical(
        State(ServiceReadiness::NotReady, static_cast<ServiceReadinessReason>(kServiceReadinessReasonLast + 1))));
    EXPECT_FALSE(ServiceReadinessReasonIsKnown(kServiceReadinessReasonLast + 1ULL));
    EXPECT_FALSE(ServiceReadinessReasonIsKnown(0x100000003ULL));

    for (u32 raw = 0; raw <= kServiceReadinessReasonLast; ++raw)
    {
        const auto reason = static_cast<ServiceReadinessReason>(raw);
        EXPECT_TRUE(ServiceReadinessStateIsCanonical(State(ServiceReadinessReasonClass(reason), reason)));
        EXPECT_TRUE(std::strcmp(ServiceReadinessReasonName(reason), "corrupt") != 0);
    }
    EXPECT_EQ(ServiceReadinessReasonClass(ServiceReadinessReason::IngressUnavailable), ServiceReadiness::Dormant);
    EXPECT_EQ(ServiceReadinessReasonClass(ServiceReadinessReason::NoDevice), ServiceReadiness::Dormant);
    EXPECT_EQ(ServiceReadinessReasonClass(ServiceReadinessReason::OnDemand), ServiceReadiness::Dormant);
    EXPECT_EQ(ServiceReadinessReasonClass(ServiceReadinessReason::OptionalDependencyUnmet), ServiceReadiness::Dormant);
    EXPECT_EQ(ServiceReadinessReasonClass(ServiceReadinessReason::Serving), ServiceReadiness::Ready);
}

void TestStartOrderVersusClientAdmission()
{
    // Start order: a dependency edge is satisfied by Dormant or Ready.
    EXPECT_TRUE(ServiceReadinessSatisfiesStartOrder(ServiceReadiness::Ready));
    EXPECT_TRUE(ServiceReadinessSatisfiesStartOrder(ServiceReadiness::Dormant));
    EXPECT_FALSE(ServiceReadinessSatisfiesStartOrder(ServiceReadiness::NotReady));
    // Clients: only Ready serves.
    EXPECT_TRUE(ServiceReadinessAdmitsClients(ServiceReadiness::Ready));
    EXPECT_FALSE(ServiceReadinessAdmitsClients(ServiceReadiness::Dormant));
    EXPECT_FALSE(ServiceReadinessAdmitsClients(ServiceReadiness::NotReady));
}

ServiceManifestDocumentV1 BootDocument(); // defined with the broker helpers below

// A compatibility-manager launch never runs with more caps than the manifest
// row grants, and refuses when the manifest cannot be read.
void TestCompatLaunchNeverWidensPastTheRow()
{
    const ServiceManifestDocumentV1 document = BootDocument();
    const ServiceManifestServiceV1& netd_row = document.services[2];
    const ServiceCompatLegacyProfile trusted{~0ULL << 1, 1024, 1ULL << 40};
    const duetos::loader::Hash256 netd_image = netd_row.executable_content_hash;
    const u32 objects = 4;
    const u32 pages = 2048;

    // Governed: every field within the row.
    const ServiceCompatManifestRow netd = ServiceCompatClassify(&document, nullptr, "netd");
    EXPECT_EQ(netd.lookup, ServiceCompatManifestLookup::Governed);
    EXPECT_TRUE(netd.row == &netd_row);
    const ServiceCompatLaunchPolicy clamped = ServiceCompatResolveLaunch(netd, trusted, netd_image, objects, pages);
    EXPECT_EQ(clamped.decision, ServiceCompatLaunchDecision::ManifestClamped);
    EXPECT_EQ(clamped.capability_bits & ~netd_row.requested_capability_ceiling, 0ULL);
    EXPECT_TRUE(clamped.capability_bits != trusted.capability_bits);
    EXPECT_TRUE(clamped.frame_budget_pages <= netd_row.requested_frame_budget_pages);
    EXPECT_TRUE(clamped.frame_budget_pages <= trusted.frame_budget_pages);
    EXPECT_TRUE(clamped.tick_budget <= netd_row.requested_tick_budget);
    EXPECT_EQ(clamped.tick_budget, netd_row.requested_tick_budget);
    EXPECT_EQ(clamped.section_objects, netd_row.requested_section_objects);
    EXPECT_EQ(clamped.section_pages, netd_row.requested_section_pages);

    // Never wider on any field, whatever the legacy profile.
    for (u32 shift = 0; shift < 64; ++shift)
    {
        ServiceManifestDocumentV1 varied = document;
        varied.services[2].requested_capability_ceiling = 1ULL << shift;
        varied.services[2].requested_frame_budget_pages = 1ULL << (shift % 20);
        varied.services[2].requested_tick_budget = 1ULL << (shift % 40);
        const ServiceCompatLegacyProfile legacy{trusted.capability_bits ^ (1ULL << (63 - shift)),
                                                1ULL << (19 - shift % 20), 1ULL << (39 - shift % 40)};
        const ServiceCompatLaunchPolicy policy = ServiceCompatResolveLaunch(
            ServiceCompatClassify(&varied, nullptr, "netd"), legacy, netd_image, objects, pages);
        EXPECT_EQ(policy.decision, ServiceCompatLaunchDecision::ManifestClamped);
        EXPECT_EQ(policy.capability_bits & ~varied.services[2].requested_capability_ceiling, 0ULL);
        EXPECT_TRUE(policy.frame_budget_pages <= varied.services[2].requested_frame_budget_pages);
        EXPECT_TRUE(policy.tick_budget <= varied.services[2].requested_tick_budget);
    }

    // Fail closed on anything the runtime itself would refuse.
    duetos::loader::Hash256 tampered = netd_image;
    tampered.bytes[0] ^= 1;
    EXPECT_EQ(ServiceCompatResolveLaunch(netd, trusted, tampered, objects, pages).refusal,
              ServiceCompatRefusal::ImageHashMismatch);
    ServiceManifestDocumentV1 trusted_profile = document;
    trusted_profile.services[2].resource_profile = ServiceManifestResourceProfile::Trusted;
    EXPECT_EQ(ServiceCompatResolveLaunch(ServiceCompatClassify(&trusted_profile, nullptr, "netd"), trusted, netd_image,
                                         objects, pages)
                  .refusal,
              ServiceCompatRefusal::UnsupportedResourceProfile);
    ServiceManifestDocumentV1 oversized = document;
    oversized.services[2].requested_section_pages = pages + 1;
    const ServiceCompatLaunchPolicy oversize_policy = ServiceCompatResolveLaunch(
        ServiceCompatClassify(&oversized, nullptr, "netd"), trusted, netd_image, objects, pages);
    EXPECT_EQ(oversize_policy.decision, ServiceCompatLaunchDecision::Refused);
    EXPECT_EQ(oversize_policy.refusal, ServiceCompatRefusal::InvalidSectionLimits);
    EXPECT_EQ(oversize_policy.capability_bits, 0ULL);

    // Legacy-only programs (no row) keep their profile; prefixes and
    // supersets of a manifest name are not that row.
    EXPECT_EQ(ServiceCompatClassify(&document, nullptr, "net").lookup, ServiceCompatManifestLookup::NotGoverned);
    EXPECT_EQ(ServiceCompatClassify(&document, nullptr, "netd_probe").lookup, ServiceCompatManifestLookup::NotGoverned);
    const ServiceCompatLaunchPolicy legacy =
        ServiceCompatResolveLaunch(ServiceCompatClassify(&document, nullptr, "usershell"), trusted, {}, objects, pages);
    EXPECT_EQ(legacy.decision, ServiceCompatLaunchDecision::LegacyProfile);
    EXPECT_EQ(legacy.capability_bits, trusted.capability_bits);
    EXPECT_EQ(legacy.frame_budget_pages, trusted.frame_budget_pages);

    // Runtime unbound: the image manifest decides membership.  A manifest
    // service is refused; a legacy-only program keeps its profile (with a WARN).
    const ServiceCompatLaunchPolicy unbound_netd = ServiceCompatResolveLaunch(
        ServiceCompatClassify(nullptr, &document, "netd"), trusted, netd_image, objects, pages);
    EXPECT_EQ(unbound_netd.decision, ServiceCompatLaunchDecision::Refused);
    EXPECT_EQ(unbound_netd.refusal, ServiceCompatRefusal::RuntimeUnbound);
    EXPECT_EQ(unbound_netd.capability_bits, 0ULL);
    const ServiceCompatLaunchPolicy unbound_shell =
        ServiceCompatResolveLaunch(ServiceCompatClassify(nullptr, &document, "usershell"), trusted, {}, objects, pages);
    EXPECT_EQ(unbound_shell.decision, ServiceCompatLaunchDecision::LegacyProfileRuntimeUnbound);
    EXPECT_EQ(unbound_shell.capability_bits, trusted.capability_bits);

    // Neither manifest readable, or a malformed row: refuse everything.
    EXPECT_EQ(
        ServiceCompatResolveLaunch(ServiceCompatClassify(nullptr, nullptr, "usershell"), trusted, {}, objects, pages)
            .refusal,
        ServiceCompatRefusal::ManifestUnavailable);
    ServiceManifestDocumentV1 corrupt = document;
    corrupt.services[0].name_length = static_cast<u8>(kServiceManifestServiceNameCapacity + 1);
    EXPECT_EQ(ServiceCompatClassify(&corrupt, nullptr, "netd").lookup, ServiceCompatManifestLookup::Unavailable);
    for (u32 refusal = 0; refusal <= static_cast<u32>(ServiceCompatRefusal::ImageHashMismatch); ++refusal)
        EXPECT_TRUE(std::strcmp(ServiceCompatRefusalName(static_cast<ServiceCompatRefusal>(refusal)), "corrupt") != 0);
}

void TestDeclarationEdges()
{
    const ServiceReadinessState awaiting =
        State(ServiceReadiness::NotReady, ServiceReadinessReason::AwaitingDeclaration);
    const ServiceReadinessState dormant = State(ServiceReadiness::Dormant, ServiceReadinessReason::IngressUnavailable);

    EXPECT_EQ(ServiceReadinessDeclarePreview(awaiting, ServiceReadinessReason::IngressUnavailable),
              ServiceReadinessDeclareResult::Applied);
    EXPECT_EQ(ServiceReadinessDeclarePreview(awaiting, ServiceReadinessReason::Serving),
              ServiceReadinessDeclareResult::Applied);
    EXPECT_EQ(ServiceReadinessDeclarePreview(dormant, ServiceReadinessReason::Serving),
              ServiceReadinessDeclareResult::Applied);
    EXPECT_EQ(ServiceReadinessDeclarePreview(dormant, ServiceReadinessReason::IngressUnavailable),
              ServiceReadinessDeclareResult::Replayed);
    EXPECT_EQ(ServiceReadinessDeclarePreview(dormant, ServiceReadinessReason::NoDevice),
              ServiceReadinessDeclareResult::Applied);
    EXPECT_EQ(ServiceReadinessDeclarePreview(kServiceReadinessServing, ServiceReadinessReason::Serving),
              ServiceReadinessDeclareResult::Replayed);
    // Ready -> Dormant is refused; NotReady reasons are kernel-owned.
    EXPECT_EQ(ServiceReadinessDeclarePreview(kServiceReadinessServing, ServiceReadinessReason::OnDemand),
              ServiceReadinessDeclareResult::Rejected);
    EXPECT_EQ(ServiceReadinessDeclarePreview(dormant, ServiceReadinessReason::InstanceEnded),
              ServiceReadinessDeclareResult::Rejected);
    EXPECT_EQ(ServiceReadinessDeclarePreview(awaiting, ServiceReadinessReason::None),
              ServiceReadinessDeclareResult::Rejected);
    EXPECT_EQ(ServiceReadinessDeclarePreview(State(ServiceReadiness::Ready, ServiceReadinessReason::NoDevice),
                                             ServiceReadinessReason::Serving),
              ServiceReadinessDeclareResult::Rejected);
}

// ---- Boot report ------------------------------------------------------

ServiceBootReportRow Row(const char* name, ServiceTransitionPhase phase, ServiceReadinessState readiness,
                         ServiceBootBlockReason block)
{
    return ServiceBootReportRow{name, static_cast<u32>(std::strlen(name)), phase, readiness, block};
}

std::string Line(const ServiceBootReportRow& row)
{
    char buffer[160] = {};
    const u32 length = ServiceBootReportFormatLine(row, buffer, sizeof(buffer));
    EXPECT_EQ(length, static_cast<u32>(std::strlen(buffer)));
    return std::string(buffer);
}

void TestBootReportOutcomesAndLineFormat()
{
    const ServiceReadinessState dormant = State(ServiceReadiness::Dormant, ServiceReadinessReason::IngressUnavailable);
    const ServiceReadinessState awaiting =
        State(ServiceReadiness::NotReady, ServiceReadinessReason::AwaitingDeclaration);
    const ServiceReadinessState ended = State(ServiceReadiness::NotReady, ServiceReadinessReason::InstanceEnded);

    const ServiceBootReportRow rows[] = {
        Row("serviced", ServiceTransitionPhase::Running, dormant, ServiceBootBlockReason::None),
        Row("netd", ServiceTransitionPhase::Running, kServiceReadinessServing, ServiceBootBlockReason::None),
        Row("displayd", ServiceTransitionPhase::Stopped, kServiceReadinessInitial,
            ServiceBootBlockReason::DependencyFailed),
        Row("pendingd", ServiceTransitionPhase::Running, awaiting, ServiceBootBlockReason::None),
        Row("registryd", ServiceTransitionPhase::Exited, ended, ServiceBootBlockReason::None),
        Row("brokend", ServiceTransitionPhase::Failed, kServiceReadinessInitial,
            ServiceBootBlockReason::ActivationFailed),
        Row("idled", ServiceTransitionPhase::Stopped, kServiceReadinessInitial, ServiceBootBlockReason::None),
    };
    const char* const expected[] = {
        "service=serviced state=dormant reason=ingress-unavailable",
        "service=netd state=ready reason=serving",
        "service=displayd state=blocked reason=dependency-failed",
        "service=pendingd state=pending reason=awaiting-declaration",
        "service=registryd state=exited reason=instance-ended",
        "service=brokend state=failed reason=activation-failed",
        "service=idled state=stopped reason=none",
    };
    ServiceBootReportTotals totals{};
    for (u32 index = 0; index < sizeof(rows) / sizeof(rows[0]); ++index)
    {
        EXPECT_EQ(Line(rows[index]), std::string(expected[index]));
        ServiceBootReportAccumulate(&totals, rows[index]);
    }
    char summary[160] = {};
    ServiceBootReportFormatSummary(totals, summary, sizeof(summary));
    EXPECT_EQ(std::string(summary),
              std::string("report services=7 ready=1 dormant=1 pending=1 blocked=1 stopped=1 exited=1 failed=1"));

    // A dormant service is never counted as ready, and a blocked one never as failed.
    EXPECT_EQ(ServiceBootOutcomeFor(rows[0]), ServiceBootOutcome::Dormant);
    EXPECT_EQ(ServiceBootOutcomeFor(rows[2]), ServiceBootOutcome::Blocked);

    // A service an operator started after boot reports its live state, not
    // the stale boot-pass block.
    const ServiceBootReportRow restarted = Row("displayd", ServiceTransitionPhase::Running, kServiceReadinessServing,
                                               ServiceBootBlockReason::DependencyFailed);
    EXPECT_EQ(Line(restarted), std::string("service=displayd state=ready reason=serving"));

    // A release boot leaves a test service alone: stopped by the pass with
    // its reason, neither failed nor blocked.
    const ServiceBootReportRow skipped =
        Row("netd", ServiceTransitionPhase::Stopped, kServiceReadinessInitial, ServiceBootBlockReason::TestOnly);
    EXPECT_EQ(Line(skipped), std::string("service=netd state=stopped reason=test-build-only"));

    // Bounded: truncates, stays NUL terminated, never overruns.
    char tiny[12];
    std::memset(tiny, 'X', sizeof(tiny));
    const u32 written = ServiceBootReportFormatLine(rows[0], tiny, 8);
    EXPECT_EQ(written, 7U);
    EXPECT_EQ(tiny[7], '\0');
    EXPECT_EQ(tiny[8], 'X');
    EXPECT_EQ(ServiceBootReportFormatLine(rows[0], nullptr, 0), 0U);
}

// ---- Real broker: the boot services that park without ingress ----------

duetos::loader::Hash256 Hash(u8 seed)
{
    duetos::loader::Hash256 hash{};
    for (u32 index = 0; index < static_cast<u32>(sizeof(hash.bytes)); ++index)
        hash.bytes[index] = static_cast<u8>(seed + index);
    return hash;
}

void SetText(u8* destination, u32 capacity, u8* length_out, const char* text)
{
    const u32 length = static_cast<u32>(std::strlen(text));
    EXPECT_TRUE(length <= capacity);
    for (u32 index = 0; index < capacity; ++index)
        destination[index] = index < length ? static_cast<u8>(text[index]) : 0;
    *length_out = static_cast<u8>(length);
}

ServiceManifestServiceV1 Service(u64 identity, u32 transfer_ref, const char* name, const char* path, u8 seed)
{
    ServiceManifestServiceV1 service{};
    service.service_identity = identity;
    service.executable_transfer_ref = transfer_ref;
    service.immutable_policy_selector = 1;
    service.executable_content_hash = Hash(seed);
    service.requested_capability_ceiling = 1ULL << 2;
    service.requested_frame_budget_pages = 128;
    service.requested_tick_budget = 10000;
    service.requested_section_objects = 2;
    service.requested_section_pages = 64;
    service.kind = ServiceManifestKind::Native;
    service.restart_policy = ServiceManifestRestartPolicy::Always;
    service.autostart = 1;
    service.resource_profile = ServiceManifestResourceProfile::AuthenticatedService;
    SetText(service.name, kServiceManifestServiceNameCapacity, &service.name_length, name);
    SetText(service.executable_path, kServiceManifestExecutablePathCapacity, &service.executable_path_length, path);
    return service;
}

// Same identities and dependency edges as config/services.toml for the rows
// this test drives: serviced <- execd <- netd.
ServiceManifestDocumentV1 BootDocument()
{
    ServiceManifestDocumentV1 document{};
    document.manifest_identity = 0x445545544d414e31ULL;
    document.signer_identity = 0x445545544255494cULL;
    document.profile_identity = 0x4455455453564331ULL;
    document.service_count = 3;
    document.dependency_count = 2;
    document.services[0] = Service(0x100, 1, "serviced", "/system/serviced", 0x10);
    document.services[1] = Service(0x200, 2, "execd", "/system/execd", 0x30);
    document.services[2] = Service(0x500, 5, "netd", "/system/netd", 0x50);
    document.services[1].dependency_first = 0;
    document.services[1].dependency_count = 1;
    document.services[2].dependency_first = 1;
    document.services[2].dependency_count = 1;
    document.dependencies[0] = ServiceManifestDependencyV1{0x200, 0x100};
    document.dependencies[1] = ServiceManifestDependencyV1{0x500, 0x200};
    return document;
}

ServiceManifestAuthoritySnapshotV1 Authority(const ServiceManifestDocumentV1& document, const u8* bytes, u32 byte_count)
{
    ServiceManifestAuthoritySnapshotV1 authority{};
    authority.authority_identity = 0x4455455441555448ULL;
    authority.manifest_identity = document.manifest_identity;
    authority.signer_identity = document.signer_identity;
    authority.profile_identity = document.profile_identity;
    duetos::crypto::Sha256Hash(bytes, byte_count, authority.sealed_object_hash.bytes);
    authority.sealed_object_extent = byte_count;
    authority.allowed_capabilities = kServiceManifestCapabilityMaskV1;
    authority.allowed_immutable_policies = 1ULL << 1;
    authority.maximum_frame_budget_pages = kServiceManifestFrameBudgetMaximum;
    authority.maximum_tick_budget = kServiceManifestTickBudgetMaximum;
    authority.allowed_service_kinds = kServiceManifestKnownKindMask;
    authority.allowed_resource_profiles = kServiceManifestKnownResourceProfileMask;
    authority.maximum_section_objects = kServiceManifestSectionObjectMaximum;
    authority.maximum_section_pages = kServiceManifestSectionPageMaximum;
    authority.maximum_services = static_cast<u16>(kServiceManifestMaximumServices);
    authority.maximum_dependencies = static_cast<u16>(kServiceManifestMaximumDependencies);
    authority.flags = kServiceManifestAuthoritySealed;
    return authority;
}

ServiceLifecycleInstanceToken StartAndPublish(ServiceLifecycleBroker& broker, u64 identity, u64 pid, u64 now_ns)
{
    const ServiceLifecycleStartResult start = ServiceLifecycleBrokerReserveStart(&broker, identity, 0, now_ns);
    EXPECT_EQ(start.status, ServiceLifecycleStatus::Ok);
    const ServiceInstanceKey process{0x8000000000000000ULL | pid, pid};
    const ServiceLifecyclePublicationResult published =
        ServiceLifecycleBrokerCommitPublication(&broker, start.ticket, process, now_ns + 1);
    EXPECT_EQ(published.status, ServiceLifecycleStatus::Ok);
    return published.instance;
}

ServiceLifecycleSnapshot Inspect(ServiceLifecycleBroker& broker, u64 identity)
{
    const ServiceLifecycleInspectResult inspected = ServiceLifecycleBrokerInspect(&broker, identity);
    EXPECT_EQ(inspected.status, ServiceLifecycleStatus::Ok);
    return inspected.snapshot;
}

void TestDormantSatisfiesStartOrderButIsNotServing()
{
    const ServiceManifestDocumentV1 document = BootDocument();
    std::array<u8, kServiceManifestMaximumBytes> bytes{};
    const ServiceManifestEncodeResult encoded = ServiceManifestEncodeV1(bytes.data(), bytes.size(), document);
    EXPECT_EQ(encoded.error, ServiceManifestError::Ok);
    const ServiceManifestAuthoritySnapshotV1 authority = Authority(document, bytes.data(), encoded.bytes_written);
    ServiceManifestPlanV1 plan{};
    EXPECT_EQ(ServiceManifestValidateV1(bytes.data(), encoded.bytes_written, &authority, &plan),
              ServiceManifestError::Ok);
    static ServiceLifecycleBroker broker;
    ServiceLifecycleBrokerEpoch epoch = ServiceLifecycleBrokerMintEpoch();
    EXPECT_EQ(ServiceLifecycleBrokerInitialize(&broker, &plan, &authority, &epoch), ServiceLifecycleStatus::Ok);

    EXPECT_TRUE(Inspect(broker, 0x100).readiness == kServiceReadinessInitial);

    // serviced: published, then declares Dormant because its ingress is absent.
    const ServiceLifecycleInstanceToken serviced = StartAndPublish(broker, 0x100, 1001, 10);
    EXPECT_EQ(Inspect(broker, 0x100).readiness.reason, ServiceReadinessReason::AwaitingDeclaration);
    EXPECT_EQ(ServiceLifecycleBrokerMarkDormant(&broker, serviced, ServiceReadinessReason::IngressUnavailable, 12),
              ServiceLifecycleStatus::Ok);
    ServiceLifecycleSnapshot row = Inspect(broker, 0x100);
    EXPECT_EQ(row.phase, ServiceTransitionPhase::Running);
    EXPECT_EQ(row.readiness.readiness, ServiceReadiness::Dormant);
    EXPECT_EQ(row.readiness.reason, ServiceReadinessReason::IngressUnavailable);

    // Dormant is not serving: it never counts as ready for clients.
    EXPECT_FALSE(ServiceReadinessAdmitsClients(row.readiness.readiness));

    // A dependency that has not declared yet (NotReady) holds start order:
    // execd must not start behind a published-but-undeclared serviced.
    static ServiceLifecycleBroker gated;
    ServiceLifecycleBrokerEpoch gated_epoch = ServiceLifecycleBrokerMintEpoch();
    EXPECT_EQ(ServiceLifecycleBrokerInitialize(&gated, &plan, &authority, &gated_epoch), ServiceLifecycleStatus::Ok);
    (void)StartAndPublish(gated, 0x100, 2001, 10);
    EXPECT_EQ(ServiceLifecycleBrokerReserveStartWithDependencies(&gated, 0x200, 0, 20).status,
              ServiceLifecycleStatus::DependencyNotReady);

    // Start order: execd starts behind a Dormant serviced, through the
    // dependency-gated reservation the boot pass uses.
    const ServiceLifecycleStartResult execd_start =
        ServiceLifecycleBrokerReserveStartWithDependencies(&broker, 0x200, 0, 20);
    EXPECT_EQ(execd_start.status, ServiceLifecycleStatus::Ok);
    const ServiceLifecyclePublicationResult execd_published = ServiceLifecycleBrokerCommitPublication(
        &broker, execd_start.ticket, ServiceInstanceKey{0x8000000000000000ULL | 1002, 1002}, 21);
    EXPECT_EQ(execd_published.status, ServiceLifecycleStatus::Ok);
    const ServiceLifecycleInstanceToken execd = execd_published.instance;

    // While execd is still NotReady, netd waits; once execd parks Dormant,
    // netd's start order is satisfied too.
    EXPECT_EQ(ServiceLifecycleBrokerReserveStartWithDependencies(&broker, 0x500, 0, 30).status,
              ServiceLifecycleStatus::DependencyNotReady);
    EXPECT_EQ(ServiceLifecycleBrokerMarkDormant(&broker, execd, ServiceReadinessReason::IngressUnavailable, 22),
              ServiceLifecycleStatus::Ok);
    const ServiceLifecycleStartResult netd_start =
        ServiceLifecycleBrokerReserveStartWithDependencies(&broker, 0x500, 0, 40);
    EXPECT_EQ(netd_start.status, ServiceLifecycleStatus::Ok);
    const ServiceLifecyclePublicationResult netd_published = ServiceLifecycleBrokerCommitPublication(
        &broker, netd_start.ticket, ServiceInstanceKey{0x8000000000000000ULL | 1005, 1005}, 41);
    EXPECT_EQ(netd_published.status, ServiceLifecycleStatus::Ok);

    // Declarations outside the Dormant class never reach the row.
    EXPECT_EQ(ServiceLifecycleBrokerMarkDormant(&broker, execd, ServiceReadinessReason::Serving, 42),
              ServiceLifecycleStatus::ReadinessRejected);
    EXPECT_EQ(ServiceLifecycleBrokerMarkDormant(&broker, execd, static_cast<ServiceReadinessReason>(0xEE), 42),
              ServiceLifecycleStatus::ReadinessRejected);
    EXPECT_EQ(Inspect(broker, 0x200).readiness.reason, ServiceReadinessReason::IngressUnavailable);

    // The boot report built from these live rows shows them separately.
    char line[160] = {};
    const ServiceBootReportRow serviced_row{"serviced", 8, row.phase, row.readiness, ServiceBootBlockReason::None};
    ServiceBootReportFormatLine(serviced_row, line, sizeof(line));
    EXPECT_EQ(std::string(line), std::string("service=serviced state=dormant reason=ingress-unavailable"));
    const ServiceLifecycleSnapshot netd = Inspect(broker, 0x500);
    const ServiceBootReportRow netd_row{"netd", 4, netd.phase, netd.readiness, ServiceBootBlockReason::None};
    ServiceBootReportFormatLine(netd_row, line, sizeof(line));
    EXPECT_EQ(std::string(line), std::string("service=netd state=pending reason=awaiting-declaration"));

    // Exit retires readiness with a reason, and a dead instance cannot declare.
    EXPECT_EQ(ServiceLifecycleBrokerObserveExit(&broker, serviced, 50, false), ServiceLifecycleStatus::Ok);
    row = Inspect(broker, 0x100);
    EXPECT_EQ(row.readiness.readiness, ServiceReadiness::NotReady);
    EXPECT_EQ(row.readiness.reason, ServiceReadinessReason::InstanceEnded);
    EXPECT_EQ(ServiceLifecycleBrokerMarkDormant(&broker, serviced, ServiceReadinessReason::OnDemand, 60),
              ServiceLifecycleStatus::TransitionRejected);

    // Corrupt readiness bytes fail closed on the next broker operation.
    broker.rows[1].readiness = State(ServiceReadiness::Ready, ServiceReadinessReason::NoDevice);
    EXPECT_EQ(ServiceLifecycleBrokerInspect(&broker, 0x200).status, ServiceLifecycleStatus::CorruptState);
    broker.rows[1].readiness = State(ServiceReadiness::Dormant, ServiceReadinessReason::IngressUnavailable);
    EXPECT_EQ(ServiceLifecycleBrokerInspect(&broker, 0x200).status, ServiceLifecycleStatus::Ok);
}

} // namespace

int main()
{
    TestReadinessClassesAndCanonicalForm();
    TestStartOrderVersusClientAdmission();
    TestCompatLaunchNeverWidensPastTheRow();
    TestDeclarationEdges();
    TestBootReportOutcomesAndLineFormat();
    TestDormantSatisfiesStartOrderButIsNotServing();
    return duetos_host_test::finish_main("test_dp23_service_readiness");
}
