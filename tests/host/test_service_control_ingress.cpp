#include "syscall/service_control_ingress.h"

#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <latch>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

using namespace duetos;
using namespace duetos::core;

namespace
{

[[noreturn]] void Fail(const char* expression, int line)
{
    std::fprintf(stderr, "FAIL line %d: %s\n", line, expression);
    std::exit(1);
}

#define EXPECT_TRUE(expr)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(expr))                                                                                                   \
            Fail(#expr, __LINE__);                                                                                     \
    } while (0)
#define EXPECT_EQ(lhs, rhs) EXPECT_TRUE((lhs) == (rhs))

alignas(ServiceRuntimeV1) unsigned char g_runtime_storage[sizeof(ServiceRuntimeV1)]{};
alignas(ServiceDirectory) unsigned char g_directory_storage[sizeof(ServiceDirectory)]{};
ServiceBootstrapStageRuntimeV1 g_stage{};

ServiceRuntimeV1* Runtime()
{
    return reinterpret_cast<ServiceRuntimeV1*>(g_runtime_storage);
}

// The broker is a member of the runtime, as in the kernel.
ServiceLifecycleBroker* Broker()
{
    return &Runtime()->lifecycle;
}

ServiceDirectory* Directory()
{
    return reinterpret_cast<ServiceDirectory*>(g_directory_storage);
}

struct Model
{
    static constexpr u32 kRows = 3;
    u64 broker_epoch = 0xA11CE;
    ServiceLifecycleSnapshot rows[kRows]{};
    u32 bind_calls = 0; // each real bind re-hashes every boot service, twice
    u32 mark_ready_calls = 0;
    u32 mark_dormant_calls = 0;
    u32 directory_lookup_calls = 0;
    u32 directory_release_calls = 0;
    u32 activate_calls = 0;
    u32 stop_calls = 0;
    u32 restage_calls = 0;
    u32 dequeue_calls = 0;
    u32 ack_calls = 0;
    bool callback_saw_unlocked_ingress = false;
    bool emit_corrupt_event = false;
    ServiceControlIngressState* ingress = nullptr;
    ServiceControlPlatformTargetV1 last_target{};
    ProcessKey last_supervisor{};
} g_model;

// Serialises the fake broker / directory / platform callbacks: the
// racing-thread tests call Execute from several threads and the callbacks
// touch g_model. The code under test never takes it, so it cannot mask an
// ingress lock bug. g_model stays a plain struct (ResetModel copies it).
std::mutex g_model_lock;

void ResetModel()
{
    g_model = {};
    g_model.broker_epoch = 0xA11CE;
    g_model.rows[0] = ServiceLifecycleSnapshot{
        0x100,
        ServiceTransitionPhase::Running,
        3,
        ServiceInstanceKey{0x10001, 101},
        0,
        10,
        1,
        0,
        0,
        0,
        ServiceLifecycleBuilderState::None,
        kServiceReadinessInitial,
    };
    g_model.rows[1] = ServiceLifecycleSnapshot{
        0x200,
        ServiceTransitionPhase::Stopped,
        0,
        kInvalidServiceInstanceKey,
        1,
        20,
        0,
        0,
        0,
        0,
        ServiceLifecycleBuilderState::None,
        kServiceReadinessInitial,
    };
    g_model.rows[2] = ServiceLifecycleSnapshot{
        0x300,
        ServiceTransitionPhase::Failed,
        4,
        kInvalidServiceInstanceKey,
        2,
        30,
        1,
        0,
        1,
        1,
        ServiceLifecycleBuilderState::None,
        kServiceReadinessInitial,
    };

    g_stage.package.manifest_plan.document.service_count = Model::kRows;
    static constexpr const char* kNames[Model::kRows] = {"serviced", "execd", "displayd"};
    for (u32 index = 0; index < Model::kRows; ++index)
    {
        auto& service = g_stage.package.manifest_plan.document.services[index];
        service = {};
        service.service_identity = g_model.rows[index].service_identity;
        service.name_length = static_cast<u8>(std::strlen(kNames[index]));
        std::memcpy(service.name, kNames[index], service.name_length);
    }
}

duet_service_control_request_v1 Request(u16 operation)
{
    duet_service_control_request_v1 request{};
    request.struct_size = sizeof(request);
    request.version = DUET_SERVICE_CONTROL_ABI_VERSION;
    request.operation = operation;
    return request;
}

ServiceControlIngressCaller Caller(ProcessKey process, bool supervisor)
{
    CapSet capabilities = CapSetEmpty();
    if (supervisor)
        CapSetAdd(capabilities, kCapServiceControl);
    return ServiceControlIngressCaller{process, capabilities, Runtime()};
}

void BindRequestToRow(duet_service_control_request_v1* request, u32 index, ProcessKey process)
{
    request->broker_epoch = g_model.broker_epoch;
    request->service_identity = g_model.rows[index].service_identity;
    request->transition_generation = g_model.rows[index].transition_generation;
    request->process_identity = process.identity;
    request->pid = process.pid;
}

ServiceControlIngressPlatformV1 Platform();

} // namespace

namespace duetos::core
{

ServiceRuntimeStatusV1 ServiceRuntimeBindActivationAuthorityV1(ServiceRuntimeV1* runtime,
                                                               ServiceRuntimeActivationAuthorityV1* authority_out)
{
    if (runtime != Runtime() || authority_out == nullptr)
        return ServiceRuntimeStatusV1::NullArgument;
    {
        std::lock_guard<std::mutex> model_guard(g_model_lock);
        ++g_model.bind_calls;
    }
    *authority_out = {};
    authority_out->stage = &g_stage;
    authority_out->lifecycle = Broker();
    authority_out->directory = Directory();
    authority_out->manifest_identity = 0xD00D;
    authority_out->manifest_authority_identity = 0xA07;
    authority_out->stage_registry_identity = 0x5157;
    return ServiceRuntimeStatusV1::Ok;
}

ServiceLifecycleBrokerInspectResult ServiceLifecycleBrokerDescribe(ServiceLifecycleBroker* broker)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    if (broker != Broker())
        return {ServiceLifecycleStatus::NullArgument, {}};
    ServiceLifecycleBrokerSnapshot snapshot{};
    snapshot.state = ServiceLifecycleBrokerState::Open;
    snapshot.service_count = Model::kRows;
    snapshot.broker_epoch = g_model.broker_epoch;
    return {ServiceLifecycleStatus::Ok, snapshot};
}

ServiceLifecycleInspectResult ServiceLifecycleBrokerInspectAt(ServiceLifecycleBroker* broker, u32 index)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    if (broker != Broker())
        return {ServiceLifecycleStatus::NullArgument, {}};
    if (index >= Model::kRows)
        return {ServiceLifecycleStatus::NotFound, {}};
    return {ServiceLifecycleStatus::Ok, g_model.rows[index]};
}

bool ServiceDirectoryNameIsCanonical(const ServiceDirectoryName& name)
{
    return name.length != 0 && name.length <= kServiceDirectoryNameCapacity;
}

ServiceDirectoryLookupResult ServiceDirectoryLookup(ServiceDirectory* directory, const ServiceDirectoryName* name)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.directory_lookup_calls;
    if (directory != Directory() || name == nullptr || !ServiceDirectoryNameIsCanonical(*name))
        return {ServiceDirectoryStatus::InvalidArgument, kInvalidServiceDirectoryOperationPin};
    return {ServiceDirectoryStatus::Ok, ServiceDirectoryOperationPin{ServiceKey{0, 9}, 0, 1}};
}

ServiceDirectoryStatus ServiceDirectoryReleaseOperation(ServiceDirectory* directory, ServiceDirectoryOperationPin* pin)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.directory_release_calls;
    if (directory != Directory() || pin == nullptr || !ServiceDirectoryOperationPinIsValid(*pin))
        return ServiceDirectoryStatus::InvalidArgument;
    *pin = kInvalidServiceDirectoryOperationPin;
    return ServiceDirectoryStatus::Ok;
}

ServiceLifecycleDirectoryReadyResult ServiceLifecycleBrokerMarkReady(ServiceLifecycleBroker* broker,
                                                                     ServiceLifecycleInstanceToken instance,
                                                                     ServiceDirectory* directory, ServiceKey service)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.mark_ready_calls;
    if (broker != Broker() || directory != Directory() || !ServiceKeyIsValid(service) ||
        instance.start.broker_epoch != g_model.broker_epoch ||
        instance.start.transition.service_identity != g_model.rows[0].service_identity ||
        instance.start.transition.generation != g_model.rows[0].transition_generation ||
        instance.process != g_model.rows[0].instance)
    {
        return {ServiceLifecycleStatus::StaleGeneration, ServiceDirectoryStatus::StaleKey};
    }
    g_model.rows[0].readiness = kServiceReadinessServing;
    return {ServiceLifecycleStatus::Ok, ServiceDirectoryStatus::Ok};
}

// Mirrors the broker contract through the real pure readiness state machine:
// exact current instance, Dormant-class reason, and no Ready -> Dormant edge.
ServiceLifecycleStatus ServiceLifecycleBrokerMarkDormant(ServiceLifecycleBroker* broker,
                                                         ServiceLifecycleInstanceToken instance,
                                                         ServiceReadinessReason reason, u64 /*now_ns*/)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.mark_dormant_calls;
    if (broker != Broker() || instance.start.broker_epoch != g_model.broker_epoch ||
        instance.start.transition.service_identity != g_model.rows[0].service_identity ||
        instance.start.transition.generation != g_model.rows[0].transition_generation ||
        instance.process != g_model.rows[0].instance)
    {
        return ServiceLifecycleStatus::StaleGeneration;
    }
    if (ServiceReadinessReasonClass(reason) != ServiceReadiness::Dormant)
        return ServiceLifecycleStatus::ReadinessRejected;
    switch (ServiceReadinessDeclarePreview(g_model.rows[0].readiness, reason))
    {
    case ServiceReadinessDeclareResult::Rejected:
        return ServiceLifecycleStatus::ReadinessRejected;
    case ServiceReadinessDeclareResult::Replayed:
        return ServiceLifecycleStatus::Ok;
    case ServiceReadinessDeclareResult::Applied:
        g_model.rows[0].readiness = ServiceReadinessState{ServiceReadiness::Dormant, reason};
        return ServiceLifecycleStatus::Ok;
    }
    return ServiceLifecycleStatus::CorruptState;
}

} // namespace duetos::core

namespace duetos::time
{
// The ingress stamps MARK_DORMANT with the monotonic clock; any nonzero
// value satisfies the modelled broker.
u64 MonotonicNs()
{
    return 1'000'000ULL;
}
} // namespace duetos::time

namespace
{

ServiceControlPlatformStatusV1 Activate(void*, const ServiceRuntimeActivationAuthorityV1* authority,
                                        ProcessKey supervisor, ServiceControlPlatformTargetV1 target)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.activate_calls;
    g_model.last_target = target;
    g_model.last_supervisor = supervisor;
    if (authority == nullptr || authority->lifecycle != Broker())
        return ServiceControlPlatformStatusV1::CorruptState;
    if (g_model.ingress != nullptr && g_model.ingress->lock.try_lock())
    {
        g_model.callback_saw_unlocked_ingress = true;
        g_model.ingress->lock.unlock();
    }
    g_model.rows[1].phase = ServiceTransitionPhase::Starting;
    g_model.rows[1].transition_generation = 1;
    return ServiceControlPlatformStatusV1::Ok;
}

ServiceControlPlatformStatusV1 Stop(void*, const ServiceRuntimeActivationAuthorityV1*, ProcessKey supervisor,
                                    ServiceControlPlatformTargetV1 target)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.stop_calls;
    g_model.last_target = target;
    g_model.last_supervisor = supervisor;
    g_model.rows[0].phase = ServiceTransitionPhase::Stopping;
    return ServiceControlPlatformStatusV1::Ok;
}

ServiceControlPlatformStatusV1 Restage(void*, const ServiceRuntimeActivationAuthorityV1*, ProcessKey supervisor,
                                       ServiceControlPlatformTargetV1 target)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.restage_calls;
    g_model.last_target = target;
    g_model.last_supervisor = supervisor;
    return g_model.restage_calls == 1 ? ServiceControlPlatformStatusV1::Busy : ServiceControlPlatformStatusV1::Ok;
}

ServiceControlPlatformStatusV1 ExitDequeue(void*, const ServiceRuntimeActivationAuthorityV1*, ProcessKey,
                                           ServiceControlPlatformExitEventV1* event_out)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.dequeue_calls;
    if (g_model.dequeue_calls == 1)
        return ServiceControlPlatformStatusV1::WouldBlock;
    *event_out = {};
    event_out->instance = ServiceLifecycleInstanceToken{
        ServiceLifecycleStartTicket{g_model.broker_epoch, ServiceStartTicket{0x300, 4}},
        ServiceInstanceKey{0x30003, 303},
    };
    event_out->event_sequence = 0xEE01;
    event_out->acknowledgement_token = 0xAC01;
    event_out->exit_status = -7;
    event_out->failed = true;
    if (g_model.emit_corrupt_event)
        event_out->reserved[2] = 1;
    return ServiceControlPlatformStatusV1::Ok;
}

ServiceControlPlatformStatusV1 ExitAck(void*, const ServiceRuntimeActivationAuthorityV1*, ProcessKey supervisor,
                                       ServiceControlPlatformTargetV1 target, u64 token)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.ack_calls;
    g_model.last_target = target;
    g_model.last_supervisor = supervisor;
    if (token != 0xAC01)
        return ServiceControlPlatformStatusV1::Stale;
    if (g_model.ack_calls == 1)
        return ServiceControlPlatformStatusV1::Busy;
    if (g_model.ack_calls == 2)
        return ServiceControlPlatformStatusV1::Ok;
    return ServiceControlPlatformStatusV1::ReplayRejected;
}

ServiceControlIngressPlatformV1 Platform()
{
    ServiceControlIngressPlatformV1 platform{};
    platform.struct_size = sizeof(platform);
    platform.version = kServiceControlPlatformVersion1;
    platform.activate = Activate;
    platform.stop = Stop;
    platform.restage = Restage;
    platform.exit_dequeue = ExitDequeue;
    platform.exit_ack = ExitAck;
    return platform;
}

duet_service_control_result_v1 ExpectStructured(ServiceControlIngressState& state,
                                                const ServiceControlIngressCaller& caller,
                                                const duet_service_control_request_v1& request, i32 expected)
{
    duet_service_control_result_v1 result{};
    EXPECT_EQ(ServiceControlIngressExecute(&state, &caller, &request, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.struct_size, sizeof(result));
    EXPECT_EQ(result.version, DUET_SERVICE_CONTROL_ABI_VERSION);
    EXPECT_EQ(result.operation, request.operation);
    EXPECT_EQ(result.status, expected);
    // `ready` is the serving bit and must agree with the readiness mirror.
    EXPECT_EQ(result.ready != 0, result.readiness == DUET_SERVICE_CONTROL_READINESS_READY);
    EXPECT_EQ(result.reserved[0], 0ULL);
    EXPECT_EQ(result.reserved[1], 0ULL);
    return result;
}

void TestValidationAndAuthorization()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::AlreadyInitialized);

    const ServiceControlIngressCaller self = Caller(ProcessKey{0x10001, 101}, false);
    const ServiceControlIngressCaller outsider = Caller(ProcessKey{0x99999, 999}, false);
    const ServiceControlIngressCaller supervisor = Caller(ProcessKey{0x51000, 51}, true);
    duet_service_control_request_v1 request = Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF);
    duet_service_control_result_v1 result{};
    EXPECT_EQ(ServiceControlIngressExecute(&state, &self, &request, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(result.service_identity, 0x100ULL);
    EXPECT_EQ(result.process_identity, self.process.identity);
    EXPECT_EQ(result.flags, DUET_SERVICE_CONTROL_RESULT_HAS_SERVICE);

    ExpectStructured(state, outsider, request, DUET_SERVICE_CONTROL_STATUS_ACCESS_DENIED);

    request.version = 99;
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_BAD_VERSION);
    request = Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF);
    request.struct_size = sizeof(request) - 1;
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    request = Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF);
    request.flags = 1;
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    request = Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF);
    request.readiness_reason = 1;
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    request = Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF);
    request.event_sequence = 1;
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    request = Request(99);
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_UNSUPPORTED);

    request = Request(DUET_SERVICE_CONTROL_OP_ENUMERATE);
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_ACCESS_DENIED);
    request.flags = 1U << static_cast<u32>(kCapServiceControl);
    ExpectStructured(state, self, request, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    request = Request(DUET_SERVICE_CONTROL_OP_ENUMERATE);
    ExpectStructured(state, supervisor, request, DUET_SERVICE_CONTROL_STATUS_OK);
    request.broker_epoch = g_model.broker_epoch + 1;
    ExpectStructured(state, supervisor, request, DUET_SERVICE_CONTROL_STATUS_STALE);
    request = Request(DUET_SERVICE_CONTROL_OP_ENUMERATE);
    request.service_index = Model::kRows;
    ExpectStructured(state, supervisor, request, DUET_SERVICE_CONTROL_STATUS_NOT_FOUND);

    request = Request(DUET_SERVICE_CONTROL_OP_ACTIVATE);
    BindRequestToRow(&request, 1, kInvalidProcessKey);
    ExpectStructured(state, supervisor, request, DUET_SERVICE_CONTROL_STATUS_NOT_READY);
}

// DP-10: only a running service may make the kernel re-validate (hash) the
// boot packages. Any other program is refused from the lifecycle table alone.
void TestOutsiderNeverReachesTheBind()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    const ServiceControlIngressCaller self = Caller(ProcessKey{0x10001, 101}, false);
    const ServiceControlIngressCaller outsider = Caller(ProcessKey{0x99999, 999}, false);
    const ServiceControlIngressCaller recycled = Caller(ProcessKey{0x99999, 101}, false); // a service's old pid

    for (const ServiceControlIngressCaller& caller : {outsider, recycled})
    {
        ExpectStructured(state, caller, Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF),
                         DUET_SERVICE_CONTROL_STATUS_ACCESS_DENIED);
        duet_service_control_request_v1 ready = Request(DUET_SERVICE_CONTROL_OP_MARK_READY);
        BindRequestToRow(&ready, 0, caller.process);
        ExpectStructured(state, caller, ready, DUET_SERVICE_CONTROL_STATUS_ACCESS_DENIED);
    }
    EXPECT_EQ(g_model.bind_calls, 0U);

    ExpectStructured(state, self, Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF), DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(g_model.bind_calls, 1U);
}

void TestAliasAndAtomicReady()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    const ServiceControlIngressCaller self = Caller(ProcessKey{0x10001, 101}, false);

    union Alias
    {
        duet_service_control_request_v1 request;
        duet_service_control_result_v1 result;
    } alias{};
    alias.request = Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF);
    EXPECT_EQ(ServiceControlIngressExecute(&state, &self, &alias.request, &alias.result),
              ServiceControlIngressStatus::Ok);
    EXPECT_EQ(alias.result.status, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(alias.result.service_identity, 0x100ULL);

    duet_service_control_request_v1 ready = Request(DUET_SERVICE_CONTROL_OP_MARK_READY);
    BindRequestToRow(&ready, 0, self.process);
    duet_service_control_result_v1 result{};
    EXPECT_EQ(ServiceControlIngressExecute(&state, &self, &ready, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(g_model.mark_ready_calls, 1U);
    EXPECT_EQ(g_model.directory_lookup_calls, 1U);
    EXPECT_EQ(g_model.directory_release_calls, 1U);
    EXPECT_EQ(result.ready, 1U);
    EXPECT_TRUE((result.flags & DUET_SERVICE_CONTROL_RESULT_SERVICE_READY) != 0);

    ready.transition_generation--;
    ExpectStructured(state, self, ready, DUET_SERVICE_CONTROL_STATUS_STALE);
    EXPECT_EQ(g_model.mark_ready_calls, 1U);
    ready.transition_generation++;
    ready.process_identity++;
    ExpectStructured(state, self, ready, DUET_SERVICE_CONTROL_STATUS_STALE);
    EXPECT_EQ(g_model.mark_ready_calls, 1U);
}

// DP-23: MARK_DORMANT is a self-service declaration that never reports ready.
void TestMarkDormantIsSelfServiceAndNeverReady()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    const ServiceControlIngressCaller self = Caller(ProcessKey{0x10001, 101}, false);
    const ServiceControlIngressCaller outsider = Caller(ProcessKey{0x99999, 999}, false);

    // Only Dormant-class reasons are declarable; the broker is never reached
    // for a malformed declaration.
    for (const u64 bad : {static_cast<u64>(DUET_SERVICE_READINESS_REASON_NONE),
                          static_cast<u64>(DUET_SERVICE_READINESS_REASON_AWAITING_DECLARATION),
                          static_cast<u64>(DUET_SERVICE_READINESS_REASON_INSTANCE_ENDED),
                          static_cast<u64>(DUET_SERVICE_READINESS_REASON_SERVING), 8ULL, 0x100000004ULL})
    {
        duet_service_control_request_v1 dormant = Request(DUET_SERVICE_CONTROL_OP_MARK_DORMANT);
        BindRequestToRow(&dormant, 0, self.process);
        dormant.readiness_reason = bad;
        ExpectStructured(state, self, dormant, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    }
    // A readiness reason on any other operation is a malformed request.
    duet_service_control_request_v1 ready_with_reason = Request(DUET_SERVICE_CONTROL_OP_MARK_READY);
    BindRequestToRow(&ready_with_reason, 0, self.process);
    ready_with_reason.readiness_reason = DUET_SERVICE_READINESS_REASON_DORMANT_NO_DEVICE;
    ExpectStructured(state, self, ready_with_reason, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    EXPECT_EQ(g_model.mark_dormant_calls, 0U);
    EXPECT_EQ(g_model.mark_ready_calls, 0U);

    duet_service_control_request_v1 dormant = Request(DUET_SERVICE_CONTROL_OP_MARK_DORMANT);
    BindRequestToRow(&dormant, 0, self.process);
    dormant.readiness_reason = DUET_SERVICE_READINESS_REASON_DORMANT_INGRESS_UNAVAILABLE;
    ExpectStructured(state, outsider, dormant, DUET_SERVICE_CONTROL_STATUS_ACCESS_DENIED);
    EXPECT_EQ(g_model.mark_dormant_calls, 0U);

    // No kCapServiceControl is needed: the row is derived from the caller.
    duet_service_control_result_v1 result = ExpectStructured(state, self, dormant, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(g_model.mark_dormant_calls, 1U);
    EXPECT_EQ(result.ready, 0U);
    EXPECT_EQ(result.readiness, static_cast<u8>(DUET_SERVICE_CONTROL_READINESS_DORMANT));
    EXPECT_EQ(result.readiness_reason, static_cast<u32>(DUET_SERVICE_READINESS_REASON_DORMANT_INGRESS_UNAVAILABLE));
    EXPECT_TRUE((result.flags & DUET_SERVICE_CONTROL_RESULT_SERVICE_DORMANT) != 0);
    EXPECT_TRUE((result.flags & DUET_SERVICE_CONTROL_RESULT_SERVICE_READY) == 0);

    // DESCRIBE_SELF keeps reporting dormant, not ready.
    result =
        ExpectStructured(state, self, Request(DUET_SERVICE_CONTROL_OP_DESCRIBE_SELF), DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(result.ready, 0U);
    EXPECT_EQ(result.readiness, static_cast<u8>(DUET_SERVICE_CONTROL_READINESS_DORMANT));

    // Stale identity is refused before the broker.
    dormant.transition_generation--;
    ExpectStructured(state, self, dormant, DUET_SERVICE_CONTROL_STATUS_STALE);
    dormant.transition_generation++;
    EXPECT_EQ(g_model.mark_dormant_calls, 1U);

    // Dormant -> Ready once the service really serves; Ready -> Dormant is refused.
    duet_service_control_request_v1 ready = Request(DUET_SERVICE_CONTROL_OP_MARK_READY);
    BindRequestToRow(&ready, 0, self.process);
    result = ExpectStructured(state, self, ready, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(result.ready, 1U);
    EXPECT_EQ(result.readiness, static_cast<u8>(DUET_SERVICE_CONTROL_READINESS_READY));
    EXPECT_EQ(result.readiness_reason, static_cast<u32>(DUET_SERVICE_READINESS_REASON_SERVING));
    ExpectStructured(state, self, dormant, DUET_SERVICE_CONTROL_STATUS_REPLAY_REJECTED);
    EXPECT_TRUE(g_model.rows[0].readiness == kServiceReadinessServing);
}

void TestPlatformAndExactMutations()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    g_model.ingress = &state;
    ServiceControlIngressPlatformV1 platform = Platform();
    EXPECT_EQ(ServiceControlIngressInstallPlatformV1(&state, &platform), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(ServiceControlIngressInstallPlatformV1(&state, &platform),
              ServiceControlIngressStatus::PlatformAlreadyInstalled);
    const ServiceControlIngressCaller supervisor = Caller(ProcessKey{0x51000, 51}, true);

    duet_service_control_request_v1 activate = Request(DUET_SERVICE_CONTROL_OP_ACTIVATE);
    BindRequestToRow(&activate, 1, kInvalidProcessKey);
    duet_service_control_result_v1 result{};
    EXPECT_EQ(ServiceControlIngressExecute(&state, &supervisor, &activate, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(g_model.activate_calls, 1U);
    EXPECT_TRUE(g_model.callback_saw_unlocked_ingress);
    EXPECT_EQ(g_model.last_target.transition_generation, 0ULL);
    EXPECT_EQ(result.transition_generation, 1ULL);

    g_model.rows[1].phase = ServiceTransitionPhase::Stopped;
    g_model.rows[1].transition_generation = kServiceTransitionGenerationMaximum;
    activate.transition_generation = kServiceTransitionGenerationMaximum;
    ExpectStructured(state, supervisor, activate, DUET_SERVICE_CONTROL_STATUS_GENERATION_EXHAUSTED);
    EXPECT_EQ(g_model.activate_calls, 1U);

    duet_service_control_request_v1 stop = Request(DUET_SERVICE_CONTROL_OP_STOP);
    BindRequestToRow(&stop, 0, ProcessKey{0x10001, 101});
    stop.process_identity++;
    ExpectStructured(state, supervisor, stop, DUET_SERVICE_CONTROL_STATUS_STALE);
    EXPECT_EQ(g_model.stop_calls, 0U);
    stop.process_identity--;
    EXPECT_EQ(ServiceControlIngressExecute(&state, &supervisor, &stop, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(g_model.stop_calls, 1U);
    EXPECT_EQ(g_model.last_target.process.identity, 0x10001ULL);

    duet_service_control_request_v1 restage = Request(DUET_SERVICE_CONTROL_OP_RESTAGE);
    BindRequestToRow(&restage, 2, ProcessKey{0x30003, 303});
    restage.event_sequence = 0xEE01;
    restage.operation_token = 0xAC01;
    ExpectStructured(state, supervisor, restage, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    EXPECT_EQ(g_model.restage_calls, 0U);
    restage.operation_token = 0;
    EXPECT_EQ(ServiceControlIngressExecute(&state, &supervisor, &restage, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_BUSY);
    EXPECT_EQ(g_model.last_target.event_sequence, 0xEE01ULL);
    EXPECT_EQ(ServiceControlIngressExecute(&state, &supervisor, &restage, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(g_model.restage_calls, 2U);
}

void TestExitDeliveryAndAckReplay()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    ServiceControlIngressPlatformV1 platform = Platform();
    EXPECT_EQ(ServiceControlIngressInstallPlatformV1(&state, &platform), ServiceControlIngressStatus::Ok);
    const ServiceControlIngressCaller supervisor = Caller(ProcessKey{0x51000, 51}, true);

    duet_service_control_request_v1 dequeue = Request(DUET_SERVICE_CONTROL_OP_EXIT_DEQUEUE);
    duet_service_control_result_v1 result{};
    EXPECT_EQ(ServiceControlIngressExecute(&state, &supervisor, &dequeue, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_WOULD_BLOCK);
    EXPECT_EQ(ServiceControlIngressExecute(&state, &supervisor, &dequeue, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(result.service_identity, 0x300ULL);
    EXPECT_EQ(result.transition_generation, 4ULL);
    EXPECT_EQ(result.process_identity, 0x30003ULL);
    EXPECT_EQ(result.event_sequence, 0xEE01ULL);
    EXPECT_EQ(result.operation_token, 0xAC01ULL);
    EXPECT_EQ(result.exit_status, -7);
    EXPECT_TRUE((result.flags & DUET_SERVICE_CONTROL_RESULT_HAS_EXIT_EVENT) != 0);
    EXPECT_TRUE((result.flags & DUET_SERVICE_CONTROL_RESULT_EXIT_FAILED) != 0);

    duet_service_control_request_v1 ack = Request(DUET_SERVICE_CONTROL_OP_EXIT_ACK);
    ack.broker_epoch = result.broker_epoch;
    ack.service_identity = result.service_identity;
    ack.transition_generation = result.transition_generation;
    ack.process_identity = result.process_identity;
    ack.pid = result.pid;
    ack.operation_token = result.operation_token;
    ExpectStructured(state, supervisor, ack, DUET_SERVICE_CONTROL_STATUS_INVALID_ARGUMENT);
    EXPECT_EQ(g_model.ack_calls, 0U);
    ack.event_sequence = result.event_sequence;
    result = ExpectStructured(state, supervisor, ack, DUET_SERVICE_CONTROL_STATUS_BUSY);
    EXPECT_EQ(g_model.last_target.event_sequence, 0xEE01ULL);
    EXPECT_EQ(ack.operation_token, 0xAC01ULL);
    EXPECT_EQ(result.event_sequence, ack.event_sequence);
    EXPECT_EQ(result.operation_token, ack.operation_token);
    EXPECT_EQ(result.phase, DUET_SERVICE_CONTROL_PHASE_FAILED);
    EXPECT_EQ(result.process_identity, 0ULL);
    EXPECT_EQ(result.pid, 0ULL);
    result = ExpectStructured(state, supervisor, ack, DUET_SERVICE_CONTROL_STATUS_OK);
    EXPECT_EQ(result.event_sequence, ack.event_sequence);
    EXPECT_EQ(result.operation_token, ack.operation_token);
    EXPECT_EQ(result.phase, DUET_SERVICE_CONTROL_PHASE_FAILED);
    ExpectStructured(state, supervisor, ack, DUET_SERVICE_CONTROL_STATUS_REPLAY_REJECTED);
    EXPECT_EQ(g_model.ack_calls, 3U);

    ack.pid++;
    ExpectStructured(state, supervisor, ack, DUET_SERVICE_CONTROL_STATUS_REPLAY_REJECTED);

    g_model.emit_corrupt_event = true;
    EXPECT_EQ(ServiceControlIngressExecute(&state, &supervisor, &dequeue, &result), ServiceControlIngressStatus::Ok);
    EXPECT_EQ(result.status, DUET_SERVICE_CONTROL_STATUS_CORRUPT_STATE);
}

// ---- L01b: racing-thread coverage -----------------------------------------
// The callback table is copied under the ingress lock (SnapshotPlatform) and
// installed once under it (ServiceControlIngressInstallPlatformV1); callbacks
// run after the lock is released. These cases drive both from several
// threads. Worker threads never use EXPECT_* (it calls std::exit): they count
// failures in atomics that the main thread checks after join. No
// thread_local state.

constexpr int kInstallRounds = 64;
constexpr int kInstallRacers = 8;
constexpr int kExecRacers = 4;
constexpr int kExecPostInstallIters = 500;
constexpr int kExitEvents = 256;

// One distinct context per installer, so the winner is identifiable.
int g_install_contexts[kInstallRacers];

// Stateless STOP: counts calls under the model lock and answers OK, so a
// repeated STOP on the Running row is OK every time (Stop() above moves the
// row to Stopping and is not repeat-safe).
ServiceControlPlatformStatusV1 RaceStop(void*, const ServiceRuntimeActivationAuthorityV1* authority, ProcessKey,
                                        ServiceControlPlatformTargetV1 target)
{
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    ++g_model.stop_calls;
    if (authority == nullptr || authority->lifecycle != Broker() ||
        target.service_identity != g_model.rows[0].service_identity)
    {
        return ServiceControlPlatformStatusV1::CorruptState;
    }
    return ServiceControlPlatformStatusV1::Ok;
}

// Queue-backed exit ledger: each event is delivered once and acked once.
std::mutex g_exit_lock;
std::deque<u64> g_exit_pending;
std::set<u64> g_exit_delivered;
std::set<u64> g_exit_acked;
std::atomic<int> g_exit_double_ack{0};
std::atomic<int> g_exit_unknown_ack{0};

constexpr u64 kExitAckBase = 0xAC000000ULL;

ServiceControlPlatformStatusV1 RaceExitDequeue(void*, const ServiceRuntimeActivationAuthorityV1*, ProcessKey,
                                               ServiceControlPlatformExitEventV1* event_out)
{
    u64 sequence = 0;
    {
        std::lock_guard<std::mutex> exit_guard(g_exit_lock);
        if (g_exit_pending.empty())
            return ServiceControlPlatformStatusV1::WouldBlock;
        sequence = g_exit_pending.front();
        g_exit_pending.pop_front();
        g_exit_delivered.insert(sequence);
    }
    // Same valid row / instance template as ExitDequeue(); only the event
    // identity (event_sequence) and its acknowledgement token vary.
    *event_out = {};
    event_out->instance = ServiceLifecycleInstanceToken{
        ServiceLifecycleStartTicket{g_model.broker_epoch, ServiceStartTicket{0x300, 4}},
        ServiceInstanceKey{0x30003, 303},
    };
    event_out->event_sequence = sequence;
    event_out->acknowledgement_token = kExitAckBase + sequence;
    event_out->exit_status = -7;
    event_out->failed = true;
    return ServiceControlPlatformStatusV1::Ok;
}

ServiceControlPlatformStatusV1 RaceExitAck(void*, const ServiceRuntimeActivationAuthorityV1*, ProcessKey,
                                           ServiceControlPlatformTargetV1 target, u64 token)
{
    std::lock_guard<std::mutex> exit_guard(g_exit_lock);
    const u64 sequence = token - kExitAckBase;
    if (target.event_sequence != sequence || g_exit_delivered.count(sequence) == 0)
    {
        g_exit_unknown_ack.fetch_add(1);
        return ServiceControlPlatformStatusV1::Stale;
    }
    if (!g_exit_acked.insert(sequence).second)
    {
        g_exit_double_ack.fetch_add(1);
        return ServiceControlPlatformStatusV1::ReplayRejected;
    }
    return ServiceControlPlatformStatusV1::Ok;
}

ServiceControlIngressPlatformV1 RacePlatform(void* context)
{
    ServiceControlIngressPlatformV1 platform = Platform();
    platform.context = context;
    platform.stop = RaceStop;
    platform.exit_dequeue = RaceExitDequeue;
    platform.exit_ack = RaceExitAck;
    return platform;
}

// 64 rounds x 8 threads installing distinct-context platforms on a fresh
// state: exactly one install succeeds and its table is the one installed.
void TestConcurrentInstallExactlyOnce()
{
    ResetModel();
    for (int round = 0; round < kInstallRounds; ++round)
    {
        ServiceControlIngressState state{};
        EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
        std::atomic<int> wins{0};
        std::atomic<int> winner{-1};
        std::atomic<int> other{0};
        std::latch start(kInstallRacers);
        std::vector<std::thread> threads;
        for (int t = 0; t < kInstallRacers; ++t)
        {
            threads.emplace_back(
                [&, t]
                {
                    const ServiceControlIngressPlatformV1 platform = RacePlatform(&g_install_contexts[t]);
                    start.arrive_and_wait();
                    const ServiceControlIngressStatus status =
                        ServiceControlIngressInstallPlatformV1(&state, &platform);
                    if (status == ServiceControlIngressStatus::Ok)
                    {
                        wins.fetch_add(1);
                        winner.store(t);
                    }
                    else if (status != ServiceControlIngressStatus::PlatformAlreadyInstalled)
                    {
                        other.fetch_add(1);
                    }
                });
        }
        for (auto& th : threads)
            th.join();
        if (wins.load() != 1 || other.load() != 0)
            std::fprintf(stderr, "  install round %d: %d wins, %d other\n", round, wins.load(), other.load());
        EXPECT_EQ(wins.load(), 1);
        EXPECT_EQ(other.load(), 0);
        EXPECT_EQ(state.platform_installed, 1u);
        EXPECT_TRUE(winner.load() >= 0 && state.platform.context == &g_install_contexts[winner.load()]);
        EXPECT_TRUE(state.platform.stop == RaceStop && state.platform.exit_ack == RaceExitAck);
    }
}

// Install lands while 4 threads spin on STOP for the Running row. Every
// result is NOT_READY (no platform yet) or OK; an Execute that starts after
// Install returned is OK; the callback ran once per OK result, never from a
// torn table (a null fn pointer would crash). Each racer stops a fixed
// number of calls after it first sees the install, so the run is bounded
// and always has post-install calls whatever the scheduling.
void TestInstallRacingExecute()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    g_model.ingress = &state;
    const ServiceControlIngressCaller supervisor = Caller(ProcessKey{0x51000, 51}, true);
    duet_service_control_request_v1 stop = Request(DUET_SERVICE_CONTROL_OP_STOP);
    BindRequestToRow(&stop, 0, ProcessKey{0x10001, 101});

    std::atomic<bool> installed{false};
    std::atomic<int> ok{0};
    std::atomic<int> not_ready{0};
    std::atomic<int> bad{0};
    std::atomic<int> not_ready_after_install{0};
    std::atomic<int> total{0};
    std::latch start(kExecRacers + 1);
    std::vector<std::thread> threads;
    for (int t = 0; t < kExecRacers; ++t)
    {
        threads.emplace_back(
            [&]
            {
                start.arrive_and_wait();
                int post_install = 0;
                while (post_install < kExecPostInstallIters)
                {
                    const bool after_install = installed.load(std::memory_order_acquire);
                    if (after_install)
                        ++post_install;
                    total.fetch_add(1);
                    duet_service_control_result_v1 result{};
                    if (ServiceControlIngressExecute(&state, &supervisor, &stop, &result) !=
                        ServiceControlIngressStatus::Ok)
                    {
                        bad.fetch_add(1);
                        continue;
                    }
                    if (result.status == DUET_SERVICE_CONTROL_STATUS_OK)
                        ok.fetch_add(1);
                    else if (result.status == DUET_SERVICE_CONTROL_STATUS_NOT_READY)
                    {
                        not_ready.fetch_add(1);
                        if (after_install)
                            not_ready_after_install.fetch_add(1);
                    }
                    else
                        bad.fetch_add(1);
                }
            });
    }
    threads.emplace_back(
        [&]
        {
            const ServiceControlIngressPlatformV1 platform = RacePlatform(nullptr);
            start.arrive_and_wait();
            for (int spin = 0; spin < 64; ++spin)
                std::this_thread::yield(); // let the racers run against an empty table first
            if (ServiceControlIngressInstallPlatformV1(&state, &platform) != ServiceControlIngressStatus::Ok)
                bad.fetch_add(1);
            installed.store(true, std::memory_order_release);
        });
    for (auto& th : threads)
        th.join();

    EXPECT_EQ(bad.load(), 0);
    EXPECT_EQ(not_ready_after_install.load(), 0);
    EXPECT_EQ(ok.load() + not_ready.load(), total.load());
    EXPECT_TRUE(ok.load() >= kExecRacers * kExecPostInstallIters);
    std::lock_guard<std::mutex> model_guard(g_model_lock);
    EXPECT_EQ(g_model.stop_calls, static_cast<u32>(ok.load()));
    g_model.ingress = nullptr;
}

// 4 threads drain 256 queued exit events, each dequeue followed by the ack
// the existing exit test sends (event_sequence + operation_token from the
// dequeue result). Every event is delivered once and acked exactly once.
void TestConcurrentExitDequeueAck()
{
    ResetModel();
    ServiceControlIngressState state{};
    EXPECT_EQ(ServiceControlIngressInitialize(&state), ServiceControlIngressStatus::Ok);
    {
        std::lock_guard<std::mutex> exit_guard(g_exit_lock);
        g_exit_pending.clear();
        g_exit_delivered.clear();
        g_exit_acked.clear();
        for (int i = 0; i < kExitEvents; ++i)
            g_exit_pending.push_back(0xEE000ULL + static_cast<u64>(i));
    }
    ServiceControlIngressPlatformV1 platform = RacePlatform(nullptr);
    EXPECT_EQ(ServiceControlIngressInstallPlatformV1(&state, &platform), ServiceControlIngressStatus::Ok);
    const ServiceControlIngressCaller supervisor = Caller(ProcessKey{0x51000, 51}, true);

    std::atomic<int> bad{0};
    std::latch start(kExecRacers);
    std::vector<std::thread> threads;
    for (int t = 0; t < kExecRacers; ++t)
    {
        threads.emplace_back(
            [&]
            {
                start.arrive_and_wait();
                for (int i = 0; i < kExitEvents / kExecRacers; ++i) // fixed quota: never waits on an empty queue
                {
                    duet_service_control_request_v1 dequeue = Request(DUET_SERVICE_CONTROL_OP_EXIT_DEQUEUE);
                    duet_service_control_result_v1 event{};
                    if (ServiceControlIngressExecute(&state, &supervisor, &dequeue, &event) !=
                            ServiceControlIngressStatus::Ok ||
                        event.status != DUET_SERVICE_CONTROL_STATUS_OK || event.event_sequence == 0)
                    {
                        bad.fetch_add(1);
                        continue;
                    }
                    duet_service_control_request_v1 ack = Request(DUET_SERVICE_CONTROL_OP_EXIT_ACK);
                    ack.broker_epoch = event.broker_epoch;
                    ack.service_identity = event.service_identity;
                    ack.transition_generation = event.transition_generation;
                    ack.process_identity = event.process_identity;
                    ack.pid = event.pid;
                    ack.operation_token = event.operation_token;
                    ack.event_sequence = event.event_sequence;
                    duet_service_control_result_v1 acked{};
                    if (ServiceControlIngressExecute(&state, &supervisor, &ack, &acked) !=
                            ServiceControlIngressStatus::Ok ||
                        acked.status != DUET_SERVICE_CONTROL_STATUS_OK)
                    {
                        bad.fetch_add(1);
                    }
                }
            });
    }
    for (auto& th : threads)
        th.join();

    EXPECT_EQ(bad.load(), 0);
    EXPECT_EQ(g_exit_double_ack.load(), 0);
    EXPECT_EQ(g_exit_unknown_ack.load(), 0);
    std::lock_guard<std::mutex> exit_guard(g_exit_lock);
    EXPECT_TRUE(g_exit_pending.empty());
    EXPECT_EQ(g_exit_delivered.size(), static_cast<size_t>(kExitEvents));
    EXPECT_EQ(g_exit_acked.size(), static_cast<size_t>(kExitEvents));
}

} // namespace

int main()
{
    TestValidationAndAuthorization();
    TestOutsiderNeverReachesTheBind();
    TestAliasAndAtomicReady();
    TestMarkDormantIsSelfServiceAndNeverReady();
    TestPlatformAndExactMutations();
    TestExitDeliveryAndAckReplay();
    TestConcurrentInstallExactlyOnce();
    TestInstallRacingExecute();
    TestConcurrentExitDequeueAck();
    std::puts("service-control ingress: PASS");
    return 0;
}
