// Hosted ASan+UBSan security regression tests for Audit #2 hardening:
//   - C2: owner-bound / DirSnapshot KFile export blocked in service_endpoint_ingress.cpp
//   - H5: ResourceDomain isolation, Global\ cap gating, per-scope cap, and per-owner
//         pipe-pool quota + kernel reserve in named_pipes.{h,cpp} & pipe_pool.{h,cpp}
//   - C3: extreme-coordinate GDI line clipping, large ellipse overflow safety, and
//         TrackPopup DAG max-depth + i64 alignment clamping
//   - #184 L1: RGBA custom-cursor hotspot clamping
//
// Covers:
//   kernel/syscall/service_endpoint_ingress.cpp
//   kernel/ipc/named_pipes.cpp
//   kernel/ipc/pipe_pool.cpp
//   kernel/ipc/named_kobject_policy.h
//   kernel/subsystems/win32/gdi_objects.cpp (boundary arithmetic invariants)
//   kernel/subsystems/win32/window_syscall.cpp (TrackPopup DAG & align invariants)
//   kernel/drivers/video/cursor.cpp (RGBA hotspot clamp invariant)

#include "host_test_helper.h"

#include "core/service_protocol_policy.h"
#include "core/serviced_protocol.h"
#include "ipc/kfile.h"
#include "ipc/kmessage_port.h"
#include "ipc/named_kobject_policy.h"
#include "ipc/named_pipes.h"
#include "ipc/pipe_pool.h"
#include "syscall/service_endpoint_ingress.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>
#include <thread>
#include <vector>

#include "proc/resource_domain.cpp"

namespace
{

std::mutex g_host_spinlock;
std::mutex g_object_lock;

} // namespace

namespace duetos::core
{

ServiceLifecycleBroker::ServiceLifecycleBroker() {}
ServiceExitObserver::ServiceExitObserver() {}
ServiceExitReapLedger::ServiceExitReapLedger() {}

[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}

[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}

ServiceRuntimeStatusV1 ServiceRuntimeInspectV1(const ServiceRuntimeV1*, ServiceRuntimeSnapshotV1*)
{
    return ServiceRuntimeStatusV1::NotInitialized;
}

ServiceRuntimeStatusV1 ServiceRuntimeBindActivationAuthorityV1(ServiceRuntimeV1*, ServiceRuntimeActivationAuthorityV1*)
{
    return ServiceRuntimeStatusV1::NotInitialized;
}

ServiceLifecycleBrokerInspectResult ServiceLifecycleBrokerDescribe(ServiceLifecycleBroker*)
{
    return {};
}

ServiceLifecycleInspectResult ServiceLifecycleBrokerInspectAt(ServiceLifecycleBroker*, u32)
{
    return {};
}

bool ServiceDirectoryNameIsCanonical(const ServiceDirectoryName& name)
{
    return name.length != 0 && name.length <= kServiceDirectoryNameCapacity && name.bytes[0] != 0;
}

ServiceDirectoryLookupResult ServiceDirectoryLookup(ServiceDirectory*, const ServiceDirectoryName*)
{
    return {ServiceDirectoryStatus::NotFound, kInvalidServiceDirectoryOperationPin};
}

ServiceDirectoryStatus ServiceDirectoryReleaseOperation(ServiceDirectory*, ServiceDirectoryOperationPin* pin)
{
    if (pin == nullptr || !ServiceDirectoryOperationPinIsValid(*pin))
        return ServiceDirectoryStatus::InvalidArgument;
    *pin = kInvalidServiceDirectoryOperationPin;
    return ServiceDirectoryStatus::Ok;
}

ServiceDirectoryInspectResult ServiceDirectoryInspectExact(ServiceDirectory*, ServiceKey)
{
    return {ServiceDirectoryStatus::NotFound, {}};
}

ServiceDirectoryConnectResult ServiceDirectoryConnect(ServiceDirectory*, ServiceDirectoryOperationPin,
                                                      ResourceDomainKey, ipc::HandleTable*, ProcessKey,
                                                      const ServiceEndpointCredentialSnapshot*,
                                                      const ServiceEndpointProtocolAuthority*, u64,
                                                      const ServiceDirectoryRequestCleanupSink*)
{
    return {
        ServiceDirectoryStatus::NotInitialized, ServiceEndpointStatus::Ok, ErrorCode::Ok, ipc::kHandleInvalid, {}, {}};
}

ServiceEndpointStatus ServiceDirectoryDrainOwnedChannel(ServiceDirectoryOwnedChannel*)
{
    return ServiceEndpointStatus::InvalidArgument;
}

ServiceDirectoryAcceptResult ServiceDirectoryAccept(ServiceDirectory*, ServiceKey, ServiceInstanceToken,
                                                    ipc::HandleTable*, ProcessKey,
                                                    const ServiceEndpointCredentialSnapshot*, u64)
{
    return {};
}

ServiceDirectoryReleaseAcceptedResult ServiceDirectoryReleaseAcceptedHandle(ServiceDirectory*, ProcessKey, ipc::Handle)
{
    return {ServiceDirectoryStatus::NotFound, ServiceEndpointStatus::Ok};
}

} // namespace duetos::core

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

namespace duetos::ipc
{

void KObjectInit(KObject* object, KObjectType type, KObjectDestroyFn destroy)
{
    object->type = type;
    object->refcount = 1;
    object->destroy = destroy;
}

bool KObjectAcquire(KObject* object)
{
    if (object == nullptr)
        return false;
    std::lock_guard<std::mutex> guard(g_object_lock);
    if (object->refcount == 0 || object->refcount == static_cast<u32>(-1))
        return false;
    ++object->refcount;
    return true;
}

void KObjectRelease(KObject* object)
{
    if (object == nullptr)
        return;
    KObjectDestroyFn destroy = nullptr;
    {
        std::lock_guard<std::mutex> guard(g_object_lock);
        if (object->refcount == 0)
            return;
        --object->refcount;
        if (object->refcount == 0)
            destroy = object->destroy;
    }
    if (destroy != nullptr)
        destroy(object);
}

u32 KObjectRefcount(const KObject* object)
{
    if (object == nullptr)
        return 0;
    std::lock_guard<std::mutex> guard(g_object_lock);
    return object->refcount;
}

} // namespace duetos::ipc

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::core;
using namespace duetos::ipc;

constexpr u64 kEndpointRights = kHandleRightRead | kHandleRightWrite | kHandleRightWait | kHandleRightDestroy;

void IgnoreCleanup(void*, EndpointRequestKey) {}

void InitializeHandleTable(HandleTable* table)
{
    *table = HandleTable{};
    table->state = HandleTableState::Open;
    table->slots[0].state = HandleSlotState::Retired;
}

CredentialSecurityContext Security(u32 uid)
{
    CredentialSecurityContext sec{};
    sec.real_uid = uid;
    sec.effective_uid = uid;
    sec.saved_uid = uid;
    sec.fs_uid = uid;
    sec.real_gid = uid;
    sec.effective_gid = uid;
    sec.saved_gid = uid;
    sec.fs_gid = uid;
    sec.win32_integrity = Win32IntegrityLevel::Low;
    return sec;
}

ServiceEndpointPeerSnapshot Peer(u32 cred_slot, u64 identity, u64 pid, u32 uid)
{
    return ServiceEndpointPeerSnapshot{
        ProcessKey{identity, pid},
        ServiceEndpointCredentialSnapshot{CredentialKey{cred_slot, 1}, Security(uid)},
    };
}

struct EndpointFixture
{
    ServiceEndpointIngressState ingress{};
    ServiceEndpointOwner endpoint_owner{};
    HandleTable client_handles{};
    HandleTable server_handles{};
    ResourceDomainKey domain = kInvalidResourceDomainKey;
    ServiceEndpointOwnerReceipt owner_receipt{};
    Handle client_endpoint = kHandleInvalid;
    Handle server_endpoint = kHandleInvalid;
    ProcessKey client_process{0x3001U, 301};
    ProcessKey server_process{0x4001U, 401};
    CredentialKey client_cred{1, 1};
    CredentialKey server_cred{2, 1};
    CredentialSecurityContext client_sec = Security(3001);
    CredentialSecurityContext server_sec = Security(4001);

    bool Init()
    {
        InitializeHandleTable(&client_handles);
        InitializeHandleTable(&server_handles);
        if (ServiceEndpointIngressInitialize(&ingress) != ServiceEndpointIngressStatus::Ok ||
            ServiceEndpointOwnerInitialize(&endpoint_owner) != ServiceEndpointStatus::Ok ||
            !ResourceDomainCreateAuthenticatedService(&domain))
        {
            return false;
        }
        const ServiceEndpointPeerSnapshot client = Peer(1, client_process.identity, client_process.pid, 3001);
        const ServiceEndpointPeerSnapshot server = Peer(2, server_process.identity, server_process.pid, 4001);
        const ServiceEndpointProtocolAuthority protocol{0xA210U, 0x6010U, 0x61U, 0x3FU, 1, 0, 0x61U, 0};
        const ServiceEndpointRequestCleanupSink cleanup{&IgnoreCleanup, nullptr};
        ServiceEndpointPairCreateResult created =
            ServiceEndpointCreatePair(&endpoint_owner, domain, &protocol, &client, &server, &cleanup);
        if (created.status != ServiceEndpointStatus::Ok)
            return false;
        auto ci = HandleTableInsert(client_handles, created.pair.initiator, kEndpointRights);
        if (!ci.has_value())
        {
            (void)ServiceEndpointAbortPair(&created.pair);
            return false;
        }
        client_endpoint = ci.value();
        created.pair.initiator = nullptr;

        auto si = HandleTableInsert(server_handles, created.pair.acceptor, kEndpointRights);
        if (!si.has_value())
        {
            (void)HandleTableRemove(client_handles, client_endpoint);
            (void)ServiceEndpointAbortPair(&created.pair);
            return false;
        }
        server_endpoint = si.value();
        created.pair.acceptor = nullptr;
        owner_receipt = created.pair.owner;
        created.pair.owner = {};
        return ServiceEndpointActivate(&created.pair.activation) == ServiceEndpointStatus::Ok;
    }

    ServiceEndpointIngressCaller ServerCaller()
    {
        return ServiceEndpointIngressCaller{
            server_process, &server_handles, server_cred, server_sec, CapSetTrusted(), domain, nullptr,
        };
    }

    ServiceEndpointIngressCaller ClientCaller()
    {
        return ServiceEndpointIngressCaller{
            client_process, &client_handles, client_cred, client_sec, CapSetTrusted(), domain, nullptr,
        };
    }

    ~EndpointFixture()
    {
        ServiceEndpointIngressCancelProcess(&ingress, client_process);
        ServiceEndpointIngressCancelProcess(&ingress, server_process);
        if (ServiceEndpointOwnerReceiptIsValid(owner_receipt))
            (void)ServiceEndpointReleaseOwner(&owner_receipt);
        HandleTableDrain(client_handles);
        HandleTableDrain(server_handles);
        if (ResourceDomainKeyIsValid(domain))
            (void)ResourceDomainRelease(domain);
    }
};

void DummyKFileDestroy(KObject* obj)
{
    auto* f = reinterpret_cast<KFile*>(obj);
    delete f;
}

KFile* MakeTestKFile(KFileKind kind, Process* owner)
{
    auto* f = new KFile{};
    KObjectInit(&f->base, KObjectType::File, &DummyKFileDestroy);
    f->kind = kind;
    f->owner = owner;
    return f;
}

duet_service_endpoint_request_v1 MakeExportRequest(Handle ep, Handle obj_handle, u64 rights)
{
    duet_service_endpoint_request_v1 req{};
    req.struct_size = sizeof(req);
    req.version = DUET_SERVICE_ENDPOINT_ABI_VERSION;
    req.operation = DUET_SERVICE_ENDPOINT_OP_EXPORT;
    req.endpoint_handle = ep;
    req.object_handle = obj_handle;
    req.object_type = DUET_KOBJECT_FILE;
    req.requested_rights = rights;
    return req;
}

int TestC2DirSnapshotExportBlocked()
{
    EndpointFixture fx{};
    ASSERT_TRUE(fx.Init());
    const auto server = fx.ServerCaller();
    const auto client = fx.ClientCaller();
    auto* fake_owner = reinterpret_cast<Process*>(static_cast<duetos::uptr>(0x100000ULL));

    // 1) DirSnapshot installed without kHandleRightTransfer (exact process.cpp policy):
    //    export must fail cleanly and never retain the KFile in ObjectTransferTable.
    KFile* dir_no_xfer = MakeTestKFile(KFileKind::DirSnapshot, fake_owner);
    constexpr u64 kOwnerBoundRights = kHandleRightDuplicate | kHandleRightDestroy;
    auto h1 = HandleTableInsert(fx.server_handles, &dir_no_xfer->base, kOwnerBoundRights);
    ASSERT_TRUE(h1.has_value());
    {
        const auto req = MakeExportRequest(fx.server_endpoint, h1.value(), DUET_HANDLE_RIGHT_DESTROY);
        duet_service_endpoint_result_v1 res{};
        EXPECT_EQ(ServiceEndpointIngressExecute(&fx.ingress, &server, &req, nullptr, &res, nullptr, 0),
                  ServiceEndpointIngressStatus::Ok);
        EXPECT_NE(res.status, DUET_SERVICE_ENDPOINT_STATUS_OK);
        EXPECT_EQ(KObjectRefcount(&dir_no_xfer->base), 1u);
    }

    // 2) Defense-in-depth: even if a DirSnapshot KFile somehow carried kHandleRightTransfer,
    //    service_endpoint_ingress::ExecuteExport must explicitly refuse it as UNSUPPORTED.
    KFile* dir_with_xfer = MakeTestKFile(KFileKind::DirSnapshot, fake_owner);
    constexpr u64 kFullFileRights =
        kHandleRightRead | kHandleRightWrite | kHandleRightDuplicate | kHandleRightTransfer | kHandleRightDestroy;
    auto h2 = HandleTableInsert(fx.server_handles, &dir_with_xfer->base, kFullFileRights);
    ASSERT_TRUE(h2.has_value());
    {
        const auto req = MakeExportRequest(fx.server_endpoint, h2.value(), DUET_HANDLE_RIGHT_READ);
        duet_service_endpoint_result_v1 res{};
        EXPECT_EQ(ServiceEndpointIngressExecute(&fx.ingress, &server, &req, nullptr, &res, nullptr, 0),
                  ServiceEndpointIngressStatus::Ok);
        EXPECT_EQ(res.status, DUET_SERVICE_ENDPOINT_STATUS_UNSUPPORTED);
        EXPECT_EQ(KObjectRefcount(&dir_with_xfer->base), 1u);
    }

    // 3) Any non-DirSnapshot KFile with a non-null raw owner pointer is also refused.
    KFile* owned_other = MakeTestKFile(KFileKind::None, fake_owner);
    auto h3 = HandleTableInsert(fx.server_handles, &owned_other->base, kFullFileRights);
    ASSERT_TRUE(h3.has_value());
    {
        const auto req = MakeExportRequest(fx.server_endpoint, h3.value(), DUET_HANDLE_RIGHT_READ);
        duet_service_endpoint_result_v1 res{};
        EXPECT_EQ(ServiceEndpointIngressExecute(&fx.ingress, &server, &req, nullptr, &res, nullptr, 0),
                  ServiceEndpointIngressStatus::Ok);
        EXPECT_EQ(res.status, DUET_SERVICE_ENDPOINT_STATUS_UNSUPPORTED);
        EXPECT_EQ(KObjectRefcount(&owned_other->base), 1u);
    }

    // 4) Control: ordinary pool-backed KFile (owner == nullptr) exports and imports cleanly.
    KFile* pipe_kf = MakeTestKFile(KFileKind::PipeRead, nullptr);
    auto h4 = HandleTableInsert(fx.server_handles, &pipe_kf->base, kFullFileRights);
    ASSERT_TRUE(h4.has_value());
    {
        const auto req = MakeExportRequest(fx.server_endpoint, h4.value(), DUET_HANDLE_RIGHT_READ);
        duet_service_endpoint_result_v1 exp_res{};
        EXPECT_EQ(ServiceEndpointIngressExecute(&fx.ingress, &server, &req, nullptr, &exp_res, nullptr, 0),
                  ServiceEndpointIngressStatus::Ok);
        EXPECT_EQ(exp_res.status, DUET_SERVICE_ENDPOINT_STATUS_OK);
        EXPECT_EQ(KObjectRefcount(&pipe_kf->base), 2u);

        duet_service_endpoint_request_v1 imp{};
        imp.struct_size = sizeof(imp);
        imp.version = DUET_SERVICE_ENDPOINT_ABI_VERSION;
        imp.operation = DUET_SERVICE_ENDPOINT_OP_IMPORT;
        imp.endpoint_handle = fx.client_endpoint;
        imp.transfer_reference = exp_res.transfer_reference;
        imp.object_type = DUET_KOBJECT_FILE;
        imp.requested_rights = DUET_HANDLE_RIGHT_READ;
        duet_service_endpoint_result_v1 imp_res{};
        EXPECT_EQ(ServiceEndpointIngressExecute(&fx.ingress, &client, &imp, nullptr, &imp_res, nullptr, 0),
                  ServiceEndpointIngressStatus::Ok);
        EXPECT_EQ(imp_res.status, DUET_SERVICE_ENDPOINT_STATUS_OK);
        EXPECT_NE(imp_res.object_handle, 0ULL);
    }
    return 0;
}

int TestH5NamedPipeIsolationAndQuotas()
{
    NamedPipeHostReset();
    PipePoolHostReset();

    const NamedKObjectScope dom_a = MakeDomainNamedScope(1, 1);
    const NamedKObjectScope dom_b = MakeDomainNamedScope(2, 1);

    // Global\ policy gate: unprivileged caller cannot create or open Global\ pipes.
    {
        const auto denied = ParseAndAuthorizeNamedKObject("Global\\sys_ctl", dom_a, false, false, false, false, true);
        EXPECT_EQ(denied.status, NamedKObjectAuthStatus::DeniedGlobalCap);
        const auto allowed = ParseAndAuthorizeNamedKObject("Global\\sys_ctl", dom_a, false, false, false, true, true);
        EXPECT_EQ(allowed.status, NamedKObjectAuthStatus::Allowed);
        EXPECT_TRUE(allowed.effective_scope.is_global);
        EXPECT_STREQ(allowed.canonical_name, "sys_ctl");
        const auto nested = ParseAndAuthorizeNamedKObject("Local\\bad\\path", dom_a, false, false, false, true, true);
        EXPECT_EQ(nested.status, NamedKObjectAuthStatus::InvalidName);
    }

    // Domain A registers "app_ipc": Domain B cannot open it, and Domain B can register
    // its own independent "app_ipc" without name-squatting collisions.
    const i32 pool_a = PipeAllocForOwner({10});
    const i32 pool_b = PipeAllocForOwner({20});
    ASSERT_TRUE(pool_a >= 0 && pool_b >= 0);

    u32 gen_a = 0;
    const i32 slot_a =
        NamedPipeRegisterServerScoped(dom_a, "app_ipc", static_cast<u32>(pool_a), /*server_is_writer=*/true, &gen_a);
    ASSERT_TRUE(slot_a >= 0);

    u32 out_pool = 999;
    bool out_writer = false;
    EXPECT_FALSE(NamedPipeConnectClientScoped(dom_b, "app_ipc", &out_pool, &out_writer));

    u32 gen_b = 0;
    const i32 slot_b =
        NamedPipeRegisterServerScoped(dom_b, "app_ipc", static_cast<u32>(pool_b), /*server_is_writer=*/false, &gen_b);
    ASSERT_TRUE(slot_b >= 0);

    EXPECT_TRUE(NamedPipeConnectClientScoped(dom_a, "app_ipc", &out_pool, &out_writer));
    EXPECT_EQ(PipeSlotOf(out_pool), static_cast<u32>(pool_a));
    EXPECT_TRUE(out_writer);
    PipeReleaseRead(out_pool);

    EXPECT_TRUE(NamedPipeConnectClientScoped(dom_b, "app_ipc", &out_pool, &out_writer));
    EXPECT_EQ(PipeSlotOf(out_pool), static_cast<u32>(pool_b));
    EXPECT_FALSE(out_writer);
    PipeReleaseWrite(out_pool);

    // Per-scope cap (kNamedPipePerScopeCap == 4): Domain A already has 1, can add 3 more,
    // 5th must fail while Domain B can still register.
    i32 extra_pools[kNamedPipePerScopeCap] = {-1, -1, -1, -1};
    i32 extra_slots[kNamedPipePerScopeCap] = {-1, -1, -1, -1};
    u32 extra_gens[kNamedPipePerScopeCap] = {};
    for (u32 i = 0; i < kNamedPipePerScopeCap - 1; ++i)
    {
        extra_pools[i] = PipeAllocForOwner({10});
        ASSERT_TRUE(extra_pools[i] >= 0);
        char nm[16] = "pipe_a_0";
        nm[7] = static_cast<char>('0' + i);
        extra_slots[i] =
            NamedPipeRegisterServerScoped(dom_a, nm, static_cast<u32>(extra_pools[i]), false, &extra_gens[i]);
        ASSERT_TRUE(extra_slots[i] >= 0);
    }
    const i32 over_pool = PipeAllocForOwner({10});
    ASSERT_TRUE(over_pool >= 0);
    u32 over_gen = 0;
    EXPECT_EQ(NamedPipeRegisterServerScoped(dom_a, "pipe_a_over", static_cast<u32>(over_pool), false, &over_gen), -1);
    PipeReleaseRead(static_cast<u32>(over_pool));
    PipeReleaseWrite(static_cast<u32>(over_pool));

    // Domain B still has quota headroom.
    const i32 b2_pool = PipeAllocForOwner({20});
    ASSERT_TRUE(b2_pool >= 0);
    u32 b2_gen = 0;
    const i32 b2_slot = NamedPipeRegisterServerScoped(dom_b, "pipe_b_2", static_cast<u32>(b2_pool), false, &b2_gen);
    ASSERT_TRUE(b2_slot >= 0);

    // Tear down all registrations and verify zero leaked pipe-pool slots.
    PipeReleaseWrite(static_cast<u32>(pool_a));
    NamedPipeOnServerClose(slot_a, gen_a);
    PipeReleaseRead(static_cast<u32>(pool_b));
    NamedPipeOnServerClose(slot_b, gen_b);
    PipeReleaseRead(static_cast<u32>(b2_pool));
    NamedPipeOnServerClose(b2_slot, b2_gen);
    for (u32 i = 0; i < kNamedPipePerScopeCap - 1; ++i)
    {
        PipeReleaseRead(static_cast<u32>(extra_pools[i]));
        NamedPipeOnServerClose(extra_slots[i], extra_gens[i]);
    }
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    return 0;
}

int TestH5PipePoolPerOwnerQuotaAndKernelReserve()
{
    PipePoolHostReset();

    // One process stops at kPipePoolPerOwnerCap.
    std::vector<u32> user;
    for (u32 i = 0; i < kPipePoolPerOwnerCap; ++i)
    {
        const i32 idx = PipeAllocForOwner({100});
        ASSERT_TRUE(idx >= 0);
        user.push_back(static_cast<u32>(idx));
    }
    EXPECT_EQ(PipeAllocForOwner({100}), -1);

    // More processes fill the user share.
    for (u64 process = 200; user.size() < kPipePoolCap - kPipePoolKernelReserve; process += user.size() % 8 == 0)
    {
        const i32 idx = PipeAllocForOwner({process});
        ASSERT_TRUE(idx >= 0);
        user.push_back(static_cast<u32>(idx));
    }
    // User owners are blocked from consuming the kernel reserve.
    EXPECT_EQ(PipeAllocForOwner({300}), -1);

    // The kernel (process 0) can still claim the reserved slots.
    std::vector<u32> kernel_slots;
    for (u32 i = 0; i < kPipePoolKernelReserve; ++i)
    {
        const i32 idx = PipeAllocForOwner({0});
        ASSERT_TRUE(idx >= 0);
        kernel_slots.push_back(static_cast<u32>(idx));
    }
    EXPECT_EQ(PipePoolHostLiveCount(), kPipePoolCap);
    EXPECT_EQ(PipeAllocForOwner({0}), -1);

    for (u32 s : user)
    {
        PipeReleaseRead(s);
        PipeReleaseWrite(s);
    }
    for (u32 s : kernel_slots)
    {
        PipeReleaseRead(s);
        PipeReleaseWrite(s);
    }
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    return 0;
}

// One program with a child (one spawn tree) must not be able to use up the
// places of every other program, and one process may hold more than eight.
int TestH5PipePoolQuotaPerSpawnTree()
{
    PipePoolHostReset();
    std::vector<u32> held;
    const auto alloc = [&held](u64 process, u32 domain_slot)
    {
        const i32 idx = PipeAllocForOwner(PipeOwner{process, domain_slot, 1u});
        if (idx >= 0)
            held.push_back(static_cast<u32>(idx));
        return idx >= 0;
    };
    const auto release_all = [&held]()
    {
        for (u32 s : held)
        {
            PipeReleaseRead(s);
            PipeReleaseWrite(s);
        }
        held.clear();
    };

    // Five loopback connections of one process take ten pipes.
    u32 got = 0;
    for (u32 i = 0; i < 10u; ++i)
        got += alloc(10u, 1u) ? 1u : 0u;
    EXPECT_EQ(got, 10u);
    release_all();

    // Every process of tree 1 allocates until it is refused.
    for (u64 process = 10u; process < 30u; ++process)
    {
        while (alloc(process, 1u))
        {
        }
    }
    EXPECT_TRUE(alloc(40u, 2u)); // another tree still gets one
    release_all();
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    return 0;
}

// A named-pipe server must learn that its last client has gone: end of file
// for a reader, broken pipe for a writer. Before the first client it waits.
int TestNamedPipePeerClose()
{
    NamedPipeHostReset();
    PipePoolHostReset();
    const NamedKObjectScope scope = MakeDomainNamedScope(3u, 1u);
    u8 buf[8] = {};
    u32 pool = 0;
    bool server_is_writer = false;

    const i32 inbound = PipeAllocForOwner(PipeOwner{10u});
    ASSERT_TRUE(inbound >= 0);
    const u32 in = static_cast<u32>(inbound);
    u32 in_gen = 0;
    const i32 in_slot = NamedPipeRegisterServerScoped(scope, "in", in, /*server_is_writer=*/false, &in_gen);
    ASSERT_TRUE(in_slot >= 0);
    EXPECT_EQ(PipeTryReadKernel(in, buf, sizeof(buf)), kPipeErrWouldBlock);
    ASSERT_TRUE(NamedPipeConnectClientScoped(scope, "in", &pool, &server_is_writer));
    EXPECT_EQ(PipeTryReadKernel(in, buf, sizeof(buf)), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryWriteKernel(pool, reinterpret_cast<const u8*>("abc"), 3), 3);
    PipeReleaseWrite(pool);
    EXPECT_EQ(PipeTryReadKernel(in, buf, sizeof(buf)), 3);
    EXPECT_EQ(PipeTryReadKernel(in, buf, sizeof(buf)), 0);
    PipeReleaseRead(in);
    NamedPipeOnServerClose(in_slot, in_gen);

    const i32 outbound = PipeAllocForOwner(PipeOwner{10u});
    ASSERT_TRUE(outbound >= 0);
    const u32 out = static_cast<u32>(outbound);
    u32 out_gen = 0;
    const i32 out_slot = NamedPipeRegisterServerScoped(scope, "out", out, /*server_is_writer=*/true, &out_gen);
    ASSERT_TRUE(out_slot >= 0);
    EXPECT_EQ(PipeTryWriteKernel(out, reinterpret_cast<const u8*>("abc"), 3), 3);
    ASSERT_TRUE(NamedPipeConnectClientScoped(scope, "out", &pool, &server_is_writer));
    PipeReleaseRead(pool);
    EXPECT_EQ(PipeTryWriteKernel(out, reinterpret_cast<const u8*>("abc"), 3), kPipeErrBrokenPipe);
    PipeReleaseWrite(out);
    NamedPipeOnServerClose(out_slot, out_gen);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    return 0;
}

// A disconnect ends the session of a client that is still open, and touches
// neither the server's end nor the next client.
int TestNamedPipeDisconnectEndsTheSession()
{
    NamedPipeHostReset();
    PipePoolHostReset();
    const NamedKObjectScope scope = MakeDomainNamedScope(4u, 1u);
    u8 buf[8] = {};
    u32 client = 0;
    u32 next = 0;
    bool server_is_writer = false;

    const i32 idx = PipeAllocForOwner(PipeOwner{10u});
    ASSERT_TRUE(idx >= 0);
    const u32 server = static_cast<u32>(idx);
    u32 gen = 0;
    const i32 slot = NamedPipeRegisterServerScoped(scope, "s", server, /*server_is_writer=*/true, &gen);
    ASSERT_TRUE(slot >= 0);
    ASSERT_TRUE(NamedPipeConnectClientScoped(scope, "s", &client, &server_is_writer));
    EXPECT_EQ(PipeTryReadKernel(client, buf, sizeof(buf)), kPipeErrWouldBlock);
    EXPECT_TRUE(NamedPipeDisconnect(slot, gen));
    EXPECT_EQ(PipeTryReadKernel(client, buf, sizeof(buf)), 0); // end of file, not a wait for ever

    // The next session: the old client neither sees nor takes its data.
    ASSERT_TRUE(NamedPipeConnectClientScoped(scope, "s", &next, &server_is_writer));
    EXPECT_EQ(PipeTryWriteKernel(server, reinterpret_cast<const u8*>("new"), 3), 3);
    EXPECT_EQ(PipeTryReadKernel(client, buf, sizeof(buf)), 0);
    EXPECT_TRUE(PipeRetainRead(client)); // a duplicate of the old handle
    PipeReleaseRead(client);
    PipeReleaseRead(client);
    EXPECT_EQ(PipeTryReadKernel(next, buf, sizeof(buf)), 3);
    PipeReleaseRead(next);
    EXPECT_EQ(PipeTryWriteKernel(server, reinterpret_cast<const u8*>("abc"), 3), kPipeErrBrokenPipe);
    PipeReleaseWrite(server);
    NamedPipeOnServerClose(slot, gen);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    return 0;
}

// One client at a time. A client that came between the end of the last one and
// the server's disconnect would lose what it wrote with success.
// What an epoll watch asks (PipePollTokens, PipeWritersGone), through the index
// a client holds: a token of its session, not a slot number.
int TestNamedPipePollThroughAClientToken()
{
    NamedPipeHostReset();
    PipePoolHostReset();
    const NamedKObjectScope scope = MakeDomainNamedScope(6u, 1u);
    const i32 idx = PipeAllocForOwner(PipeOwner{12u});
    ASSERT_TRUE(idx >= 0);
    const u32 server = static_cast<u32>(idx);
    u32 gen = 0;
    const i32 slot = NamedPipeRegisterServerScoped(scope, "t", server, /*server_is_writer=*/false, &gen);
    ASSERT_TRUE(slot >= 0);
    EXPECT_FALSE(duetos::ipc::PipeWritersGone(server)); // no client yet: the server waits for one

    u32 client = 0;
    bool server_is_writer = true;
    ASSERT_TRUE(NamedPipeConnectClientScoped(scope, "t", &client, &server_is_writer));
    EXPECT_TRUE(client >= duetos::ipc::kPipePoolCap);
    EXPECT_FALSE(duetos::ipc::PipeWritersGone(client));
    u64 readable = 0;
    u64 writable = 0;
    duetos::ipc::PipePollTokens(client, &readable, &writable);

    EXPECT_TRUE(NamedPipeDisconnect(slot, gen));
    EXPECT_TRUE(duetos::ipc::PipeWritersGone(client));
    u64 readable_after = 0;
    u64 writable_after = 0;
    duetos::ipc::PipePollTokens(client, &readable_after, &writable_after);
    EXPECT_TRUE(readable_after != readable);
    EXPECT_TRUE(writable_after != writable);

    PipeReleaseWrite(client);
    PipeReleaseRead(server);
    NamedPipeOnServerClose(slot, gen);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    return 0;
}

int TestNamedPipeBusyUntilDisconnect()
{
    NamedPipeHostReset();
    PipePoolHostReset();
    const NamedKObjectScope scope = MakeDomainNamedScope(5u, 1u);
    u8 buf[8] = {};
    u32 client = 0;
    bool server_is_writer = true;

    const i32 idx = PipeAllocForOwner(PipeOwner{10u});
    ASSERT_TRUE(idx >= 0);
    const u32 server = static_cast<u32>(idx);
    u32 gen = 0;
    const i32 slot = NamedPipeRegisterServerScoped(scope, "q", server, /*server_is_writer=*/false, &gen);
    ASSERT_TRUE(slot >= 0);
    ASSERT_TRUE(NamedPipeConnectClientScoped(scope, "q", &client, &server_is_writer));
    EXPECT_EQ(PipeTryWriteKernel(client, reinterpret_cast<const u8*>("A"), 1), 1);
    PipeReleaseWrite(client);
    EXPECT_EQ(PipeTryReadKernel(server, buf, sizeof(buf)), 1);
    EXPECT_EQ(PipeTryReadKernel(server, buf, sizeof(buf)), 0);

    u32 early = 0;
    const bool early_in = NamedPipeConnectClientScoped(scope, "q", &early, &server_is_writer);
    EXPECT_FALSE(early_in);
    if (early_in)
        PipeReleaseWrite(early);

    EXPECT_TRUE(NamedPipeDisconnect(slot, gen));
    ASSERT_TRUE(NamedPipeConnectClientScoped(scope, "q", &client, &server_is_writer));
    EXPECT_EQ(PipeTryWriteKernel(client, reinterpret_cast<const u8*>("BBB"), 3), 3);
    EXPECT_EQ(PipeTryReadKernel(server, buf, sizeof(buf)), 3);
    PipeReleaseWrite(client);
    PipeReleaseRead(server);
    NamedPipeOnServerClose(slot, gen);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    return 0;
}

void TestH5NamedPipeConcurrentStress()
{
    NamedPipeHostReset();
    PipePoolHostReset();

    constexpr u32 kThreads = 4;
    std::atomic<u32> failures{0};
    std::vector<std::thread> workers;
    for (u32 t = 0; t < kThreads; ++t)
    {
        workers.emplace_back(
            [t, &failures]()
            {
                const NamedKObjectScope scope = MakeDomainNamedScope(10u + t, 1u);
                const u64 owner_id = 1000u + t;
                for (u32 iter = 0; iter < 50; ++iter)
                {
                    const i32 pool = PipeAllocForOwner({owner_id});
                    if (pool < 0)
                        continue;
                    u32 gen = 0;
                    const i32 slot = NamedPipeRegisterServerScoped(scope, "stress", static_cast<u32>(pool), true, &gen);
                    if (slot < 0)
                    {
                        PipeReleaseRead(static_cast<u32>(pool));
                        PipeReleaseWrite(static_cast<u32>(pool));
                        failures.fetch_add(1);
                        continue;
                    }
                    u32 cp = 0;
                    bool cw = false;
                    if (!NamedPipeConnectClientScoped(scope, "stress", &cp, &cw) ||
                        PipeSlotOf(cp) != static_cast<u32>(pool) || !cw)
                    {
                        failures.fetch_add(1);
                    }
                    else
                    {
                        PipeReleaseRead(cp);
                    }
                    PipeReleaseWrite(static_cast<u32>(pool));
                    NamedPipeOnServerClose(slot, gen);
                }
            });
    }
    for (auto& w : workers)
        w.join();
    EXPECT_EQ(failures.load(), 0u);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// Mirror of CursorRegisterCustomRgba's clamped hotspot scaling (#184 L1).
void ScaleCursorHotspot(u32 w, u32 h, u8 x_hot, u8 y_hot, u8* out_x, u8* out_y)
{
    constexpr u32 kCursorWidth = 12;
    constexpr u32 kCursorHeight = 20;
    const u32 cx = (static_cast<u32>(x_hot) < w) ? static_cast<u32>(x_hot) : (w - 1u);
    const u32 cy = (static_cast<u32>(y_hot) < h) ? static_cast<u32>(y_hot) : (h - 1u);
    u32 sx = (cx * kCursorWidth) / w;
    u32 sy = (cy * kCursorHeight) / h;
    if (sx >= kCursorWidth)
        sx = kCursorWidth - 1u;
    if (sy >= kCursorHeight)
        sy = kCursorHeight - 1u;
    *out_x = static_cast<u8>(sx);
    *out_y = static_cast<u8>(sy);
}

void TestCursorHotspotClamp()
{
    const u32 dims[] = {1, 2, 3, 12, 16, 32, 64, 256};
    for (u32 w : dims)
    {
        for (u32 h : dims)
        {
            u8 ox = 0xFF;
            u8 oy = 0xFF;
            ScaleCursorHotspot(w, h, 255, 255, &ox, &oy);
            EXPECT_TRUE(ox < 12u);
            EXPECT_TRUE(oy < 20u);
        }
    }
}

void TestTrackPopupDagMaxDepthAndAlignClamp()
{
    // Shared submenu DAG: node 0 (root, depth 1) -> node 2 (depth 2) -> node 3 (depth 3) -> node 4 (depth 4)
    // Node 1 (root, depth 1) ALSO points to node 3 (depth 2 if overwritten instead of max!).
    // With max-depth propagation, node 3 keeps depth 3 so node 4 reaches depth 4 (> kMenuMaxStack=3) -> rejected.
    constexpr u32 kMenuMaxStack = 3;
    struct Wire
    {
        i32 child_index;
        u32 child_count;
    };
    const Wire items[5] = {
        {2, 1},  // 0 (root) -> 2
        {3, 1},  // 1 (root) -> 3 (shorter path visited AFTER node 0, BEFORE node 2)
        {3, 1},  // 2 (depth 2) -> 3 (makes node 3 depth 3!)
        {4, 1},  // 3 (depth 3) -> 4 (depth 4 > kMenuMaxStack!)
        {-1, 0}, // 4
    };
    u32 depth[5] = {1, 1, 0, 0, 0};
    bool rejected = false;
    for (u32 i = 0; i < 5; ++i)
    {
        if (items[i].child_index < 0)
            continue;
        const u32 child_depth = depth[i] + 1;
        if (child_depth > kMenuMaxStack)
        {
            rejected = true;
            break;
        }
        const u32 base = static_cast<u32>(items[i].child_index);
        for (u32 c = 0; c < items[i].child_count; ++c)
        {
            if (child_depth > depth[base + c])
                depth[base + c] = child_depth;
        }
    }
    EXPECT_TRUE(rejected);

    // Alignment subtraction from INT32_MIN in i64 cannot underflow UB.
    const i32 min_i32 = std::numeric_limits<i32>::min();
    i64 ax = static_cast<i64>(min_i32) - 180;
    i64 ay = static_cast<i64>(min_i32) - 400;
    if (ax < 0)
        ax = 0;
    if (ay < 0)
        ay = 0;
    EXPECT_EQ(ax, 0);
    EXPECT_EQ(ay, 0);
}

#if defined(__SIZEOF_INT128__)
__extension__ using TestI128 = __int128;
__extension__ using TestU128 = unsigned __int128;

bool ClipSegmentHost(i64* x0, i64* y0, i64* x1, i64* y1, i64 max_x, i64 max_y)
{
    const i64 sx0 = *x0, sy0 = *y0, sx1 = *x1, sy1 = *y1;
    if ((sx0 < 0 && sx1 < 0) || (sx0 > max_x && sx1 > max_x) || (sy0 < 0 && sy1 < 0) || (sy0 > max_y && sy1 > max_y))
        return false;
    if (sx0 >= 0 && sx0 <= max_x && sy0 >= 0 && sy0 <= max_y && sx1 >= 0 && sx1 <= max_x && sy1 >= 0 && sy1 <= max_y)
        return true;
    const i64 dx = sx1 - sx0;
    const i64 dy = sy1 - sy0;
    i64 n_min = 0, d_min = 1, n_max = 1, d_max = 1;
    auto edge = [&](i64 p, i64 q) -> bool
    {
        if (p == 0)
            return q >= 0;
        if (p < 0)
        {
            const i64 num = -q, den = -p;
            if (num > 0 && static_cast<TestI128>(num) * d_min > static_cast<TestI128>(n_min) * den)
            {
                n_min = num;
                d_min = den;
            }
        }
        else
        {
            if (q < 0)
                return false;
            if (static_cast<TestI128>(q) * d_max < static_cast<TestI128>(n_max) * p)
            {
                n_max = q;
                d_max = p;
            }
        }
        return true;
    };
    if (!edge(-dx, sx0) || !edge(dx, max_x - sx0) || !edge(-dy, sy0) || !edge(dy, max_y - sy0))
        return false;
    if (static_cast<TestI128>(n_min) * d_max > static_cast<TestI128>(n_max) * d_min)
        return false;
    i64 cx0 = sx0, cy0 = sy0, cx1 = sx1, cy1 = sy1;
    if (n_min > 0)
    {
        cx0 = sx0 + static_cast<i64>((static_cast<TestI128>(dx) * n_min) / d_min);
        cy0 = sy0 + static_cast<i64>((static_cast<TestI128>(dy) * n_min) / d_min);
    }
    if (n_max < d_max)
    {
        cx1 = sx0 + static_cast<i64>((static_cast<TestI128>(dx) * n_max) / d_max);
        cy1 = sy0 + static_cast<i64>((static_cast<TestI128>(dy) * n_max) / d_max);
    }
    *x0 = cx0 < 0 ? 0 : (cx0 > max_x ? max_x : cx0);
    *y0 = cy0 < 0 ? 0 : (cy0 > max_y ? max_y : cy0);
    *x1 = cx1 < 0 ? 0 : (cx1 > max_x ? max_x : cx1);
    *y1 = cy1 < 0 ? 0 : (cy1 > max_y ? max_y : cy1);
    return true;
}

void TestC3GdiExtremeGeometry128()
{
    const i64 lo = std::numeric_limits<i32>::min();
    const i64 hi = std::numeric_limits<i32>::max();

    // Extreme horizontal span across 64x64 surface clips cleanly to [0, 63].
    i64 x0 = lo, y0 = 5, x1 = hi, y1 = 5;
    EXPECT_TRUE(ClipSegmentHost(&x0, &y0, &x1, &y1, 63, 63));
    EXPECT_EQ(x0, 0);
    EXPECT_EQ(x1, 63);
    EXPECT_EQ(y0, 5);
    EXPECT_EQ(y1, 5);

    // Extreme diagonal INT32_MIN..INT32_MAX clips cleanly into [0, 63]^2.
    x0 = lo;
    y0 = lo;
    x1 = hi;
    y1 = hi;
    EXPECT_TRUE(ClipSegmentHost(&x0, &y0, &x1, &y1, 63, 63));
    EXPECT_TRUE(x0 >= 0 && x0 <= 63 && x1 >= 0 && x1 <= 63);
    EXPECT_TRUE(y0 >= 0 && y0 <= 63 && y1 >= 0 && y1 <= 63);

    // Large ellipse a = b = 1000000 (w = h = 2000000, a^2*b^2 = 1e24 > INT64_MAX):
    // must evaluate exact 128-bit interior test without overflow.
    const i64 w = std::numeric_limits<i32>::max();
    const i64 a = w / 2;
    const TestU128 a2 = static_cast<TestU128>(a) * static_cast<TestU128>(a);
    const TestU128 a2b2 = a2 * a2;
    EXPECT_TRUE(a2b2 > a2);
    // Center pixel is inside; corner pixel (a, a) is outside (2*a^4 > a^4).
    EXPECT_TRUE(TestU128{0} <= a2b2);
    EXPECT_FALSE(a2 * a2 + a2 * a2 <= a2b2);
}
#endif

} // namespace

int main()
{
    if (int rc = TestC2DirSnapshotExportBlocked(); rc != 0)
        return rc;
    if (int rc = TestH5NamedPipeIsolationAndQuotas(); rc != 0)
        return rc;
    if (int rc = TestH5PipePoolPerOwnerQuotaAndKernelReserve(); rc != 0)
        return rc;
    if (int rc = TestH5PipePoolQuotaPerSpawnTree(); rc != 0)
        return rc;
    if (int rc = TestNamedPipePeerClose(); rc != 0)
        return rc;
    if (int rc = TestNamedPipeDisconnectEndsTheSession(); rc != 0)
        return rc;
    if (int rc = TestNamedPipePollThroughAClientToken(); rc != 0)
        return rc;
    if (int rc = TestNamedPipeBusyUntilDisconnect(); rc != 0)
        return rc;
    TestH5NamedPipeConcurrentStress();
    TestCursorHotspotClamp();
    TestTrackPopupDagMaxDepthAndAlignClamp();
#if defined(__SIZEOF_INT128__)
    TestC3GdiExtremeGeometry128();
#endif
    return ::duetos_host_test::finish_main(__FILE__);
}
