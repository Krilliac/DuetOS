// SPDX-License-Identifier: MIT
//
// Hosted unit tests for Wave 25 Track 01:
//   - FL-10 Concurrent Domain Teardown race fix (barrier-synchronized double-destroy
//     + multi-threaded create/map/info/destroy churn on Intel VT-d & AMD-Vi)
//   - BootSafetyPolicy `iommu=intremap` opt-in parsing & orthogonality
//   - Live VT-d Interrupt Remapping activation (IRTA_REG / GCMD.SIRTP / QI / global IEC
//     invalidation / GCMD.IRE / GCMD.CFI + fail-closed ECAP.IR=0 / ECAP.QI=0)
//   - Live AMD-Vi Interrupt Remapping activation (DTE IV/IntTabLen/IntTableRootPtr +
//     INVALIDATE_DEVTAB_ENTRY + INVALIDATE_INTERRUPT_TABLE + COMPLETION_WAIT + fail-closed)
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/core/boot_safety_policy.h
//   - kernel/drivers/iommu/iommu.cpp
//   - kernel/drivers/iommu/vtd.cpp
//   - kernel/drivers/iommu/vtd_paging.cpp
//   - kernel/drivers/iommu/amdvi.cpp
//   - kernel/drivers/iommu/dmar.cpp
//   - kernel/drivers/iommu/ivrs.cpp

#include "host_test_helper.h"

#undef ASSERT_TRUE
#define ASSERT_TRUE(cond)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, #cond);                        \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/amdvi_regs.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "drivers/iommu/vtd_regs.h"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace duetos::core
{
void Panic(const char*, const char*)
{
    std::abort();
}
void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;

// Compile-time constexpr proofs for BootSafetyPolicyParse `iommu=intremap`.
static_assert(!duetos::core::BootSafetyPolicyParse(nullptr).iommu_intremap);
static_assert(!duetos::core::BootSafetyPolicyParse("").iommu_intremap);
static_assert(!duetos::core::BootSafetyPolicyParse("iommu=strict").iommu_intremap);
static_assert(duetos::core::BootSafetyPolicyParse("iommu=intremap").iommu_intremap);
static_assert(duetos::core::BootSafetyPolicyParse("iommu=intremap").iommu_mode == duetos::core::BootIommuMode::Default);
static_assert(!duetos::core::BootSafetyPolicyParse("iommu=intremap").iommu_explicit);
static_assert(duetos::core::BootSafetyPolicyParse("iommu=strict iommu=intremap").iommu_mode ==
              duetos::core::BootIommuMode::Strict);
static_assert(duetos::core::BootSafetyPolicyParse("iommu=strict iommu=intremap").iommu_intremap);
static_assert(duetos::core::BootSafetyPolicyParse("iommu=intremap iommu=passthrough").iommu_mode ==
              duetos::core::BootIommuMode::Passthrough);
static_assert(duetos::core::BootSafetyPolicyParse("hw-safe=1 iommu=intremap").iommu_mode ==
              duetos::core::BootIommuMode::Off);
static_assert(duetos::core::BootSafetyPolicyParse("hw-safe=1 iommu=intremap").iommu_intremap);
static_assert(!duetos::core::BootSafetyPolicyParse("iommu=intremap=1 xiommu=intremap").iommu_intremap);

class ReusableBarrier
{
  public:
    explicit ReusableBarrier(u32 parties) : parties_(parties) {}

    void ArriveAndWait()
    {
        std::unique_lock<std::mutex> lock(mu_);
        const u32 gen = generation_;
        ++arrived_;
        if (arrived_ == parties_)
        {
            arrived_ = 0u;
            ++generation_;
            cv_.notify_all();
        }
        else
        {
            cv_.wait(lock, [this, gen]() { return generation_ != gen; });
        }
    }

  private:
    std::mutex mu_;
    std::condition_variable cv_;
    u32 parties_ = 0u;
    u32 arrived_ = 0u;
    u32 generation_ = 0u;
};

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4324) // structure was padded due to alignas(4096)
#endif
struct ThreadSafeFramePool
{
    static constexpr u32 kMaxFrames = 512u;
    static constexpr u64 kBasePhys = 0x0000000010000000ULL;

    std::mutex mu;
    alignas(4096) std::array<std::array<u8, 4096>, kMaxFrames> frames{};
    std::array<bool, kMaxFrames> in_use{};
    u32 alloc_count = 0u;
    u32 free_count = 0u;
    u32 live_count = 0u;

    void Reset()
    {
        std::lock_guard<std::mutex> guard(mu);
        alloc_count = 0u;
        free_count = 0u;
        live_count = 0u;
        in_use.fill(false);
        for (auto& f : frames)
            f.fill(0u);
    }

    u32 LiveCount()
    {
        std::lock_guard<std::mutex> guard(mu);
        return live_count;
    }

    u32 FreeCount()
    {
        std::lock_guard<std::mutex> guard(mu);
        return free_count;
    }

    static u64 Alloc(void* ctx)
    {
        auto* self = static_cast<ThreadSafeFramePool*>(ctx);
        std::lock_guard<std::mutex> guard(self->mu);
        for (u32 i = 0u; i < kMaxFrames; ++i)
        {
            if (!self->in_use[i])
            {
                self->in_use[i] = true;
                self->frames[i].fill(0u);
                ++self->alloc_count;
                ++self->live_count;
                return kBasePhys + static_cast<u64>(i) * 4096ULL;
            }
        }
        return 0ULL;
    }

    static void Free(void* ctx, u64 phys)
    {
        auto* self = static_cast<ThreadSafeFramePool*>(ctx);
        std::lock_guard<std::mutex> guard(self->mu);
        if (phys < kBasePhys)
            std::abort();
        const u64 off = phys - kBasePhys;
        const u32 idx = static_cast<u32>(off / 4096ULL);
        if (idx >= kMaxFrames || !self->in_use[idx])
            std::abort(); // catches any double-free immediately
        self->in_use[idx] = false;
        ++self->free_count;
        --self->live_count;
    }

    static void* PhysToVirt(void* ctx, u64 phys)
    {
        auto* self = static_cast<ThreadSafeFramePool*>(ctx);
        if (phys < kBasePhys)
            std::abort();
        const u64 off = phys - kBasePhys;
        const u32 idx = static_cast<u32>(off / 4096ULL);
        if (idx >= kMaxFrames)
            std::abort();
        return self->frames[idx].data() + (off & 0xFFFULL);
    }

    PageTableMemOps Ops()
    {
        PageTableMemOps ops{};
        ops.alloc_frame = &ThreadSafeFramePool::Alloc;
        ops.free_frame = &ThreadSafeFramePool::Free;
        ops.phys_to_virt = &ThreadSafeFramePool::PhysToVirt;
        ops.ctx = this;
        return ops;
    }
};
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

u32 ReadU32(const u8* buf, u32 off)
{
    u32 v = 0u;
    std::memcpy(&v, buf + off, sizeof(v));
    return v;
}

u64 ReadU64(const u8* buf, u32 off)
{
    u64 v = 0ULL;
    std::memcpy(&v, buf + off, sizeof(v));
    return v;
}

void WriteU32(u8* buf, u32 off, u32 v)
{
    std::memcpy(buf + off, &v, sizeof(v));
}

void WriteU64(u8* buf, u32 off, u64 v)
{
    std::memcpy(buf + off, &v, sizeof(v));
}

void ResetAllHostState()
{
    IommuResetForHostTest();
    VtdResetForHostTest();
    AmdViResetForHostTest();
    DmarResetForHostTest();
    IvrsResetForHostTest();
}

// ---------------------------------------------------------------------------
// 1. BootSafetyPolicy `iommu=intremap` parsing & cached getter
// ---------------------------------------------------------------------------

void TestBootSafetyPolicyIntremap()
{
    using namespace duetos::core;

    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("boot=desktop autologin=1");
        EXPECT_FALSE(p.iommu_intremap);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Default);
        EXPECT_FALSE(p.iommu_explicit);
    }
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("  boot=tty\tiommu=intremap\r\n");
        EXPECT_TRUE(p.iommu_intremap);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Default);
        EXPECT_FALSE(p.iommu_explicit);
    }
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("iommu=intremap iommu=strict");
        EXPECT_TRUE(p.iommu_intremap);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Strict);
        EXPECT_TRUE(p.iommu_explicit);
    }
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("iommu=passthrough iommu=intremap");
        EXPECT_TRUE(p.iommu_intremap);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Passthrough);
        EXPECT_TRUE(p.iommu_explicit);
    }
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("iommu=off iommu=intremap");
        EXPECT_TRUE(p.iommu_intremap);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Off);
        EXPECT_TRUE(p.iommu_explicit);
    }
    {
        const BootSafetyPolicy p = BootSafetyPolicyParse("hw-safe=1 iommu=intremap");
        EXPECT_TRUE(p.safe_mode);
        EXPECT_TRUE(p.iommu_intremap);
        EXPECT_EQ(p.iommu_mode, BootIommuMode::Off);
        EXPECT_FALSE(p.iommu_explicit);
    }
    {
        // Reject lookalikes / case mismatches / prefix or suffix spoofing.
        EXPECT_FALSE(BootSafetyPolicyParse("iommu=intremap=1").iommu_intremap);
        EXPECT_FALSE(BootSafetyPolicyParse("iommu=intremap=0").iommu_intremap);
        EXPECT_FALSE(BootSafetyPolicyParse("xiommu=intremap").iommu_intremap);
        EXPECT_FALSE(BootSafetyPolicyParse("iommu=intremap2").iommu_intremap);
        EXPECT_FALSE(BootSafetyPolicyParse("IOMMU=INTREMAP").iommu_intremap);
        EXPECT_FALSE(BootSafetyPolicyParse("intremap").iommu_intremap);
    }

    // Cached BootSafetyPolicyInit + BootIommuIntremapRequested().
    BootSafetyPolicyInit("boot=desktop iommu=strict iommu=intremap");
    EXPECT_TRUE(BootSafetyPolicyInitialized());
    EXPECT_TRUE(BootIommuIntremapRequested());
    EXPECT_EQ(BootIommuPolicy(), BootIommuMode::Strict);

    BootSafetyPolicyInit("boot=desktop iommu=strict");
    EXPECT_FALSE(BootIommuIntremapRequested());
    EXPECT_EQ(BootIommuPolicy(), BootIommuMode::Strict);

    BootSafetyPolicyInit(nullptr);
    EXPECT_FALSE(BootIommuIntremapRequested());
    EXPECT_EQ(BootIommuPolicy(), BootIommuMode::Default);
}

// ---------------------------------------------------------------------------
// 2. FL-10 Concurrent Double-Destroy & Create/Destroy Churn (Intel VT-d)
// ---------------------------------------------------------------------------

void TestFl10ConcurrentDoubleDestroyAndChurnVtd()
{
    using namespace duetos::drivers::iommu::vtd;
    using namespace duetos::drivers::iommu::vtd_paging;

    ResetAllHostState();

    static ThreadSafeFramePool pool;
    pool.Reset();
    const PageTableMemOps ops = pool.Ops();

    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_pt = true;
    bcfg.hw_supports_39bit = true;
    bcfg.hw_supports_48bit = true;
    auto st_r = VtdPagingBuildWithOps(ops, bcfg);
    ASSERT_TRUE(st_r.has_value());
    VtdPagingState st = st_r.value();

    alignas(8) std::array<u8, 0x1000> fake_mmio{};
    WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = fake_mmio.data();
    vinfo.cap_raw = kCapDrd | kCapDwd;
    vinfo.iotlb_register_offset = 0x800u;
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(vinfo));

    IommuAttachVtdHostBackend(ops, &st);
    IommuSetPolicyMode(IommuPolicyMode::Strict);

    const u32 baseline_live_frames = pool.LiveCount();

    // A. Barrier-synchronized concurrent double-destroy across 64 iterations:
    //    exactly one thread must succeed, the other must get NotFound, and
    //    backend teardown must execute strictly once per domain.
    constexpr u32 kDoubleDestroyRounds = 64u;
    for (u32 round = 0u; round < kDoubleDestroyRounds; ++round)
    {
        u16 dom_id = 0u;
        ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 4u, 0u, &dom_id).has_value());
        ASSERT_TRUE(
            IommuMapDeviceRange(dom_id, 0x00200000ULL, 0x01000000ULL, 0x2000ULL, kIommuPermReadWrite).has_value());

        const u64 destroy_calls_before = IommuHostBackendDestroyCountForTest();
        const u32 frees_before = pool.FreeCount();

        ReusableBarrier start_barrier(2u);
        std::array<core::Result<void>, 2> results = {
            core::Err{core::ErrorCode::Unknown},
            core::Err{core::ErrorCode::Unknown},
        };

        auto worker = [&](u32 idx)
        {
            start_barrier.ArriveAndWait();
            results[idx] = IommuDestroyDeviceDomain(dom_id, IommuDetachMode::FailClosed);
        };

        std::thread t0(worker, 0u);
        std::thread t1(worker, 1u);
        t0.join();
        t1.join();

        const u32 ok_count = (results[0].has_value() ? 1u : 0u) + (results[1].has_value() ? 1u : 0u);
        const u32 not_found_count =
            ((!results[0].has_value() && results[0].error() == core::ErrorCode::NotFound) ? 1u : 0u) +
            ((!results[1].has_value() && results[1].error() == core::ErrorCode::NotFound) ? 1u : 0u);

        EXPECT_EQ(ok_count, 1u);
        EXPECT_EQ(not_found_count, 1u);
        EXPECT_EQ(IommuHostBackendDestroyCountForTest(), destroy_calls_before + 1ULL);
        EXPECT_TRUE(pool.FreeCount() > frees_before);

        IommuDomainInfo info{};
        EXPECT_FALSE(IommuGetDeviceDomainInfo(dom_id, &info));
    }

    // B. Multi-threaded create / map / get-info / concurrent-destroy churn:
    //    4 worker threads cycling distinct BDFs while racing a second destroyer
    //    thread against each created handle. Proves slot reuse and backend ID
    //    reuse never collide or double-free.
    constexpr u32 kWorkers = 4u;
    constexpr u32 kChurnIters = 32u;
    std::atomic<u32> total_created{0u};
    std::atomic<u32> total_destroyed_ok{0u};
    std::atomic<u32> total_destroyed_nf{0u};
    std::atomic<u32> unexpected_errors{0u};

    const u64 churn_destroy_before = IommuHostBackendDestroyCountForTest();

    std::vector<std::thread> threads;
    threads.reserve(kWorkers);
    for (u32 w = 0u; w < kWorkers; ++w)
    {
        threads.emplace_back(
            [w, &total_created, &total_destroyed_ok, &total_destroyed_nf, &unexpected_errors]()
            {
                const u8 bus = static_cast<u8>(2u + w);
                for (u32 iter = 0u; iter < kChurnIters; ++iter)
                {
                    const u8 dev = static_cast<u8>(iter & 0x7u);
                    u16 dom_id = 0u;
                    auto cr = IommuCreateDeviceDomain(0u, bus, dev, 0u, &dom_id);
                    if (!cr.has_value())
                    {
                        unexpected_errors.fetch_add(1u, std::memory_order_relaxed);
                        continue;
                    }
                    total_created.fetch_add(1u, std::memory_order_relaxed);

                    const u64 iova =
                        0x00400000ULL + static_cast<u64>(w) * 0x100000ULL + static_cast<u64>(iter) * 0x1000ULL;
                    auto mr = IommuMapDeviceRange(dom_id, iova, 0x02000000ULL, 0x1000ULL, kIommuPermReadWrite);
                    if (!mr.has_value())
                        unexpected_errors.fetch_add(1u, std::memory_order_relaxed);

                    IommuDomainInfo dinfo{};
                    if (!IommuGetDeviceDomainInfo(dom_id, &dinfo) || dinfo.domain_id != dom_id)
                        unexpected_errors.fetch_add(1u, std::memory_order_relaxed);

                    auto ur = IommuUnmapDeviceRange(dom_id, iova, 0x1000ULL);
                    if (!ur.has_value())
                        unexpected_errors.fetch_add(1u, std::memory_order_relaxed);

                    // Race two destroys on this domain (one inline, one helper thread).
                    ReusableBarrier pair_barrier(2u);
                    core::Result<void> r_other = core::Err{core::ErrorCode::Unknown};
                    std::thread racer(
                        [&]()
                        {
                            pair_barrier.ArriveAndWait();
                            r_other = IommuDestroyDeviceDomain(dom_id, IommuDetachMode::RestoreDefault);
                        });
                    pair_barrier.ArriveAndWait();
                    auto r_self = IommuDestroyDeviceDomain(dom_id, IommuDetachMode::RestoreDefault);
                    racer.join();

                    const auto tally = [&](const core::Result<void>& res)
                    {
                        if (res.has_value())
                            total_destroyed_ok.fetch_add(1u, std::memory_order_relaxed);
                        else if (res.error() == core::ErrorCode::NotFound)
                            total_destroyed_nf.fetch_add(1u, std::memory_order_relaxed);
                        else
                            unexpected_errors.fetch_add(1u, std::memory_order_relaxed);
                    };
                    tally(r_self);
                    tally(r_other);
                }
            });
    }
    for (auto& th : threads)
        th.join();

    const u32 expected_ops = kWorkers * kChurnIters;
    EXPECT_EQ(unexpected_errors.load(), 0u);
    EXPECT_EQ(total_created.load(), expected_ops);
    EXPECT_EQ(total_destroyed_ok.load(), expected_ops);
    EXPECT_EQ(total_destroyed_nf.load(), expected_ops);
    EXPECT_EQ(IommuHostBackendDestroyCountForTest(), churn_destroy_before + static_cast<u64>(expected_ops));

    // All isolated SLPT frames reclaimed; only shared root/bus context tables remain.
    EXPECT_TRUE(pool.LiveCount() <= baseline_live_frames + 1u + kWorkers);

    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 3. FL-10 Concurrent Double-Destroy (AMD-Vi backend)
// ---------------------------------------------------------------------------

void TestFl10ConcurrentDoubleDestroyAmdVi()
{
    using namespace duetos::drivers::iommu::amdvi;

    ResetAllHostState();

    static ThreadSafeFramePool pool;
    pool.Reset();
    const PageTableMemOps ops = pool.Ops();

    alignas(32) std::array<AmdViDte, 128> dte_tab{};
    AmdViPagingBuildConfig acfg{};
    acfg.policy = IommuPolicyMode::Strict;
    auto ast_r = AmdViPagingBuildWithOps(ops, dte_tab.data(), 0x0000000020000000ULL,
                                         static_cast<u32>(dte_tab.size() * sizeof(AmdViDte)), acfg);
    ASSERT_TRUE(ast_r.has_value());
    const AmdViPagingState ast = ast_r.value();

    alignas(16) std::array<u8, kMmioWindowBytes> amd_mmio{};
    static AmdViCommandRing4K cmd_ring;
    for (u32 i = 0u; i < kRing4KEntries; ++i)
        cmd_ring.entries[i] = AmdViCommand{};
    u64 cw_word = 0ULL;

    AmdViIommuInfo ainfo{};
    ainfo.register_base_phys = 0xFEB80000ULL;
    ainfo.register_mmio = amd_mmio.data();
    ainfo.cmd_buf_virt = &cmd_ring;
    ainfo.completion_phys = 0x0000000010600000ULL;
    ainfo.completion_virt = &cw_word;
    ainfo.enabled = true;

    IommuAttachAmdViHostBackend(ops, dte_tab.data(), 128u, &ast, nullptr, 0u, &ainfo);
    IommuSetPolicyMode(IommuPolicyMode::Strict);

    const u32 baseline_live = pool.LiveCount();

    for (u32 round = 0u; round < 32u; ++round)
    {
        // Keep CmdHead tracking CmdTail so the 256-entry ring never fills across rounds.
        WriteU64(amd_mmio.data(), kRegCmdHead, static_cast<u64>(ainfo.cmd_tail_offset));

        u16 dom_id = 0u;
        ASSERT_TRUE(IommuCreateDeviceDomain(0u, 0u, 2u, 0u, &dom_id).has_value());
        ASSERT_TRUE(
            IommuMapDeviceRange(dom_id, 0x00400000ULL, 0x03000000ULL, 0x1000ULL, kIommuPermReadWrite).has_value());

        const u64 calls_before = IommuHostBackendDestroyCountForTest();
        const u32 tail_before = ainfo.cmd_tail_offset;

        ReusableBarrier barrier(2u);
        std::array<core::Result<void>, 2> results = {
            core::Err{core::ErrorCode::Unknown},
            core::Err{core::ErrorCode::Unknown},
        };
        auto worker = [&](u32 idx)
        {
            barrier.ArriveAndWait();
            results[idx] = IommuDestroyDeviceDomain(dom_id, IommuDetachMode::FailClosed);
        };
        std::thread t0(worker, 0u);
        std::thread t1(worker, 1u);
        t0.join();
        t1.join();

        const u32 ok_count = (results[0].has_value() ? 1u : 0u) + (results[1].has_value() ? 1u : 0u);
        const u32 nf_count = ((!results[0].has_value() && results[0].error() == core::ErrorCode::NotFound) ? 1u : 0u) +
                             ((!results[1].has_value() && results[1].error() == core::ErrorCode::NotFound) ? 1u : 0u);
        EXPECT_EQ(ok_count, 1u);
        EXPECT_EQ(nf_count, 1u);
        EXPECT_EQ(IommuHostBackendDestroyCountForTest(), calls_before + 1ULL);

        // Exactly 1 destroy flush = 3 commands (InvalidateDevtab + InvalidatePages + CompletionWait = 48 bytes).
        const u32 delta = (ainfo.cmd_tail_offset + kRing4KBytes - tail_before) % kRing4KBytes;
        EXPECT_EQ(delta, 48u);
        EXPECT_EQ(pool.LiveCount(), baseline_live);
    }

    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 4. Live VT-d Interrupt Remapping Activation & Fail-Closed Tests
// ---------------------------------------------------------------------------

void TestVtdLiveIntrRemapActivationAndFailClosed()
{
    using namespace duetos::drivers::iommu::vtd;

    ResetAllHostState();

    alignas(4096) static std::array<VtdQiDescriptor, kVtdQiRingEntries> qi_ring{};
    u32 qi_status = 0u;
    constexpr u64 kIrtPhys = 0x0000000022000000ULL;
    constexpr u64 kIqPhys = 0x0000000022100000ULL;
    constexpr u64 kStatusPhys = 0x0000000022101000ULL;

    VtdIntrRemapHwConfig hw_cfg{};
    hw_cfg.irt_phys = kIrtPhys;
    hw_cfg.irt_entries = kVtdDefaultIrteEntries;
    hw_cfg.enable_x2apic_eime = false;
    hw_cfg.allow_compat_format = true;
    hw_cfg.iq_phys = kIqPhys;
    hw_cfg.iq_virt = qi_ring.data();
    hw_cfg.qi_status_phys = kStatusPhys;
    hw_cfg.qi_status_virt = &qi_status;

    // A. Fail closed with ZERO MMIO writes when ECAP.IR == 0.
    {
        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        fake_mmio.fill(0xA5u);
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        const std::array<u8, 0x1000> snapshot = fake_mmio;

        VtdIommuInfo no_ir{};
        no_ir.register_base_phys = 0xFED90000ULL;
        no_ir.register_mmio = fake_mmio.data();
        no_ir.intr_remap = false;
        no_ir.queued_invalidation = true;

        auto r = VtdProgramIntrRemapOnMmio(no_ir, hw_cfg, /*wait_hw_ready=*/false);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(std::memcmp(fake_mmio.data(), snapshot.data(), fake_mmio.size()), 0);
    }

    // B. Fail closed with ZERO MMIO writes when ECAP.QI == 0.
    {
        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        fake_mmio.fill(0x5Au);
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        const std::array<u8, 0x1000> snapshot = fake_mmio;

        VtdIommuInfo no_qi{};
        no_qi.register_base_phys = 0xFED90000ULL;
        no_qi.register_mmio = fake_mmio.data();
        no_qi.intr_remap = true;
        no_qi.queued_invalidation = false;

        auto r = VtdProgramIntrRemapOnMmio(no_qi, hw_cfg, /*wait_hw_ready=*/false);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(std::memcmp(fake_mmio.data(), snapshot.data(), fake_mmio.size()), 0);
    }

    // C. Fail closed with ZERO MMIO writes when EIME=1 requested without ECAP.EIM.
    {
        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        const std::array<u8, 0x1000> snapshot = fake_mmio;

        VtdIommuInfo no_eim{};
        no_eim.register_base_phys = 0xFED90000ULL;
        no_eim.register_mmio = fake_mmio.data();
        no_eim.intr_remap = true;
        no_eim.queued_invalidation = true;
        no_eim.extended_intr_mode = false;

        VtdIntrRemapHwConfig eim_cfg = hw_cfg;
        eim_cfg.enable_x2apic_eime = true;
        auto r = VtdProgramIntrRemapOnMmio(no_eim, eim_cfg, /*wait_hw_ready=*/false);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(std::memcmp(fake_mmio.data(), snapshot.data(), fake_mmio.size()), 0);
    }

    // D. Full VT-d IRTA + SIRTP + QI enable + global IEC + Wait + IRE + CFI on fake MMIO.
    {
        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        for (auto& d : qi_ring)
            d = VtdQiDescriptor{};
        qi_status = 0xDEADBEEFu;

        VtdIommuInfo vinfo{};
        vinfo.register_base_phys = 0xFED90000ULL;
        vinfo.register_mmio = fake_mmio.data();
        vinfo.intr_remap = true;
        vinfo.queued_invalidation = true;
        vinfo.extended_intr_mode = true;

        ASSERT_TRUE(VtdProgramIntrRemapOnMmio(vinfo, hw_cfg, /*wait_hw_ready=*/false).has_value());
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIrta), kIrtPhys | 7ULL);
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIqa), kIqPhys);
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIqt), 32ULL);
        EXPECT_EQ(ReadU32(fake_mmio.data(), kRegGcmd), kGcmdTe | kGcmdQie | kGcmdIre | kGcmdCfi);

        // Slot 0 = global IEC invalidation; Slot 1 = QI Wait descriptor with SW + FN.
        EXPECT_EQ(qi_ring[0].lo, kVtdQiTypeIecInvalidate);
        EXPECT_EQ(qi_ring[0].hi, 0ULL);
        EXPECT_EQ(qi_ring[1].lo & 0xFULL, kVtdQiTypeWait);
        EXPECT_NE(qi_ring[1].lo & (kVtdQiWaitSw | kVtdQiWaitFn), 0ULL);
        EXPECT_EQ(qi_ring[1].lo >> 32u, static_cast<u64>(kVtdQiWaitMagic));
        EXPECT_EQ(qi_ring[1].hi, kStatusPhys);
        EXPECT_EQ(qi_status, 0u); // zeroed before ringing IQT
    }

    // E. x2APIC EIME=1 mode sets IRTA.EIME and never asserts GCMD.CFI.
    {
        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        VtdIommuInfo vinfo{};
        vinfo.register_base_phys = 0xFED90000ULL;
        vinfo.register_mmio = fake_mmio.data();
        vinfo.intr_remap = true;
        vinfo.queued_invalidation = true;
        vinfo.extended_intr_mode = true;

        VtdIntrRemapHwConfig eim_cfg = hw_cfg;
        eim_cfg.enable_x2apic_eime = true;
        ASSERT_TRUE(VtdProgramIntrRemapOnMmio(vinfo, eim_cfg, /*wait_hw_ready=*/false).has_value());
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIrta), kIrtPhys | kVtdIrtaEime | 7ULL);
        EXPECT_EQ(ReadU32(fake_mmio.data(), kRegGcmd), kGcmdTe | kGcmdQie | kGcmdIre);
    }

    // F. Bounded timeout when GSTS.IRTPS never acknowledges SIRTP (wait_hw_ready=true).
    {
        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        VtdIommuInfo vinfo{};
        vinfo.register_base_phys = 0xFED90000ULL;
        vinfo.register_mmio = fake_mmio.data();
        vinfo.intr_remap = true;
        vinfo.queued_invalidation = true;

        auto r = VtdProgramIntrRemapOnMmio(vinfo, hw_cfg, /*wait_hw_ready=*/true);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_EQ(ReadU32(fake_mmio.data(), kRegGcmd) & kGcmdIre, 0u);
    }

    // G. Pre-ready wait_hw_ready=true completion + BIOS pre-enabled foreign QI ring reprogram.
    {
        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps | kGstsIrtps | kGstsQies | kGstsIres | kGstsCfis);
        WriteU64(fake_mmio.data(), kVtdRegIqa, kIqPhys);
        WriteU64(fake_mmio.data(), kVtdRegIqt, 0ULL);
        WriteU64(fake_mmio.data(), kVtdRegIqh, 16ULL); // matches single global IEC descriptor tail
        // Passive MMIO with IRES=1 latched: IRTA already holds OUR table, so
        // this is a re-activation, not firmware IR on a foreign table (which
        // must first be disabled -- see TestVtdFirmwareIrDisabledBeforeReprogram;
        // a static IRES=1 would then time out, correctly).
        WriteU64(fake_mmio.data(), kVtdRegIrta, kIrtPhys | 7ULL);

        VtdIommuInfo vinfo{};
        vinfo.register_base_phys = 0xFED90000ULL;
        vinfo.register_mmio = fake_mmio.data();
        vinfo.intr_remap = true;
        vinfo.queued_invalidation = true;

        VtdIntrRemapHwConfig no_sw_cfg = hw_cfg;
        no_sw_cfg.qi_status_virt = nullptr;
        no_sw_cfg.qi_status_phys = 0ULL;
        ASSERT_TRUE(VtdProgramIntrRemapOnMmio(vinfo, no_sw_cfg, /*wait_hw_ready=*/true).has_value());
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIqt), 16ULL);

        // Foreign BIOS QI ring gets reprogrammed cleanly when wait_hw_ready=false.
        WriteU64(fake_mmio.data(), kVtdRegIqa, 0x00000000DEAD0000ULL);
        WriteU64(fake_mmio.data(), kVtdRegIqt, 0x80ULL);
        ASSERT_TRUE(VtdProgramIntrRemapOnMmio(vinfo, hw_cfg, /*wait_hw_ready=*/false).has_value());
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIqa), kIqPhys);
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIqt), 32ULL);

        // FL-11 regression: when GSTS.IRES never acknowledges (wait_hw_ready=true),
        // activation MUST fail closed with Timeout; when GSTS.IRTPS|QIES|IRES all
        // acknowledge without GSTS.CFIS (matching QEMU intel-iommu vIOMMU),
        // GCMD.CFI is still written for real silicon and activation succeeds cleanly.
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps | kGstsIrtps | kGstsQies);
        WriteU64(fake_mmio.data(), kVtdRegIqa, kIqPhys);
        WriteU64(fake_mmio.data(), kVtdRegIqt, 0ULL);
        WriteU64(fake_mmio.data(), kVtdRegIqh, 16ULL);
        auto no_ires_r = VtdProgramIntrRemapOnMmio(vinfo, no_sw_cfg, /*wait_hw_ready=*/true);
        EXPECT_FALSE(no_ires_r.has_value());
        EXPECT_EQ(no_ires_r.error(), core::ErrorCode::Timeout);

        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps | kGstsIrtps | kGstsQies | kGstsIres);
        WriteU64(fake_mmio.data(), kVtdRegIqt, 0ULL);
        WriteU64(fake_mmio.data(), kVtdRegIqh, 16ULL);
        ASSERT_TRUE(VtdProgramIntrRemapOnMmio(vinfo, no_sw_cfg, /*wait_hw_ready=*/true).has_value());
        EXPECT_EQ(ReadU32(fake_mmio.data(), kRegGcmd), kGcmdTe | kGcmdQie | kGcmdIre | kGcmdCfi);
    }

    // H. Unified facade gating: opt-in required, Policy::Off blocks, ECAP.IR=0 fails closed,
    //    and opt-in on IR-capable VT-d activates & auto-attaches live VtdIntrRemapTable!
    {
        ResetAllHostState();

        alignas(8) std::array<u8, 0x1000> fake_mmio{};
        WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        const std::array<u8, 0x1000> clean_snapshot = fake_mmio;

        VtdIommuInfo vinfo{};
        vinfo.register_base_phys = 0xFED90000ULL;
        vinfo.register_mmio = fake_mmio.data();
        vinfo.intr_remap = true;
        vinfo.queued_invalidation = true;
        ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(vinfo));

        // 1) Default (iommu=intremap NOT requested) -> Unsupported, ZERO MMIO writes.
        EXPECT_FALSE(IommuIntrRemapRequested());
        EXPECT_FALSE(IommuIntrRemapActive());
        EXPECT_EQ(IommuEnableIntrRemapAtBoot().error(), core::ErrorCode::Unsupported);
        EXPECT_FALSE(IommuIntrRemapActive());
        EXPECT_EQ(std::memcmp(fake_mmio.data(), clean_snapshot.data(), fake_mmio.size()), 0);

        // 2) Policy::Off even with intremap requested -> Unsupported, ZERO MMIO writes.
        IommuSetPolicyMode(IommuPolicyMode::Off);
        IommuSetIntrRemapRequested(true);
        EXPECT_TRUE(IommuIntrRemapRequested());
        EXPECT_EQ(IommuEnableIntrRemapAtBoot().error(), core::ErrorCode::Unsupported);
        EXPECT_FALSE(IommuIntrRemapActive());
        EXPECT_EQ(std::memcmp(fake_mmio.data(), clean_snapshot.data(), fake_mmio.size()), 0);

        // 3) Policy::Strict + intremap requested on ECAP.IR=0 unit -> Unsupported, ZERO MMIO writes.
        VtdResetForHostTest();
        VtdIommuInfo no_ir_unit = vinfo;
        no_ir_unit.intr_remap = false;
        ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(no_ir_unit));
        IommuSetPolicyMode(IommuPolicyMode::Strict);
        EXPECT_EQ(IommuEnableIntrRemapAtBoot().error(), core::ErrorCode::Unsupported);
        EXPECT_FALSE(IommuIntrRemapActive());
        EXPECT_EQ(std::memcmp(fake_mmio.data(), clean_snapshot.data(), fake_mmio.size()), 0);

        // 4) Policy::Strict + intremap requested on IR+QI unit -> activates & attaches live IRT!
        VtdResetForHostTest();
        ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(vinfo));
        IommuSetIntrRemapWaitHwForHostTest(false);
        ASSERT_TRUE(IommuEnableIntrRemapAtBoot().has_value());
        EXPECT_TRUE(IommuIntrRemapActive());
        EXPECT_TRUE(VtdIntrRemapActive());
        ASSERT_TRUE(VtdLiveIntrRemapTable() != nullptr);
        EXPECT_EQ(VtdLiveIntrRemapTable()->Capacity(), kVtdDefaultIrteEntries);
        EXPECT_EQ(ReadU64(fake_mmio.data(), kVtdRegIrta), VtdLiveIntrRemapTable()->IrtaReg());
        EXPECT_NE(ReadU32(fake_mmio.data(), kRegGcmd) & kGcmdIre, 0u);

        // Live table is already attached to unified facade: alloc & free work immediately!
        IommuIntrRemapRequest req{};
        req.source_id = 0x0108u;
        req.vector = 0x62u;
        req.dest_apic_id = 0x02u;
        req.delivery_mode = IommuIntrDeliveryMode::Fixed;
        req.is_ioapic = true;
        auto h_r = IommuAllocIntrRemapEntry(req);
        ASSERT_TRUE(h_r.has_value());
        EXPECT_EQ(h_r.value().vendor, IommuVendor::Intel);
        u16 dec_h = 0u;
        EXPECT_TRUE(VtdDecodeRemappableMsiAddress(h_r.value().msi_addr_lo, &dec_h));
        EXPECT_EQ(dec_h, h_r.value().handle);
        EXPECT_TRUE(IommuFreeIntrRemapEntry(h_r.value()).has_value());
    }

    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 5. Live AMD-Vi Interrupt Remapping Activation & Fail-Closed Tests
// ---------------------------------------------------------------------------

void TestAmdViLiveIntrRemapActivationAndFailClosed()
{
    using namespace duetos::drivers::iommu::amdvi;

    ResetAllHostState();

    alignas(32) std::array<AmdViDte, 128> dte_tab{};
    alignas(16) std::array<u8, kMmioWindowBytes> amd_mmio{};
    static AmdViCommandRing4K cmd_ring;
    for (u32 i = 0u; i < kRing4KEntries; ++i)
        cmd_ring.entries[i] = AmdViCommand{};
    u64 cw_word = 0ULL;

    // Seed DTE[0x0018] with an active DMA translation config we must preserve.
    AmdViDteConfig base_dma = AmdViBuildDefaultDteConfig(IommuPolicyMode::Strict, 0x0000000020000000ULL, false);
    base_dma.domain_id = 7u;
    dte_tab[0x0018u] = EncodeDte(base_dma);

    alignas(4096) static std::array<AmdViIrte16B, kAmdViDefaultIrteEntries> irt_storage{};
    AmdViIntrRemapTable tbl{};

    // A. Fail closed with ZERO DTE/ring writes when unit is not IR-ready (no MMIO/base).
    {
        AmdViIommuInfo dead_unit{};
        const AmdViDte dte_snap = dte_tab[0x0018u];
        auto r = AmdViEnableIntrRemapForDeviceWithOps(dead_unit, dte_tab.data(), 64u, 0x0018u, irt_storage.data(),
                                                      0x44000000ULL, 256u, /*use_16b_ga=*/false,
                                                      /*require_x2apic=*/false, &tbl, /*wait_hw_ready=*/false);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(std::memcmp(&dte_tab[0x0018u], &dte_snap, sizeof(AmdViDte)), 0);
        EXPECT_FALSE(tbl.Initialized());
    }

    // B. Fail closed when 16B GA or x2APIC requested without EFR.GASup / EFR.XTSup.
    {
        AmdViIommuInfo legacy_unit{};
        legacy_unit.register_base_phys = 0xFEB80000ULL;
        legacy_unit.register_mmio = amd_mmio.data();
        legacy_unit.cmd_buf_virt = &cmd_ring;
        legacy_unit.completion_phys = 0x10600000ULL;
        legacy_unit.completion_virt = &cw_word;
        legacy_unit.ga_sup = false;
        legacy_unit.xt_sup = false;
        legacy_unit.enabled = true;

        const AmdViDte dte_snap = dte_tab[0x0018u];
        auto r_ga = AmdViEnableIntrRemapForDeviceWithOps(legacy_unit, dte_tab.data(), 64u, 0x0018u, irt_storage.data(),
                                                         0x44000000ULL, 256u, /*use_16b_ga=*/true,
                                                         /*require_x2apic=*/false, &tbl, /*wait_hw_ready=*/false);
        EXPECT_EQ(r_ga.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(std::memcmp(&dte_tab[0x0018u], &dte_snap, sizeof(AmdViDte)), 0);
        EXPECT_EQ(legacy_unit.cmd_tail_offset, 0u);

        auto r_xt = AmdViEnableIntrRemapForDeviceWithOps(legacy_unit, dte_tab.data(), 64u, 0x0018u, irt_storage.data(),
                                                         0x44000000ULL, 256u, /*use_16b_ga=*/false,
                                                         /*require_x2apic=*/true, &tbl, /*wait_hw_ready=*/false);
        EXPECT_EQ(r_xt.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(legacy_unit.cmd_tail_offset, 0u);
    }

    // C. Successful per-device 16B GA activation: DTE Qword 2 programmed, DMA preserved,
    //    INVALIDATE_DEVTAB_ENTRY + INVALIDATE_INTERRUPT_TABLE + COMPLETION_WAIT enqueued.
    {
        AmdViIommuInfo ga_unit{};
        ga_unit.register_base_phys = 0xFEB80000ULL;
        ga_unit.register_mmio = amd_mmio.data();
        ga_unit.cmd_buf_virt = &cmd_ring;
        ga_unit.completion_phys = 0x10600000ULL;
        ga_unit.completion_virt = &cw_word;
        ga_unit.ga_sup = true;
        ga_unit.xt_sup = true;
        ga_unit.enabled = true;

        ASSERT_TRUE(AmdViEnableIntrRemapForDeviceWithOps(ga_unit, dte_tab.data(), 64u, 0x0018u, irt_storage.data(),
                                                         0x44000000ULL, 256u, /*use_16b_ga=*/true,
                                                         /*require_x2apic=*/true, &tbl, /*wait_hw_ready=*/false)
                        .has_value());
        EXPECT_TRUE(tbl.Initialized());
        EXPECT_EQ(tbl.Mode(), AmdViIrteMode::Ga16B);
        EXPECT_EQ(tbl.DeviceId(), 0x0018u);

        // DMA Qwords 0/1 preserved verbatim.
        const AmdViDteConfig dec_dma = DecodeDte(dte_tab[0x0018u]);
        EXPECT_TRUE(dec_dma.valid && dec_dma.tv && dec_dma.domain_id == 7u &&
                    dec_dma.page_table_root == 0x0000000020000000ULL);
        EXPECT_TRUE(dec_dma.init_pass && dec_dma.nmi_pass && dec_dma.lint0_pass && dec_dma.lint1_pass);

        // DTE Qword 2 IR fields programmed.
        const AmdViDteIntRemapConfig dec_ir = AmdViDecodeDteIntrRemap(dte_tab[0x0018u]);
        EXPECT_TRUE(dec_ir.iv);
        EXPECT_EQ(dec_ir.int_tab_len, 8u);
        EXPECT_EQ(dec_ir.int_table_root_phys, 0x44000000ULL);
        EXPECT_EQ(dec_ir.int_ctl, kAmdViDteIntCtlRemap);

        // Command buffer received INVALIDATE_DEVTAB_ENTRY + INVALIDATE_INTERRUPT_TABLE + COMPLETION_WAIT.
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[0]), static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry));
        EXPECT_EQ(cmd_ring.entries[0].qword[0] & 0xFFFFULL, 0x0018ULL);
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[1]), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
        EXPECT_EQ(cmd_ring.entries[1].qword[0] & 0xFFFFULL, 0x0018ULL);
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[2]), static_cast<u8>(AmdViCmdOpcode::CompletionWait));
        EXPECT_EQ(ga_unit.cmd_tail_offset, 48u);
    }

    // D. Unified boot-time AMD-Vi IR activation via IommuEnableIntrRemapAtBoot().
    {
        ResetAllHostState();
        for (u32 i = 0u; i < 64u; ++i)
            dte_tab[i] = EncodeDte(base_dma);
        for (u32 i = 0u; i < kRing4KEntries; ++i)
            cmd_ring.entries[i] = AmdViCommand{};
        amd_mmio.fill(0u);

        AmdViIommuInfo boot_unit{};
        boot_unit.register_base_phys = 0xFEB80000ULL;
        boot_unit.register_mmio = amd_mmio.data();
        boot_unit.device_id = 0x0002u;
        boot_unit.cmd_buf_virt = &cmd_ring;
        boot_unit.completion_phys = 0x10600000ULL;
        boot_unit.completion_virt = &cw_word;
        boot_unit.control_raw = kCtrlIommuEn | kCtrlCmdBufEn | kCtrlGaEn;
        boot_unit.ga_sup = true;
        boot_unit.xt_sup = true;
        boot_unit.enabled = true;

        ASSERT_TRUE(AmdViRegisterFakeIommuForHostTest(boot_unit));
        AmdViAttachHostDteTableForHostTest(dte_tab.data(), 64u);

        IommuSetPolicyMode(IommuPolicyMode::Strict);
        IommuSetIntrRemapRequested(true);
        IommuSetIntrRemapWaitHwForHostTest(false);

        // I3: the host build has no MADT IOAPICs to cover (the kernel path
        // remaps each IVRS-listed IOAPIC, see TestAmdViDteBitsAndIoapicRemap),
        // so only the IOMMU's own DeviceID gets an IRT: PARTIAL, not active.
        ASSERT_TRUE(IommuEnableIntrRemapAtBoot().has_value());
        EXPECT_FALSE(IommuIntrRemapActive());
        EXPECT_FALSE(AmdViIntrRemapActive());
        EXPECT_TRUE(AmdViIntrRemapPartial());
        EXPECT_EQ(AmdViLiveIntrRemapTableCount(), 1u);

        const AmdViDteIntRemapConfig boot_ir = AmdViDecodeDteIntrRemap(dte_tab[0x0002u]);
        EXPECT_TRUE(boot_ir.iv);
        EXPECT_EQ(boot_ir.int_tab_len, 8u);
        EXPECT_EQ(boot_ir.int_ctl, kAmdViDteIntCtlRemap);
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[0]), static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry));
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[1]), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
        EXPECT_EQ(CommandOpcode(cmd_ring.entries[2]), static_cast<u8>(AmdViCmdOpcode::CompletionWait));

        // Unified facade can immediately allocate & free remapped entries on device 0x0002.
        IommuIntrRemapRequest areq{};
        areq.source_id = 0x0002u;
        areq.vector = 0x74u;
        areq.dest_apic_id = 0x00010004u;
        areq.delivery_mode = IommuIntrDeliveryMode::Fixed;
        auto ah_r = IommuAllocIntrRemapEntry(areq);
        ASSERT_TRUE(ah_r.has_value());
        EXPECT_EQ(ah_r.value().vendor, IommuVendor::Amd);
        EXPECT_TRUE(ah_r.value().x2apic);
        EXPECT_TRUE(IommuFreeIntrRemapEntry(ah_r.value()).has_value());

        // Per-device activation for another BDF + idempotent repeat call.
        ASSERT_TRUE(AmdViEnableIntrRemapForDevice(0x0010u, 128u, /*wait_hw_ready=*/false).has_value());
        EXPECT_EQ(AmdViLiveIntrRemapTableCount(), 2u);
        EXPECT_EQ(AmdViDecodeDteIntrRemap(dte_tab[0x0010u]).int_tab_len, 7u);
        ASSERT_TRUE(AmdViEnableIntrRemapForDevice(0x0010u, 128u, /*wait_hw_ready=*/false).has_value());
        EXPECT_EQ(AmdViLiveIntrRemapTableCount(), 2u);
    }

    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 6. Fake VT-d hardware model (synchronous MMIO write hook)
// ---------------------------------------------------------------------------
//
// Mirrors GCMD sticky bits into GSTS (IRE ack optional), latches SIRTP/SRTP,
// treats FSTS as RW1C, resets IQH when QI turns on, and on every IQT write
// while QIES=1 "executes" the queued descriptors (recording them and
// performing Invalidation Wait status writes) unless `complete_qi` is false.

struct FakeVtdHw
{
    u8* mmio = nullptr;
    u32 unit = 0u;
    bool ack_ire = true;
    bool complete_qi = true;
    u32 fsts = 0u; // shadow of FSTS so driver RW1C writes clear only the written bits
    std::vector<VtdQiDescriptor> executed;
};

std::array<FakeVtdHw, 2> g_fake_vtd{};

void FakeVtdMmioHook(void* base, u32 off, u64 value, u32 width)
{
    using namespace duetos::drivers::iommu::vtd;
    for (FakeVtdHw& hw : g_fake_vtd)
    {
        if (hw.mmio == nullptr || hw.mmio != base)
            continue;
        if (off == kRegGcmd && width == 4u)
        {
            const u32 cmd = static_cast<u32>(value);
            const u32 old_gsts = ReadU32(hw.mmio, kRegGsts);
            u32 gsts = old_gsts;
            const auto mirror = [&](u32 cbit, u32 sbit, bool ack)
            {
                if ((cmd & cbit) == 0u)
                    gsts &= ~sbit;
                else if (ack)
                    gsts |= sbit;
            };
            mirror(kGcmdTe, kGstsTes, true);
            mirror(kGcmdQie, kGstsQies, true);
            mirror(kGcmdIre, kGstsIres, hw.ack_ire);
            mirror(kGcmdCfi, kGstsCfis, true);
            if ((cmd & kGcmdSirtp) != 0u)
                gsts |= kGstsIrtps;
            if ((cmd & kGcmdSrtp) != 0u)
                gsts |= kGstsRtps;
            if ((old_gsts & kGstsQies) == 0u && (gsts & kGstsQies) != 0u)
                WriteU64(hw.mmio, kVtdRegIqh, 0ULL);
            WriteU32(hw.mmio, kRegGsts, gsts);
        }
        else if (off == kRegFsts && width == 4u)
        {
            // The driver's store already landed; apply RW1C against the shadow.
            hw.fsts &= ~static_cast<u32>(value);
            WriteU32(hw.mmio, kRegFsts, hw.fsts);
        }
        else if (off == kVtdRegIqt && width == 8u && hw.complete_qi && (ReadU32(hw.mmio, kRegGsts) & kGstsQies) != 0u)
        {
            VtdQiDescriptor* ring = VtdHostQiRingForHostTest(hw.unit);
            volatile u32* status = VtdHostQiStatusForHostTest(hw.unit);
            u64 head = ReadU64(hw.mmio, kVtdRegIqh) & kVtdIqPtrMask;
            const u64 tail = value & kVtdIqPtrMask;
            while (head != tail)
            {
                const VtdQiDescriptor d = ring[head / 16u];
                hw.executed.push_back(d);
                if ((d.lo & kVtdQiTypeMask) == kVtdQiTypeWait && (d.lo & kVtdQiWaitSw) != 0ULL)
                    *status = static_cast<u32>(d.lo >> 32u);
                head = (head + 16u) & 0xFFFULL;
            }
            WriteU64(hw.mmio, kVtdRegIqh, head);
        }
        return;
    }
}

// ---------------------------------------------------------------------------
// 7. B1 / I1 / I2: VT-d queued invalidation once QIE=1 + all-or-nothing
//    multi-unit interrupt-remapping rollback (including the failing unit)
// ---------------------------------------------------------------------------

void TestVtdQueuedInvalidationAndIntrRemapRollback()
{
    using namespace duetos::drivers::iommu::vtd;

    ResetAllHostState();

    alignas(8) static std::array<u8, 0x1000> mmio0{};
    alignas(8) static std::array<u8, 0x1000> mmio1{};
    mmio0.fill(0u);
    mmio1.fill(0u);
    WriteU32(mmio0.data(), kRegGsts, kGstsTes | kGstsRtps);
    WriteU32(mmio1.data(), kRegGsts, kGstsTes | kGstsRtps);

    VtdIommuInfo u0{};
    u0.register_base_phys = 0xFED90000ULL;
    u0.register_mmio = mmio0.data();
    u0.intr_remap = true;
    u0.queued_invalidation = true;
    u0.iotlb_register_offset = 0x800u;
    u0.cap_raw = kCapDrd | kCapDwd;
    VtdIommuInfo u1 = u0;
    u1.register_base_phys = 0xFED91000ULL;
    u1.register_mmio = mmio1.data();
    u1.cap_raw = 0ULL; // no drain capabilities: DR/DW must stay clear
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(u0));
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(u1));

    g_fake_vtd[0] = FakeVtdHw{};
    g_fake_vtd[0].mmio = mmio0.data();
    g_fake_vtd[0].unit = 0u;
    g_fake_vtd[1] = FakeVtdHw{};
    g_fake_vtd[1].mmio = mmio1.data();
    g_fake_vtd[1].unit = 1u;
    g_fake_vtd[1].ack_ire = false; // unit 1 never acknowledges GSTS.IRES
    VtdSetHostMmioWriteHookForHostTest(&FakeVtdMmioHook);

    const u32 ir_bits_cmd = kGcmdIre | kGcmdCfi | kGcmdQie;
    const u32 ir_bits_sts = kGstsIres | kGstsCfis | kGstsQies;
    const u32 iotlb_reg = 0x800u + kRegIotlbOffset;

    // A. Unit 1 times out on IRES: BOTH units (incl. the failing one) end with
    //    IRE / CFI / QIE cleared, IRTA restored, and QI not live.
    {
        auto r = VtdEnableIntrRemapAll(/*wait_hw_ready=*/true);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        for (const auto* m : {&mmio0, &mmio1})
        {
            EXPECT_EQ(ReadU32(m->data(), kRegGcmd) & ir_bits_cmd, 0u);
            EXPECT_EQ(ReadU32(m->data(), kRegGsts) & ir_bits_sts, 0u);
            EXPECT_EQ(ReadU64(m->data(), kVtdRegIrta), 0ULL);
            EXPECT_NE(ReadU32(m->data(), kRegGsts) & kGstsTes, 0u); // DMA translation untouched
        }
        EXPECT_FALSE(VtdIntrRemapActive());
        EXPECT_FALSE(VtdHostQiLiveForHostTest(0u));
        EXPECT_FALSE(VtdHostQiLiveForHostTest(1u));
        // Unit 1 did get IEC + wait through its queue before the IRE timeout.
        EXPECT_FALSE(g_fake_vtd[1].executed.empty());

        // QI is off again, so register-based invalidation is legal and used.
        EXPECT_TRUE(VtdFlushAllIommusDomain(5u, /*inv_context=*/true, /*wait_hw_ready=*/false).has_value());
        EXPECT_EQ(ReadU64(mmio0.data(), kRegCcmd), kCcmdIcc | kVtdCcmdCirgDomain | 5ULL);
        EXPECT_NE(ReadU64(mmio1.data(), iotlb_reg) & kIotlbIvt, 0ULL);
    }

    // B. Both units acknowledge: QI live; every later invalidation is queued
    //    (context-cache type 1 + IOTLB type 2 honouring DR/DW + wait type 5)
    //    and CCMD / IOTLB registers are never touched.
    {
        g_fake_vtd[1].ack_ire = true;
        ASSERT_TRUE(VtdEnableIntrRemapAll(/*wait_hw_ready=*/true).has_value());
        EXPECT_TRUE(VtdIntrRemapActive());
        EXPECT_TRUE(VtdHostQiLiveForHostTest(0u));
        EXPECT_TRUE(VtdHostQiLiveForHostTest(1u));

        for (auto* m : {&mmio0, &mmio1})
        {
            WriteU64(m->data(), kRegCcmd, 0ULL);
            WriteU64(m->data(), iotlb_reg, 0ULL);
        }
        g_fake_vtd[0].executed.clear();
        g_fake_vtd[1].executed.clear();

        ASSERT_TRUE(VtdFlushAllIommusDomain(7u, /*inv_context=*/true, /*wait_hw_ready=*/true).has_value());
        for (auto* m : {&mmio0, &mmio1})
        {
            EXPECT_EQ(ReadU64(m->data(), kRegCcmd), 0ULL);
            EXPECT_EQ(ReadU64(m->data(), iotlb_reg), 0ULL);
        }
        const u64 cc_domain7 = kVtdQiTypeContextCache | (2ULL << kVtdQiGranShift) | (7ULL << kVtdQiDidShift);
        const u64 iotlb_domain7 = kVtdQiTypeIotlb | (2ULL << kVtdQiGranShift) | (7ULL << kVtdQiDidShift);
        ASSERT_TRUE(g_fake_vtd[0].executed.size() == 3u);
        EXPECT_EQ(g_fake_vtd[0].executed[0].lo, cc_domain7);
        EXPECT_EQ(g_fake_vtd[0].executed[1].lo, iotlb_domain7 | kVtdQiIotlbDr | kVtdQiIotlbDw);
        EXPECT_EQ(g_fake_vtd[0].executed[1].hi, 0ULL);
        EXPECT_EQ(g_fake_vtd[0].executed[2].lo & kVtdQiTypeMask, kVtdQiTypeWait);
        EXPECT_NE(g_fake_vtd[0].executed[2].lo & (kVtdQiWaitSw | kVtdQiWaitFn), 0ULL);
        ASSERT_TRUE(g_fake_vtd[1].executed.size() == 3u);
        EXPECT_EQ(g_fake_vtd[1].executed[1].lo, iotlb_domain7);

        // Register-based entry points refuse once GSTS.QIES is set.
        EXPECT_EQ(VtdInvalidateContextCacheOnMmio(u0, 7u, false, false).error(), core::ErrorCode::BadState);
        EXPECT_EQ(VtdInvalidateIotlbOnMmio(u0, 7u, 0ULL, 0xFFu, false, false).error(), core::ErrorCode::BadState);
        EXPECT_EQ(ReadU64(mmio0.data(), kRegCcmd), 0ULL);

        // IEC (type 4) index-selective invalidation also goes through the queue.
        g_fake_vtd[0].executed.clear();
        ASSERT_TRUE(VtdInvalidateIecAll(0x21u, 0u, /*wait_hw_ready=*/true).has_value());
        ASSERT_TRUE(g_fake_vtd[0].executed.size() == 2u);
        EXPECT_EQ(g_fake_vtd[0].executed[0].lo,
                  kVtdQiTypeIecInvalidate | kVtdQiIecGranIndex | (0x21ULL << kVtdQiIecIidxShift));
        EXPECT_EQ(g_fake_vtd[0].executed[1].lo & kVtdQiTypeMask, kVtdQiTypeWait);
    }

    // C. Bounded wait: unit 1 stops consuming its queue -> Timeout, unit 0 still flushed.
    {
        g_fake_vtd[1].complete_qi = false;
        const usize before0 = g_fake_vtd[0].executed.size();
        auto r = VtdFlushAllIommusDomain(9u, /*inv_context=*/false, /*wait_hw_ready=*/true);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_EQ(g_fake_vtd[0].executed.size(), before0 + 2u);
    }

    // D. FSTS.IQE during the wait -> IoError, IQE cleared, the descriptor at
    //    IQH replaced by a harmless wait, and the queue drains afterwards.
    {
        g_fake_vtd[1].fsts = kFstsIqe;
        WriteU32(mmio1.data(), kRegFsts, kFstsIqe);
        auto r = VtdFlushAllIommusDomain(9u, /*inv_context=*/false, /*wait_hw_ready=*/true);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::IoError);
        EXPECT_EQ(ReadU32(mmio1.data(), kRegFsts) & kFstsIqe, 0u);
        const u64 head1 = ReadU64(mmio1.data(), kVtdRegIqh) & kVtdIqPtrMask;
        const VtdQiDescriptor replaced = VtdHostQiRingForHostTest(1u)[head1 / 16u];
        EXPECT_EQ(replaced.lo & kVtdQiTypeMask, kVtdQiTypeWait);
        EXPECT_EQ(replaced.lo >> 32u, 0ULL);

        g_fake_vtd[1].complete_qi = true;
        EXPECT_TRUE(VtdFlushAllIommusDomain(9u, /*inv_context=*/false, /*wait_hw_ready=*/true).has_value());
        EXPECT_EQ(ReadU64(mmio1.data(), kVtdRegIqh), ReadU64(mmio1.data(), kVtdRegIqt));
    }

    // E. I1 with QI already live before the call: unit 1 stops consuming its
    //    queue, so its activation IEC wait times out. Rollback is fail-closed
    //    for IR (IRE / CFI cleared on every unit, even though they were on
    //    before) but restores QIE to its pre-call state (on, on our ring), so
    //    invalidations stay queued.
    {
        g_fake_vtd[1].complete_qi = false;
        auto r = VtdEnableIntrRemapAll(/*wait_hw_ready=*/true);
        g_fake_vtd[1].complete_qi = true;
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        for (const auto* m : {&mmio0, &mmio1})
        {
            EXPECT_EQ(ReadU32(m->data(), kRegGcmd) & (kGcmdIre | kGcmdCfi), 0u);
            EXPECT_EQ(ReadU32(m->data(), kRegGsts) & (kGstsIres | kGstsCfis), 0u);
            EXPECT_NE(ReadU32(m->data(), kRegGsts) & kGstsQies, 0u);
        }
        EXPECT_FALSE(VtdIntrRemapActive());
        EXPECT_TRUE(VtdHostQiLiveForHostTest(0u));
        EXPECT_TRUE(VtdHostQiLiveForHostTest(1u));
        WriteU64(mmio0.data(), kRegCcmd, 0ULL);
        EXPECT_TRUE(VtdFlushAllIommusDomain(11u, /*inv_context=*/true, /*wait_hw_ready=*/true).has_value());
        EXPECT_EQ(ReadU64(mmio0.data(), kRegCcmd), 0ULL);
    }

    VtdSetHostMmioWriteHookForHostTest(nullptr);
    g_fake_vtd = {};
    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 8. I4 / I2: AMD-Vi multi-unit IR rollback re-invalidates the restored DTE on
//    every unit that received a command (including the failing one) and
//    quarantines the IRT frame when that cannot be proven.
// ---------------------------------------------------------------------------

void TestAmdViMultiUnitIntrRemapRollback()
{
    using namespace duetos::drivers::iommu::amdvi;

    alignas(32) static std::array<AmdViDte, 64> dte_tab{};
    alignas(16) static std::array<u8, kMmioWindowBytes> mmio0{};
    alignas(16) static std::array<u8, kMmioWindowBytes> mmio1{};
    static AmdViCommandRing4K ring0;
    static AmdViCommandRing4K ring1;
    static u64 cw0 = 0ULL;
    static u64 cw1 = 0ULL;
    constexpr u16 kDev = 0x0030u;

    // `unit1_cmd_head` = CmdHead offset preset on unit 1 (its ring tail starts at 0).
    const auto setup = [&](u64 unit1_cmd_head)
    {
        ResetAllHostState();
        AmdViDteConfig base_dma = AmdViBuildDefaultDteConfig(IommuPolicyMode::Strict, 0x0000000020000000ULL, false);
        base_dma.domain_id = 9u;
        for (auto& d : dte_tab)
            d = EncodeDte(base_dma);
        mmio0.fill(0u);
        mmio1.fill(0u);
        for (u32 i = 0u; i < kRing4KEntries; ++i)
        {
            ring0.entries[i] = AmdViCommand{};
            ring1.entries[i] = AmdViCommand{};
        }
        WriteU64(mmio1.data(), kRegCmdHead, unit1_cmd_head);

        AmdViIommuInfo a0{};
        a0.register_base_phys = 0xFEB80000ULL;
        a0.register_mmio = mmio0.data();
        a0.device_id = 0x0002u;
        a0.cmd_buf_virt = &ring0;
        a0.completion_phys = 0x10600000ULL;
        a0.completion_virt = &cw0;
        a0.control_raw = kCtrlIommuEn | kCtrlCmdBufEn;
        a0.enabled = true;
        AmdViIommuInfo a1 = a0;
        a1.register_base_phys = 0xFEB90000ULL;
        a1.register_mmio = mmio1.data();
        a1.cmd_buf_virt = &ring1;
        a1.completion_phys = 0x10601000ULL;
        a1.completion_virt = &cw1;
        return AmdViRegisterFakeIommuForHostTest(a0) && AmdViRegisterFakeIommuForHostTest(a1);
    };

    // A. Unit 1's ring is full: it never receives INVALIDATE_DEVTAB_ENTRY, so
    //    only unit 0 is re-flushed and the frame is released (not quarantined).
    {
        ASSERT_TRUE(setup(/*unit1_cmd_head=*/16ULL));
        AmdViAttachHostDteTableForHostTest(dte_tab.data(), 64u);
        const AmdViDte snap = dte_tab[kDev];
        auto r = AmdViEnableIntrRemapForDevice(kDev, 256u, /*wait_hw_ready=*/false);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::BadState);
        EXPECT_EQ(std::memcmp(&dte_tab[kDev], &snap, sizeof(AmdViDte)), 0);
        EXPECT_EQ(AmdViLiveIntrRemapTableCount(), 0u);
        EXPECT_EQ(ReadU64(mmio0.data(), kRegCmdTail), 96ULL); // 3 enable + 3 rollback commands
        EXPECT_EQ(CommandOpcode(ring0.entries[3]), static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry));
        EXPECT_EQ(ring0.entries[3].qword[0] & 0xFFFFULL, static_cast<u64>(kDev));
        EXPECT_EQ(CommandOpcode(ring0.entries[4]), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
        EXPECT_EQ(CommandOpcode(ring0.entries[5]), static_cast<u8>(AmdViCmdOpcode::CompletionWait));
        EXPECT_EQ(ReadU64(mmio1.data(), kRegCmdTail), 0ULL);
        EXPECT_EQ(AmdViQuarantinedIrtFrameCount(), 0u);
    }

    // B. Atomic batch reservation (gm:s13:00) + quarantine when re-flush fails:
    //    Unit 1 only has 1 free slot (head=32) -> the 3-command enable batch is
    //    rejected atomically (CmdTail stays 0, zero partial enqueue). Giving
    //    unit 0 exactly 3 free slots (head=64) means unit 0's enable batch fills
    //    its ring, so rollback cannot re-flush unit 0 and quarantines the IRT.
    {
        ASSERT_TRUE(setup(/*unit1_cmd_head=*/32ULL));
        WriteU64(mmio0.data(), kRegCmdHead, 64ULL); // 3 free slots on unit 0
        AmdViAttachHostDteTableForHostTest(dte_tab.data(), 64u);
        const AmdViDte snap = dte_tab[kDev];
        auto r = AmdViEnableIntrRemapForDevice(kDev, 256u, /*wait_hw_ready=*/false);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(std::memcmp(&dte_tab[kDev], &snap, sizeof(AmdViDte)), 0);
        EXPECT_EQ(ReadU64(mmio0.data(), kRegCmdTail), 48ULL); // 3 enable cmds filled ring; re-flush failed
        EXPECT_EQ(ReadU64(mmio1.data(), kRegCmdTail), 0ULL);  // atomic reject: zero partial enqueue
        EXPECT_EQ(AmdViQuarantinedIrtFrameCount(), 1u);
        EXPECT_EQ(AmdViLiveIntrRemapTableCount(), 0u);
    }

    // C. Single-unit WithOps: DTE written, ring has only 1 free slot -> 3-cmd
    //    flush batch rejected atomically (tail stays 0), DTE restored, re-flush
    //    also fails, and the caller is told the IRT is NOT quiesced.
    {
        ASSERT_TRUE(setup(/*unit1_cmd_head=*/0ULL));
        alignas(4096) static std::array<AmdViIrte16B, kAmdViDefaultIrteEntries> irt{};
        AmdViIntrRemapTable tbl{};
        AmdViIommuInfo solo{};
        solo.register_base_phys = 0xFEBA0000ULL;
        solo.register_mmio = mmio1.data();
        solo.cmd_buf_virt = &ring1;
        solo.completion_phys = 0x10601000ULL;
        solo.completion_virt = &cw1;
        solo.enabled = true;
        WriteU64(mmio1.data(), kRegCmdHead, 32ULL);
        const AmdViDte snap = dte_tab[kDev];
        bool quiesced = true;
        auto r = AmdViEnableIntrRemapForDeviceWithOps(solo, dte_tab.data(), 64u, kDev, irt.data(), 0x44000000ULL, 256u,
                                                      /*use_16b_ga=*/false, /*require_x2apic=*/false, &tbl,
                                                      /*wait_hw_ready=*/false, &quiesced);
        EXPECT_FALSE(r.has_value());
        EXPECT_FALSE(quiesced);
        EXPECT_FALSE(tbl.Initialized());
        EXPECT_EQ(std::memcmp(&dte_tab[kDev], &snap, sizeof(AmdViDte)), 0);
        EXPECT_EQ(solo.cmd_tail_offset, 0u); // atomic batch: zero partial enqueue
    }

    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 9. I5 + M2: create/create/destroy interleaving on one BDF, and backend
//    destroy failures that leave the backend domain in place.
// ---------------------------------------------------------------------------

void TestCreateDestroySameBdfInterleavingAndDestroyRevert()
{
    using namespace duetos::drivers::iommu::vtd;
    using namespace duetos::drivers::iommu::vtd_paging;

    ResetAllHostState();

    static ThreadSafeFramePool pool;
    pool.Reset();
    const PageTableMemOps ops = pool.Ops();

    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_pt = true;
    bcfg.hw_supports_39bit = true;
    bcfg.hw_supports_48bit = true;
    auto st_r = VtdPagingBuildWithOps(ops, bcfg);
    ASSERT_TRUE(st_r.has_value());
    VtdPagingState st = st_r.value();

    alignas(8) std::array<u8, 0x1000> fake_mmio{};
    WriteU32(fake_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = fake_mmio.data();
    vinfo.iotlb_register_offset = 0x800u;
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(vinfo));

    IommuAttachVtdHostBackend(ops, &st);
    IommuSetPolicyMode(IommuPolicyMode::Strict);

    constexpr u8 kBus = 3u;
    constexpr u8 kDev = 1u;
    constexpr u32 kRounds = 200u;
    u32 unexpected = 0u;
    u32 dangling = 0u;

    for (u32 round = 0u; round < kRounds; ++round)
    {
        std::atomic<u16> published{0u};
        std::array<core::Result<void>, 2> cr = {core::Err{core::ErrorCode::Unknown},
                                                core::Err{core::ErrorCode::Unknown}};
        std::array<u16, 2> ids{};
        core::Result<void> dr = core::Err{core::ErrorCode::Unknown};
        u16 destroyed_id = 0u;
        ReusableBarrier barrier(3u);

        const auto creator = [&](u32 k)
        {
            barrier.ArriveAndWait();
            cr[k] = IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &ids[k]);
            if (cr[k].has_value())
            {
                u16 expected = 0u;
                (void)published.compare_exchange_strong(expected, ids[k]);
            }
        };
        const auto destroyer = [&]()
        {
            barrier.ArriveAndWait();
            u16 id = 0u;
            for (u32 spin = 0u; spin < 200000u && id == 0u; ++spin)
            {
                id = published.load();
                if (id == 0u)
                    std::this_thread::yield();
            }
            if (id != 0u)
            {
                destroyed_id = id;
                dr = IommuDestroyDeviceDomain(id, IommuDetachMode::RestoreDefault);
            }
        };

        std::thread t0(creator, 0u);
        std::thread t1(creator, 1u);
        std::thread t2(destroyer);
        t0.join();
        t1.join();
        t2.join();

        for (u32 k = 0u; k < 2u; ++k)
        {
            if (!cr[k].has_value() && cr[k].error() != core::ErrorCode::Busy)
                ++unexpected;
        }
        if (destroyed_id != 0u && !dr.has_value())
            ++unexpected;

        // Every surviving handle must be backed by a live backend domain: a
        // backend destroy call that comes back NotFound means the registry
        // slot was dangling.
        for (u32 k = 0u; k < 2u; ++k)
        {
            if (!cr[k].has_value())
                continue;
            const u64 calls_before = IommuHostBackendDestroyCountForTest();
            auto cleanup = IommuDestroyDeviceDomain(ids[k], IommuDetachMode::RestoreDefault);
            const u64 calls = IommuHostBackendDestroyCountForTest() - calls_before;
            if (calls != 0u && !cleanup.has_value())
                ++dangling;
            if (!cleanup.has_value() && cleanup.error() != core::ErrorCode::NotFound)
                ++unexpected;
        }

        // Registry is clean for the BDF: a fresh create must succeed (no Busy residue).
        u16 fresh = 0u;
        if (!IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &fresh).has_value() ||
            !IommuDestroyDeviceDomain(fresh, IommuDetachMode::RestoreDefault).has_value())
        {
            ++unexpected;
        }
    }
    EXPECT_EQ(unexpected, 0u);
    EXPECT_EQ(dangling, 0u);

    // M2: a backend failure other than NotFound that leaves the backend domain
    // in place keeps the unified handle (destroying -> active) for a retry.
    {
        u16 dom = 0u;
        ASSERT_TRUE(IommuCreateDeviceDomain(0u, kBus, kDev, 0u, &dom).has_value());
        auto* root = static_cast<u64*>(ThreadSafeFramePool::PhysToVirt(&pool, st.root_table_phys));
        const u64 saved_rte = root[static_cast<u32>(kBus) * 2u];
        root[static_cast<u32>(kBus) * 2u] = 0ULL; // backend detach now fails with BadState
        auto bad = IommuDestroyDeviceDomain(dom, IommuDetachMode::FailClosed);
        EXPECT_FALSE(bad.has_value());
        EXPECT_EQ(bad.error(), core::ErrorCode::BadState);
        IommuDomainInfo info{};
        EXPECT_TRUE(IommuGetDeviceDomainInfo(dom, &info));
        root[static_cast<u32>(kBus) * 2u] = saved_rte;
        EXPECT_TRUE(IommuDestroyDeviceDomain(dom, IommuDetachMode::FailClosed).has_value());
        EXPECT_FALSE(IommuGetDeviceDomainInfo(dom, &info));
    }

    ResetAllHostState();
}

} // namespace

// ---------------------------------------------------------------------------
// 10. Queue-error handling (VT-d rev 4.1 Sec. 6.5.2.10 / Linux qi_check_fault):
//     IQE recovery gated on IQERCD.IQEI, ITE / ICE handling, and the fault
//     IRQ path leaving IQE/ICE/ITE to the unit-locked QI recovery.
// ---------------------------------------------------------------------------

struct VtdQiFixture
{
    alignas(8) std::array<u8, 0x1000> mmio{};
    VtdIommuInfo info{};
};

// Registers one VT-d unit and brings QI live on the driver's own ring via
// VtdEnableIntrRemapAll (fake hardware acknowledges everything).
void SetupSingleLiveQiUnit(VtdQiFixture& fx)
{
    using namespace duetos::drivers::iommu::vtd;
    ResetAllHostState();
    fx.mmio.fill(0u);
    WriteU32(fx.mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    fx.info = VtdIommuInfo{};
    fx.info.register_base_phys = 0xFED90000ULL;
    fx.info.register_mmio = fx.mmio.data();
    fx.info.intr_remap = true;
    fx.info.queued_invalidation = true;
    fx.info.iotlb_register_offset = 0x800u;
    fx.info.cap_raw = kCapDrd | kCapDwd;
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(fx.info));
    g_fake_vtd = {};
    g_fake_vtd[0].mmio = fx.mmio.data();
    g_fake_vtd[0].unit = 0u;
    VtdSetHostMmioWriteHookForHostTest(&FakeVtdMmioHook);
    ASSERT_TRUE(VtdEnableIntrRemapAll(/*wait_hw_ready=*/true).has_value());
    ASSERT_TRUE(VtdHostQiLiveForHostTest(0u));
}

void InjectFsts(VtdQiFixture& fx, u32 bits)
{
    using namespace duetos::drivers::iommu::vtd;
    g_fake_vtd[0].fsts |= bits;
    WriteU32(fx.mmio.data(), kRegFsts, g_fake_vtd[0].fsts);
}

VtdQiDescriptor DescAtHead(const VtdQiFixture& fx)
{
    const u64 head = ReadU64(fx.mmio.data(), kVtdRegIqh) & kVtdIqPtrMask;
    return VtdHostQiRingForHostTest(0u)[head / 16u];
}

bool IsNopWait(const VtdQiDescriptor& d)
{
    return (d.lo & kVtdQiTypeMask) == kVtdQiTypeWait && (d.lo & kVtdQiWaitSw) == 0ULL &&
           (d.lo & kVtdQiWaitIf) == 0ULL && (d.lo & kVtdQiWaitFn) != 0ULL && d.hi == 0ULL;
}

void TestVtdQueueErrorRecoveryAndFaultPath()
{
    using namespace duetos::drivers::iommu::vtd;
    static VtdQiFixture fx;

    // A. IQEI=3 (invalid descriptor type): the descriptor at IQH becomes a
    //    no-op wait (SW=0, IF=0, FN=1; no status write into the cookie
    //    word), IQE is cleared, the submission fails with IoError.
    {
        SetupSingleLiveQiUnit(fx);
        g_fake_vtd[0].complete_qi = false;
        InjectFsts(fx, kFstsIqe);
        WriteU64(fx.mmio.data(), kVtdRegIqercd, kVtdIqeiInvalidType);
        auto r = VtdFlushAllIommusDomain(9u, /*inv_context=*/true, /*wait_hw_ready=*/true);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::IoError);
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIqe, 0u);
        EXPECT_TRUE(IsNopWait(DescAtHead(fx)));
    }

    // B. IQEI=6 (tail not aligned to the descriptor width): no descriptor
    //    rewrite can fix it, so the head descriptor is left untouched and IQE
    //    stays set (queue halted, every submission fails closed).
    {
        SetupSingleLiveQiUnit(fx);
        g_fake_vtd[0].complete_qi = false;
        ASSERT_TRUE(VtdFlushAllIommusDomain(9u, /*inv_context=*/true, /*wait_hw_ready=*/false).has_value());
        const VtdQiDescriptor before = DescAtHead(fx);
        EXPECT_EQ(before.lo & kVtdQiTypeMask, kVtdQiTypeContextCache);
        InjectFsts(fx, kFstsIqe);
        WriteU64(fx.mmio.data(), kVtdRegIqercd, 6ULL);
        auto r = VtdFlushAllIommusDomain(9u, /*inv_context=*/false, /*wait_hw_ready=*/true);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::IoError);
        EXPECT_NE(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIqe, 0u);
        const VtdQiDescriptor after = DescAtHead(fx);
        EXPECT_EQ(after.lo, before.lo);
        EXPECT_EQ(after.hi, before.hi);
    }

    // C. ITE: hardware aborted pending waits -> RW1C ITE, Timeout.
    {
        SetupSingleLiveQiUnit(fx);
        g_fake_vtd[0].complete_qi = false;
        InjectFsts(fx, kFstsIte);
        auto r = VtdFlushAllIommusDomain(9u, /*inv_context=*/false, /*wait_hw_ready=*/true);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIte, 0u);
    }

    // D. ICE alone does not stop the queue: RW1C ICE and the wait completes.
    {
        SetupSingleLiveQiUnit(fx);
        g_fake_vtd[0].complete_qi = false; // ICE is checked before the cookie lands
        InjectFsts(fx, kFstsIce);
        auto r = VtdFlushAllIommusDomain(9u, /*inv_context=*/false, /*wait_hw_ready=*/true);
        // The fake never completes, so the bounded wait expires -- but ICE
        // itself must have been serviced (cleared), not treated as fatal.
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIce, 0u);
        g_fake_vtd[0].complete_qi = true;
        InjectFsts(fx, kFstsIce);
        EXPECT_TRUE(VtdFlushAllIommusDomain(9u, /*inv_context=*/false, /*wait_hw_ready=*/true).has_value());
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIce, 0u);
    }

    // E. Fault IRQ with IQE pending on our live ring and nobody submitting:
    //    the IRQ path must run the real recovery (no-op the descriptor at
    //    IQH, then RW1C IQE). Pre-fix it RW1C'd IQE lock-free and left the bad
    //    descriptor in place, so hardware re-fetched it.
    {
        SetupSingleLiveQiUnit(fx);
        g_fake_vtd[0].complete_qi = false;
        ASSERT_TRUE(VtdFlushAllIommusDomain(9u, /*inv_context=*/true, /*wait_hw_ready=*/false).has_value());
        EXPECT_EQ(DescAtHead(fx).lo & kVtdQiTypeMask, kVtdQiTypeContextCache);
        InjectFsts(fx, kFstsIqe | kFstsPfo);
        VtdHandleFaultIrq();
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & (kFstsIqe | kFstsPfo), 0u);
        EXPECT_TRUE(IsNopWait(DescAtHead(fx)));
    }

    // F. Another CPU holds the unit lock (inside a QI submission): the fault
    //    IRQ must neither block nor touch IQE / the ring; it still clears the
    //    primary-fault overflow bit. Once the lock is free, the next fault
    //    IRQ performs the recovery.
    {
        SetupSingleLiveQiUnit(fx);
        g_fake_vtd[0].complete_qi = false;
        ASSERT_TRUE(VtdFlushAllIommusDomain(9u, /*inv_context=*/true, /*wait_hw_ready=*/false).has_value());
        const VtdQiDescriptor before = DescAtHead(fx);
        InjectFsts(fx, kFstsIqe | kFstsPfo);

        std::atomic<bool> locked{false};
        std::atomic<bool> release{false};
        std::thread holder(
            [&]()
            {
                VtdHostLockUnitForHostTest(0u);
                locked.store(true, std::memory_order_release);
                while (!release.load(std::memory_order_acquire))
                    std::this_thread::yield();
                VtdHostUnlockUnitForHostTest(0u);
            });
        while (!locked.load(std::memory_order_acquire))
            std::this_thread::yield();
        VtdHandleFaultIrq();
        EXPECT_NE(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIqe, 0u);
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & kFstsPfo, 0u);
        EXPECT_EQ(DescAtHead(fx).lo, before.lo);
        release.store(true, std::memory_order_release);
        holder.join();

        VtdHandleFaultIrq();
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIqe, 0u);
        EXPECT_TRUE(IsNopWait(DescAtHead(fx)));
    }

    // G. QI never enabled: a stale IQE (nothing fetching) is simply RW1C'd.
    //    QI enabled on a FOREIGN ring: left alone (clearing it without fixing
    //    the foreign descriptor would only re-fault).
    {
        ResetAllHostState();
        fx.mmio.fill(0u);
        WriteU32(fx.mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        fx.info = VtdIommuInfo{};
        fx.info.register_base_phys = 0xFED90000ULL;
        fx.info.register_mmio = fx.mmio.data();
        ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(fx.info));
        g_fake_vtd = {};
        g_fake_vtd[0].mmio = fx.mmio.data();
        VtdSetHostMmioWriteHookForHostTest(&FakeVtdMmioHook);

        InjectFsts(fx, kFstsIqe | kFstsIte);
        VtdHandleFaultIrq();
        EXPECT_EQ(ReadU32(fx.mmio.data(), kRegFsts) & (kFstsIqe | kFstsIte), 0u);

        WriteU32(fx.mmio.data(), kRegGsts, kGstsTes | kGstsRtps | kGstsQies);
        InjectFsts(fx, kFstsIqe);
        VtdHandleFaultIrq();
        VtdFaultPoll();
        EXPECT_NE(ReadU32(fx.mmio.data(), kRegFsts) & kFstsIqe, 0u);
    }

    VtdSetHostMmioWriteHookForHostTest(nullptr);
    g_fake_vtd = {};
    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 11. Context-entry domain change: flush the OLD DID (device-selective) or
//     globally after a root split, per VT-d rev 4.1 Sec. 6.5.3.3 Table 25.
// ---------------------------------------------------------------------------

std::vector<u64> g_ccmd_writes;
std::vector<u64> g_iotlb_writes;

void CcmdLoggingHook(void* base, u32 off, u64 value, u32 width)
{
    using namespace duetos::drivers::iommu::vtd;
    if (off == kRegCcmd && width == 8u)
        g_ccmd_writes.push_back(value);
    if (off == 0x800u + kRegIotlbOffset && width == 8u)
        g_iotlb_writes.push_back(value);
    FakeVtdMmioHook(base, off, value, width);
}

void TestVtdContextChangeFlushesOldDomain()
{
    using namespace duetos::drivers::iommu::vtd;
    using namespace duetos::drivers::iommu::vtd_paging;

    const u64 cc_global = kVtdQiTypeContextCache | (1ULL << kVtdQiGranShift);
    const u64 iotlb_global = kVtdQiTypeIotlb | (1ULL << kVtdQiGranShift);
    const auto cc_dev = [](u16 did, u16 sid)
    { return kVtdQiTypeContextCache | (3ULL << kVtdQiGranShift) | (u64{did} << kVtdQiDidShift) | (u64{sid} << 32u); };
    const auto cc_dom = [](u16 did)
    { return kVtdQiTypeContextCache | (2ULL << kVtdQiGranShift) | (u64{did} << kVtdQiDidShift); };
    const auto iotlb_dom = [](u16 did)
    { return kVtdQiTypeIotlb | (2ULL << kVtdQiGranShift) | (u64{did} << kVtdQiDidShift); };

    // A. Pure builder.
    {
        VtdQiDescriptor d[4]{};
        VtdContextChange c{};
        c.source_id = 0x0128u;
        c.old_present = true;
        c.old_domain_id = 1u;
        c.new_domain_id = 3u;
        ASSERT_TRUE(VtdBuildContextChangeDescs(c, false, false, false, d, 4u) == 4u);
        EXPECT_EQ(d[0].lo, cc_dev(1u, 0x0128u));
        EXPECT_EQ(d[1].lo, cc_dom(3u));
        EXPECT_EQ(d[2].lo, iotlb_dom(1u));
        EXPECT_EQ(d[3].lo, iotlb_dom(3u));

        c.root_entry_changed = true;
        ASSERT_TRUE(VtdBuildContextChangeDescs(c, false, true, true, d, 4u) == 2u);
        EXPECT_EQ(d[0].lo, cc_global);
        EXPECT_EQ(d[1].lo, iotlb_global | kVtdQiIotlbDr | kVtdQiIotlbDw);

        c.root_entry_changed = false;
        ASSERT_TRUE(VtdBuildContextChangeDescs(c, /*caching_mode=*/true, false, false, d, 4u) == 2u);
        EXPECT_EQ(d[0].lo, cc_global);

        c.old_present = false;
        ASSERT_TRUE(VtdBuildContextChangeDescs(c, false, false, false, d, 4u) == 2u);
        EXPECT_EQ(d[0].lo, cc_dom(3u));
        EXPECT_EQ(d[1].lo, iotlb_dom(3u));

        EXPECT_EQ(VtdBuildContextChangeDescs(c, false, false, false, d, 3u), 0u);
        EXPECT_EQ(VtdBuildContextChangeDescs(c, false, false, false, nullptr, 4u), 0u);
    }

    // B. Queued path: first isolated device on bus 1 (root split -> global),
    //    then a second device on the same bus (device-selective on its OLD
    //    shared DID 1 + domain-selective on the new DID).
    static ThreadSafeFramePool pool;
    pool.Reset();
    const PageTableMemOps ops = pool.Ops();
    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_39bit = true;
    auto st_r = VtdPagingBuildWithOps(ops, bcfg);
    ASSERT_TRUE(st_r.has_value());
    VtdPagingState st = st_r.value();
    VtdDeviceDomain domains[4]{};

    static VtdQiFixture fx;
    SetupSingleLiveQiUnit(fx);
    {
        VtdContextChange c1{};
        auto d1 = VtdAssignDeviceDomainWithOps(ops, st, domains, 4u, 0u, 1u, 4u, 0u, nullptr, 0u, &c1);
        ASSERT_TRUE(d1.has_value());
        EXPECT_TRUE(c1.root_entry_changed);
        EXPECT_TRUE(c1.old_present);
        EXPECT_EQ(c1.old_domain_id, kDefaultSharedDomainId);
        g_fake_vtd[0].executed.clear();
        ASSERT_TRUE(VtdFlushContextChangeAllIommus(c1, /*wait_hw_ready=*/true).has_value());
        ASSERT_TRUE(g_fake_vtd[0].executed.size() == 3u);
        EXPECT_EQ(g_fake_vtd[0].executed[0].lo, cc_global);
        EXPECT_EQ(g_fake_vtd[0].executed[1].lo, iotlb_global | kVtdQiIotlbDr | kVtdQiIotlbDw);

        VtdContextChange c2{};
        auto d2 = VtdAssignDeviceDomainWithOps(ops, st, domains, 4u, 0u, 1u, 5u, 0u, nullptr, 0u, &c2);
        ASSERT_TRUE(d2.has_value());
        EXPECT_FALSE(c2.root_entry_changed);
        EXPECT_EQ(c2.source_id, 0x0128u);
        g_fake_vtd[0].executed.clear();
        ASSERT_TRUE(VtdFlushContextChangeAllIommus(c2, /*wait_hw_ready=*/true).has_value());
        ASSERT_TRUE(g_fake_vtd[0].executed.size() == 5u);
        EXPECT_EQ(g_fake_vtd[0].executed[0].lo, cc_dev(kDefaultSharedDomainId, 0x0128u));
        EXPECT_EQ(g_fake_vtd[0].executed[1].lo, cc_dom(d2.value()));
        EXPECT_EQ(g_fake_vtd[0].executed[2].lo, iotlb_dom(kDefaultSharedDomainId) | kVtdQiIotlbDr | kVtdQiIotlbDw);
        EXPECT_EQ(g_fake_vtd[0].executed[3].lo, iotlb_dom(d2.value()) | kVtdQiIotlbDr | kVtdQiIotlbDw);

        // Idempotent re-assign reports the recorded transition, so a retry
        // after a failed flush re-issues the same (old-DID) invalidation.
        VtdContextChange again{};
        ASSERT_TRUE(
            VtdAssignDeviceDomainWithOps(ops, st, domains, 4u, 0u, 1u, 5u, 0u, nullptr, 0u, &again).has_value());
        EXPECT_EQ(again.old_domain_id, kDefaultSharedDomainId);
        EXPECT_TRUE(again.old_present);
        EXPECT_EQ(again.new_domain_id, d2.value());
    }

    // C. Register path (QI off) through the unified facade: the CCMD sequence
    //    for the second device on bus 1 starts with a device-selective flush
    //    (CIRG=11b) on DID 1 with SID 1:5.0 in bits 31:16.
    {
        ResetAllHostState();
        pool.Reset();
        auto st2_r = VtdPagingBuildWithOps(ops, bcfg);
        ASSERT_TRUE(st2_r.has_value());
        VtdPagingState st2 = st2_r.value();
        fx.mmio.fill(0u);
        WriteU32(fx.mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
        fx.info = VtdIommuInfo{};
        fx.info.register_base_phys = 0xFED90000ULL;
        fx.info.register_mmio = fx.mmio.data();
        fx.info.iotlb_register_offset = 0x800u;
        ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(fx.info));
        g_fake_vtd = {};
        g_fake_vtd[0].mmio = fx.mmio.data();
        VtdSetHostMmioWriteHookForHostTest(&CcmdLoggingHook);
        IommuAttachVtdHostBackend(ops, &st2);
        IommuSetPolicyMode(IommuPolicyMode::Strict);

        u16 first = 0u;
        ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 4u, 0u, &first).has_value());
        g_ccmd_writes.clear();
        g_iotlb_writes.clear();
        u16 second = 0u;
        ASSERT_TRUE(IommuCreateDeviceDomain(0u, 1u, 5u, 0u, &second).has_value());
        ASSERT_TRUE(g_ccmd_writes.size() == 2u);
        EXPECT_EQ(g_ccmd_writes[0], kCcmdIcc | kCcmdCirgMask | (0x0128ULL << 16u) | u64{kDefaultSharedDomainId});
        EXPECT_EQ(g_ccmd_writes[1] & (kCcmdIcc | kCcmdCirgMask), kCcmdIcc | kVtdCcmdCirgDomain);
        ASSERT_TRUE(g_iotlb_writes.size() == 2u);
        EXPECT_EQ(g_iotlb_writes[0],
                  kIotlbIvt | kVtdIotlbIirgDomain | (u64{kDefaultSharedDomainId} << kVtdIotlbDidShift));
    }

    VtdSetHostMmioWriteHookForHostTest(nullptr);
    g_fake_vtd = {};
    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 11b. M6: IR left enabled by firmware on a foreign table is disabled before
//      IRTA/SIRTP are reprogrammed (Linux intel_setup_irq_remapping()).
// ---------------------------------------------------------------------------

std::vector<std::pair<u32, u64>> g_m6_writes;

void M6LoggingHook(void* base, u32 off, u64 value, u32 width)
{
    using namespace duetos::drivers::iommu::vtd;
    if ((off == kRegGcmd && width == 4u) || (off == kVtdRegIrta && width == 8u))
        g_m6_writes.emplace_back(off, value);
    FakeVtdMmioHook(base, off, value, width);
}

void TestVtdFirmwareIrDisabledBeforeReprogram()
{
    using namespace duetos::drivers::iommu::vtd;

    ResetAllHostState();
    alignas(4096) static std::array<VtdQiDescriptor, kVtdQiRingEntries> ring{};
    static u32 status = 0u;
    for (auto& d : ring)
        d = VtdQiDescriptor{};
    VtdIntrRemapHwConfig cfg{};
    cfg.irt_phys = 0x0000000022000000ULL;
    cfg.irt_entries = kVtdDefaultIrteEntries;
    cfg.allow_compat_format = true;
    cfg.iq_phys = 0x0000000022100000ULL;
    cfg.iq_virt = ring.data();
    cfg.qi_status_phys = 0x0000000022101000ULL;
    cfg.qi_status_virt = &status;

    alignas(8) static std::array<u8, 0x1000> mmio{};
    mmio.fill(0u);
    // Firmware state: TE + IR (with CFI) live on a foreign IRT.
    WriteU32(mmio.data(), kRegGsts, kGstsTes | kGstsRtps | kGstsIres | kGstsCfis | kGstsIrtps);
    WriteU64(mmio.data(), kVtdRegIrta, 0x0000000077000007ULL);

    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = mmio.data();
    vinfo.intr_remap = true;
    vinfo.queued_invalidation = true;
    g_fake_vtd[0] = FakeVtdHw{};
    g_fake_vtd[0].mmio = mmio.data();
    g_fake_vtd[0].complete_qi = false;
    g_m6_writes.clear();
    VtdSetHostMmioWriteHookForHostTest(&M6LoggingHook);

    ASSERT_TRUE(VtdProgramIntrRemapOnMmio(vinfo, cfg, /*wait_hw_ready=*/false).has_value());
    VtdSetHostMmioWriteHookForHostTest(nullptr);

    // The first IRTA write must be preceded by a GCMD write with IRE clear, and
    // the SIRTP command must not re-assert IRE.
    bool saw_ire_off = false;
    bool checked = false;
    for (u32 i = 0u; i < g_m6_writes.size(); ++i)
    {
        const auto& w = g_m6_writes[i];
        if (w.first == kRegGcmd && (w.second & kGcmdIre) == 0u)
            saw_ire_off = true;
        if (w.first == kVtdRegIrta)
        {
            EXPECT_TRUE(saw_ire_off);
            ASSERT_TRUE(i + 1u < g_m6_writes.size());
            EXPECT_EQ(g_m6_writes[i + 1u].first, kRegGcmd);
            EXPECT_NE(g_m6_writes[i + 1u].second & kGcmdSirtp, 0ULL);
            EXPECT_EQ(g_m6_writes[i + 1u].second & kGcmdIre, 0ULL);
            checked = true;
            break;
        }
    }
    EXPECT_TRUE(checked);
    EXPECT_EQ(ReadU64(mmio.data(), kVtdRegIrta), cfg.irt_phys | 7ULL);
    // IR ends up re-enabled on our table.
    EXPECT_NE(ReadU32(mmio.data(), kRegGcmd) & kGcmdIre, 0u);
    g_fake_vtd[0] = FakeVtdHw{};
    ResetAllHostState();
}

// ---------------------------------------------------------------------------
// 12. AMD-Vi: DTE IntCtl / LintPass bit positions (Linux amd_iommu_types.h,
//     QEMU hw/i386/amd_iommu.h) and IOAPIC remapping via IVRS special devices.
// ---------------------------------------------------------------------------

void TestAmdViDteBitsAndIoapicRemap()
{
    using namespace duetos::drivers::iommu::amdvi;

    // A. Absolute DTE qword-2 bit positions. IntCtl is DTE[189:188] = qword-2
    //    bits 61:60 with remap = 10b (bit 61); Lint0Pass / Lint1Pass are DTE
    //    bits 190 / 191. The old shift of 59 set qword-2 bit 60 instead, which
    //    hardware decodes as IntCtl=01b (forward unmapped).
    {
        AmdViDte dte{};
        AmdViDteIntRemapConfig ir{};
        ir.iv = true;
        ir.int_tab_len = 8u;
        ir.int_table_root_phys = 0x44000000ULL;
        ir.int_ctl = kAmdViDteIntCtlRemap;
        ASSERT_TRUE(AmdViProgramDteIntrRemap(&dte, ir).has_value());
        EXPECT_EQ(dte.qword[2] & (3ULL << 59u), 0ULL);
        EXPECT_EQ(dte.qword[2] & (3ULL << 60u), 2ULL << 60u);
        EXPECT_EQ(dte.qword[2] & 1ULL, 1ULL); // IV

        AmdViDteConfig cfg{};
        cfg.lint0_pass = true;
        EXPECT_EQ(EncodeDte(cfg).qword[2], 1ULL << 62u);
        cfg.lint0_pass = false;
        cfg.lint1_pass = true;
        EXPECT_EQ(EncodeDte(cfg).qword[2], 1ULL << 63u);

        // Programming IR keeps the pass bits and never aliases them with IntCtl.
        AmdViDteConfig pass{};
        pass.nmi_pass = true;
        SetLintPass(pass, true);
        AmdViDte d2 = EncodeDte(pass);
        ASSERT_TRUE(AmdViProgramDteIntrRemap(&d2, ir).has_value());
        const AmdViDteConfig back = DecodeDte(d2);
        EXPECT_TRUE(back.lint0_pass && back.lint1_pass && back.nmi_pass);
        EXPECT_EQ(AmdViDecodeDteIntrRemap(d2).int_ctl, kAmdViDteIntCtlRemap);
    }

    // B. Pure IOAPIC RTE translation (index = vector, delivery Fixed in the RTE).
    {
        alignas(64) static std::array<u32, kAmdViDefaultIrteEntries> irt{};
        irt.fill(0u);
        AmdViIntrRemapTable tbl{};
        ASSERT_TRUE(tbl.Init4B(irt.data(), 0x45000000ULL, kAmdViDefaultIrteEntries, 0x00A0u).has_value());
        static AmdViIoapicRemap st{};
        st = AmdViIoapicRemap{};
        st.active = true;
        st.ioapic_id = 0u;
        st.device_id = 0x00A0u;
        st.table = &tbl;

        const auto rte = [](u8 vector, u8 delivery, bool logical, u8 dest, bool level, bool low, bool masked)
        {
            u64 v = vector | (u64{delivery} << 8u) | (u64{dest} << 56u);
            if (logical)
                v |= 1ULL << 11u;
            if (low)
                v |= 1ULL << 13u;
            if (level)
                v |= 1ULL << 15u;
            if (masked)
                v |= 1ULL << 16u;
            return v;
        };

        u64 out = 0ULL;
        const u64 sci = rte(0x21u, 0u, false, 3u, /*level=*/true, /*low=*/true, /*masked=*/false);
        ASSERT_TRUE(AmdViTranslateIoapicRte(st, 9u, sci, &out).has_value());
        EXPECT_EQ(out, sci); // already Fixed + physical: index == vector, rest kept
        auto e = tbl.ReadSlot(0x21u);
        ASSERT_TRUE(e.has_value());
        EXPECT_TRUE(e.value().remap_en);
        EXPECT_EQ(e.value().int_type, AmdViIntType::Fixed);
        EXPECT_EQ(e.value().vector, 0x21u);
        EXPECT_EQ(e.value().dest_apic_id, 3u);
        EXPECT_FALSE(e.value().logical_dest);
        EXPECT_FALSE(e.value().rq_eoi);
        EXPECT_EQ(irt[0x21u], (1u << 0u) | (3u << 8u) | (0x21u << 16u));

        // Lowest priority + logical: IRTE carries Arbitrated/DM; RTE loses them.
        const u64 lp = rte(0x30u, 1u, true, 0x0Fu, false, false, true);
        ASSERT_TRUE(AmdViTranslateIoapicRte(st, 4u, lp, &out).has_value());
        EXPECT_EQ(out & (0x7ULL << 8u), 0ULL);
        EXPECT_EQ(out & (1ULL << 11u), 0ULL);
        EXPECT_EQ(out & 0xFFULL, 0x30ULL);
        EXPECT_NE(out & (1ULL << 16u), 0ULL); // mask state preserved
        EXPECT_EQ(tbl.ReadSlot(0x30u).value().int_type, AmdViIntType::Arbitrated);
        EXPECT_TRUE(tbl.ReadSlot(0x30u).value().logical_dest);

        // Refusals leave no state behind.
        const u32 alloc_before = tbl.AllocatedCount();
        EXPECT_EQ(AmdViTranslateIoapicRte(st, 5u, rte(0x40u, 4u, false, 0u, false, false, false), &out).error(),
                  core::ErrorCode::Unsupported); // NMI
        EXPECT_EQ(AmdViTranslateIoapicRte(st, 5u, rte(0x05u, 0u, false, 0u, false, false, false), &out).error(),
                  core::ErrorCode::InvalidArgument);
        EXPECT_EQ(AmdViTranslateIoapicRte(st, kAmdViIoapicMaxPins, sci, &out).error(),
                  core::ErrorCode::InvalidArgument);
        EXPECT_EQ(tbl.AllocatedCount(), alloc_before);

        // Sharing a vector: identical routing ok, different destination refused.
        ASSERT_TRUE(AmdViTranslateIoapicRte(st, 10u, sci, &out).has_value());
        EXPECT_EQ(AmdViTranslateIoapicRte(st, 11u, rte(0x21u, 0u, false, 7u, true, true, false), &out).error(),
                  core::ErrorCode::Busy);
        EXPECT_EQ(tbl.ReadSlot(0x21u).value().dest_apic_id, 3u);

        // Re-routing frees a slot only once no pin uses it.
        ASSERT_TRUE(AmdViTranslateIoapicRte(st, 10u, rte(0x22u, 0u, false, 3u, false, false, false), &out).has_value());
        EXPECT_TRUE(tbl.IsAllocated(0x21u)); // pin 9 still on 0x21
        ASSERT_TRUE(AmdViTranslateIoapicRte(st, 9u, rte(0x23u, 0u, false, 3u, false, false, false), &out).has_value());
        EXPECT_FALSE(tbl.IsAllocated(0x21u));
        EXPECT_EQ(irt[0x21u], 0u);

        // A slot claimed by a non-IOAPIC allocation is never hijacked.
        ASSERT_TRUE(tbl.ReserveSlot(0x50u).has_value());
        EXPECT_EQ(tbl.ReserveSlot(0x50u).error(), core::ErrorCode::BadState);
        EXPECT_EQ(AmdViTranslateIoapicRte(st, 12u, rte(0x50u, 0u, false, 0u, false, false, false), &out).error(),
                  core::ErrorCode::Busy);
    }

    // C. Boot coverage from IVRS special devices + the RTE hook: IOAPIC 0 has
    //    an IVHD 0x48 entry (devid 00:14.0, as QEMU's IVRS builds it); IOAPIC 1
    //    has none and stays on the compatibility path.
    {
        ResetAllHostState();
        alignas(32) static std::array<AmdViDte, 256> dtes{};
        alignas(16) static std::array<u8, kMmioWindowBytes> mmio{};
        static AmdViCommandRing4K ring;
        static u64 cw = 0ULL;
        for (u32 i = 0u; i < kRing4KEntries; ++i)
            ring.entries[i] = AmdViCommand{};
        mmio.fill(0u);
        AmdViDteConfig base = AmdViBuildDefaultDteConfig(IommuPolicyMode::Strict, 0x0000000020000000ULL, false);
        for (auto& d : dtes)
            d = EncodeDte(base);

        AmdViIommuInfo unit{};
        unit.register_base_phys = 0xFEB80000ULL;
        unit.register_mmio = mmio.data();
        unit.device_id = 0x0002u;
        unit.cmd_buf_virt = &ring;
        unit.completion_phys = 0x10600000ULL;
        unit.completion_virt = &cw;
        unit.control_raw = kCtrlIommuEn | kCtrlCmdBufEn;
        unit.enabled = true;
        ASSERT_TRUE(AmdViRegisterFakeIommuForHostTest(unit));
        AmdViAttachHostDteTableForHostTest(dtes.data(), static_cast<u32>(dtes.size()));

        IvrsSpecialDevice specials[2]{};
        specials[0].variety = IvrsSpecialDeviceVariety::IoApic;
        specials[0].handle = 0u;
        specials[0].source_device_id = 0x00A0u;
        specials[1].variety = IvrsSpecialDeviceVariety::Hpet;
        specials[1].handle = 0u;
        specials[1].source_device_id = 0x00A7u;
        const u8 ids[2] = {0u, 1u};
        EXPECT_EQ(AmdViEnableIoapicRemapWithIds(ids, 2u, specials, 2u, /*wait_hw_ready=*/false), 1u);
        EXPECT_EQ(AmdViRemappedIoapicCount(), 1u);
        const AmdViDteIntRemapConfig io_ir = AmdViDecodeDteIntrRemap(dtes[0x00A0u]);
        EXPECT_TRUE(io_ir.iv);
        EXPECT_EQ(io_ir.int_ctl, kAmdViDteIntCtlRemap);
        EXPECT_FALSE(AmdViDecodeDteIntrRemap(dtes[0x00A7u]).iv); // HPET devid untouched

        const u32 tail_before = AmdViGetIommu(0u) != nullptr ? AmdViGetIommu(0u)->cmd_tail_offset : 0u;
        u64 out = 0ULL;
        const u64 kbd = 0x31ULL | (1ULL << 56u);
        ASSERT_TRUE(AmdViIoapicRteRemapHook(0u, 1u, kbd, &out));
        EXPECT_EQ(out, kbd);
        AmdViIntrRemapTable* io_tbl = nullptr;
        for (u32 i = 0u; i < AmdViLiveIntrRemapTableCount(); ++i)
        {
            if (AmdViLiveIntrRemapTableAt(i) != nullptr && AmdViLiveIntrRemapTableAt(i)->DeviceId() == 0x00A0u)
                io_tbl = AmdViLiveIntrRemapTableAt(i);
        }
        ASSERT_TRUE(io_tbl != nullptr);
        EXPECT_EQ(io_tbl->ReadSlot(0x31u).value().vector, 0x31u);
        EXPECT_EQ(io_tbl->ReadSlot(0x31u).value().dest_apic_id, 1u);
        // The hook queued INVALIDATE_INTERRUPT_TABLE for the IOAPIC devid.
        const u32 tail_after = AmdViGetIommu(0u)->cmd_tail_offset;
        EXPECT_TRUE(tail_after > tail_before);
        const AmdViCommand& inv = ring.entries[tail_before / 16u];
        EXPECT_EQ(CommandOpcode(inv), static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable));
        EXPECT_EQ(inv.qword[0] & 0xFFFFULL, 0x00A0ULL);

        // Uncovered IOAPIC 1: passthrough, no command queued.
        u64 out1 = 0ULL;
        ASSERT_TRUE(AmdViIoapicRteRemapHook(1u, 3u, 0x41ULL | (2ULL << 8u), &out1));
        EXPECT_EQ(out1, 0x41ULL | (2ULL << 8u));
        EXPECT_EQ(AmdViGetIommu(0u)->cmd_tail_offset, tail_after);
        // Covered IOAPIC refuses an NMI-mode pin (it would bypass the IRT).
        EXPECT_FALSE(AmdViIoapicRteRemapHook(0u, 4u, 0x41ULL | (4ULL << 8u), &out1));
    }

    ResetAllHostState();
}

int main()
{
    TestBootSafetyPolicyIntremap();
    TestFl10ConcurrentDoubleDestroyAndChurnVtd();
    TestFl10ConcurrentDoubleDestroyAmdVi();
    TestVtdLiveIntrRemapActivationAndFailClosed();
    TestAmdViLiveIntrRemapActivationAndFailClosed();
    TestVtdQueuedInvalidationAndIntrRemapRollback();
    TestAmdViMultiUnitIntrRemapRollback();
    TestCreateDestroySameBdfInterleavingAndDestroyRevert();
    TestVtdQueueErrorRecoveryAndFaultPath();
    TestVtdContextChangeFlushesOldDomain();
    TestVtdFirmwareIrDisabledBeforeReprogram();
    TestAmdViDteBitsAndIoapicRemap();
    return ::duetos_host_test::finish_main("iommu_intremap_live_wave25");
}
