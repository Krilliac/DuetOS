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

        ASSERT_TRUE(IommuEnableIntrRemapAtBoot().has_value());
        EXPECT_TRUE(IommuIntrRemapActive());
        EXPECT_TRUE(AmdViIntrRemapActive());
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

} // namespace

int main()
{
    TestBootSafetyPolicyIntremap();
    TestFl10ConcurrentDoubleDestroyAndChurnVtd();
    TestFl10ConcurrentDoubleDestroyAmdVi();
    TestVtdLiveIntrRemapActivationAndFailClosed();
    TestAmdViLiveIntrRemapActivationAndFailClosed();
    return ::duetos_host_test::finish_main("iommu_intremap_live_wave25");
}
