// Hosted unit tests for Wave 15 SMP / S3 / NUMA / IOMMU / Guard / HungTask:
//   1. ACPI SLIT parser (valid 3x3 & 4x4, <10 & diagonal clamp, corrupt/truncated/overflow, absent fallback)
//   2. NUMA distance-weighted balancer decision helpers (UMA identity, remote margin scaling, locality tie-break)
//   3. SMP S3 AP park/resume state machine + full PowerSuspendToRam SMP orchestration & fail-closed rollback
//   4. VT-d FECTL/FEADDR/FEUADDR/FEDATA unmask, sticky FSTS clear, FRCD bounds & IRQ drain counters
//   5. Scoped GuardSelfTest non-interference (concurrent callers observe real global mode)
//   6. F-040 HungTask saturation tolerance, clock-sanity guards, genuine-deadlock floor & slot reclamation
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/acpi/slit.cpp
//   - kernel/power/suspend.cpp
//   - kernel/drivers/iommu/vtd.cpp

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/slit.h"
#if defined(_MSC_VER) && !defined(__clang__)
namespace duetos::arch
{
struct AcpiWakeContext
{
    u64 tss_rsp0;
    u32 resume_count;
};
AcpiWakeContext& AcpiWakeContextGet();
bool AcpiWakeArm();
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)());
u64 TssCurrentRsp0();
} // namespace duetos::arch
#else
#include "arch/x86_64/acpi_wakeup.h"
#endif
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "core/panic.h"
#include "cpu/topology.h"
#include "diag/hung_task.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_regs.h"
#include "log/klog.h"
#include "power/suspend.h"
#include "security/guard.h"
#include "security/guard_preauth.h"

#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace duetos::power
{
void PowerSuspendSetSmpHooksForHostTest(bool (*prepare)(), u32 (*resume)(), u32 (*parked_count)());
} // namespace duetos::power

namespace duetos::drivers::iommu
{
void VtdResetForHostTest();
bool VtdRegisterFakeIommuForHostTest(const VtdIommuInfo& info);
} // namespace duetos::drivers::iommu

namespace
{

using namespace duetos;
using namespace duetos::acpi::slit;
using namespace duetos::arch;
using namespace duetos::cpu;
using namespace duetos::drivers::iommu;
using namespace duetos::power;

// ---------------------------------------------------------------------------
// Host stubs for linked kernel TUs (suspend.cpp, slit.cpp, vtd.cpp)
// ---------------------------------------------------------------------------

struct MockS3Platform
{
    bool has_s3 = true;
    u64 facs_addr = 0x000E0000ULL;
    u64 cpus_online = 4u;
    bool wake_arm_ok = true;
    u32 suspend_enter_result = 1u;
    AcpiWakeContext wake_ctx{};
    u32 lapic_resumes = 0u;
    u32 ioapic_resumes = 0u;
    u32 hpet_resumes = 0u;
    u32 sleep_prep_calls = 0u;
    u32 sleep_write_calls = 0u;

    // SMP park/resume mock
    bool smp_prepare_succeeds = true;
    u32 smp_prepare_calls = 0u;
    u32 smp_resume_calls = 0u;
    u32 smp_parked_aps = 0u;
    std::vector<std::string> trace;

    void Reset()
    {
        *this = MockS3Platform{};
        PowerSuspendResetForHostTest();
    }
};

MockS3Platform g_plat;

bool MockSmpPrepare()
{
    ++g_plat.smp_prepare_calls;
    g_plat.trace.push_back("smp:prepare");
    if (!g_plat.smp_prepare_succeeds)
    {
        // Simulates fail-closed rollback inside SmpPrepareApsForSuspend.
        g_plat.smp_parked_aps = 0u;
        g_plat.trace.push_back("smp:park-timeout-rollback");
        return false;
    }
    g_plat.smp_parked_aps = (g_plat.cpus_online > 1u) ? static_cast<u32>(g_plat.cpus_online - 1u) : 0u;
    return true;
}

u32 MockSmpResume()
{
    ++g_plat.smp_resume_calls;
    g_plat.trace.push_back("smp:resume");
    const u32 r = g_plat.smp_parked_aps;
    g_plat.smp_parked_aps = 0u;
    return r;
}

u32 MockSmpParkedCount()
{
    return g_plat.smp_parked_aps;
}

SuspendVerdict MockDriverPrepare()
{
    g_plat.trace.push_back("drv:prepare");
    return SuspendVerdict::Ready;
}

void MockDriverResume()
{
    g_plat.trace.push_back("drv:resume");
}

// Helper to construct a valid checksummed ACPI SLIT byte buffer.
std::vector<u8> BuildSlitTable(u64 locality_count, const std::vector<u8>& matrix, u32 declared_len_override = 0u,
                               const char sig[4] = "SLIT")
{
    const u32 actual_len = static_cast<u32>(kSlitHeaderBytes + matrix.size());
    const u32 declared_len = (declared_len_override != 0u) ? declared_len_override : actual_len;
    std::vector<u8> buf(actual_len, 0u);
    for (u32 i = 0; i < 4u; ++i)
        buf[i] = static_cast<u8>(sig[i]);
    buf[4] = static_cast<u8>(declared_len & 0xFFu);
    buf[5] = static_cast<u8>((declared_len >> 8u) & 0xFFu);
    buf[6] = static_cast<u8>((declared_len >> 16u) & 0xFFu);
    buf[7] = static_cast<u8>((declared_len >> 24u) & 0xFFu);
    buf[8] = 1u; // revision
    for (u32 i = 0; i < 8u; ++i)
        buf[36u + i] = static_cast<u8>((locality_count >> (i * 8u)) & 0xFFu);
    for (usize i = 0; i < matrix.size(); ++i)
        buf[kSlitHeaderBytes + i] = matrix[i];

    // Compute ACPI checksum over min(declared_len, buf.size()) bytes.
    const u32 csum_len = (declared_len <= buf.size()) ? declared_len : static_cast<u32>(buf.size());
    u8 sum = 0u;
    for (u32 i = 0; i < csum_len; ++i)
        sum = static_cast<u8>(sum + buf[i]);
    buf[9] = static_cast<u8>(0u - sum);
    return buf;
}

// ---------------------------------------------------------------------------
// 1. ACPI SLIT parser tests
// ---------------------------------------------------------------------------

void TestAcpiSlitParser()
{
    // Absent SLIT: clean fallback 10 same-node / 20 cross-node.
    SlitInit(nullptr);
    EXPECT_FALSE(SlitPresent());
    EXPECT_FALSE(SlitCorrupt());
    EXPECT_EQ(SlitLocalityCount(), 0u);
    EXPECT_EQ(SlitDistance(0, 0), kLocalDistance);
    EXPECT_EQ(SlitDistance(0, 1), kDefaultRemoteDistance);
    EXPECT_EQ(SlitDistance(3, 3), kLocalDistance);
    EXPECT_EQ(SlitDistance(2, 7), kDefaultRemoteDistance);

    // Valid asymmetric 3x3 SLIT + clamping of <10 off-diagonal and non-10 diagonal.
    const std::vector<u8> mat3 = {
        3u,  16u, 32u, // diag 3 -> normalized to 10
        16u, 10u, 8u,  // off-diag 8 (< 10) -> clamped to 10
        32u, 22u, 99u, // diag 99 -> normalized to 10
    };
    auto valid3 = BuildSlitTable(3u, mat3);
    SlitInit(valid3.data());
    EXPECT_TRUE(SlitPresent());
    EXPECT_FALSE(SlitCorrupt());
    EXPECT_EQ(SlitLocalityCount(), 3u);
    EXPECT_EQ(SlitDistance(0, 0), 10u);
    EXPECT_EQ(SlitDistance(0, 1), 16u);
    EXPECT_EQ(SlitDistance(0, 2), 32u);
    EXPECT_EQ(SlitDistance(1, 0), 16u);
    EXPECT_EQ(SlitDistance(1, 1), 10u);
    EXPECT_EQ(SlitDistance(1, 2), 10u);
    EXPECT_EQ(SlitDistance(2, 0), 32u);
    EXPECT_EQ(SlitDistance(2, 1), 22u);
    EXPECT_EQ(SlitDistance(2, 2), 10u);
    // Out-of-range nodes fall back to 10 (same) / 20 (cross).
    EXPECT_EQ(SlitDistance(0, 3), kDefaultRemoteDistance);
    EXPECT_EQ(SlitDistance(5, 5), kLocalDistance);

    // Bad checksum -> rejected, corrupt flag set, falls back to 10/20.
    auto bad_csum = valid3;
    bad_csum[kSlitHeaderBytes + 1] ^= 0x01u;
    SlitInit(bad_csum.data());
    EXPECT_FALSE(SlitPresent());
    EXPECT_TRUE(SlitCorrupt());
    EXPECT_EQ(SlitLocalityCount(), 0u);
    EXPECT_EQ(SlitDistance(0, 1), kDefaultRemoteDistance);

    // Wrong signature -> rejected.
    auto bad_sig = BuildSlitTable(2u, {10u, 20u, 20u, 10u}, 0u, "SRAT");
    SlitInit(bad_sig.data());
    EXPECT_FALSE(SlitPresent());
    EXPECT_TRUE(SlitCorrupt());

    // Header shorter than 44 bytes -> rejected.
    auto short_hdr = BuildSlitTable(1u, {10u}, 40u);
    SlitInit(short_hdr.data());
    EXPECT_FALSE(SlitPresent());
    EXPECT_TRUE(SlitCorrupt());

    // Matrix truncated: declares N=4 (needs 44+16=60 bytes) but length=53.
    auto trunc = BuildSlitTable(4u, mat3, static_cast<u32>(kSlitHeaderBytes + 9u));
    SlitInit(trunc.data());
    EXPECT_FALSE(SlitPresent());
    EXPECT_TRUE(SlitCorrupt());

    // Zero localities -> rejected.
    auto zero_n = BuildSlitTable(0u, {});
    SlitInit(zero_n.data());
    EXPECT_FALSE(SlitPresent());
    EXPECT_TRUE(SlitCorrupt());

    // Overflow locality_count (> kMaxNodes = 16, including 64-bit huge N) -> rejected cleanly.
    auto over_n = BuildSlitTable(static_cast<u64>(kMaxNodes) + 1u, mat3);
    SlitInit(over_n.data());
    EXPECT_FALSE(SlitPresent());
    EXPECT_TRUE(SlitCorrupt());

    auto huge_n = BuildSlitTable(0x0000000100000000ULL, mat3);
    SlitInit(huge_n.data());
    EXPECT_FALSE(SlitPresent());
    EXPECT_TRUE(SlitCorrupt());

    // Clean re-init with nullptr clears corrupt bit.
    SlitInit(nullptr);
    EXPECT_FALSE(SlitPresent());
    EXPECT_FALSE(SlitCorrupt());
}

// ---------------------------------------------------------------------------
// 2. NUMA distance-weighted balancer decision tests
// ---------------------------------------------------------------------------

struct SimPeer
{
    u32 cpu_id;
    u32 effective_load;
    u8 distance;
    bool online;
};

u32 SimPickBalanceVictim(u32 self_load, u32 base_margin, const std::vector<SimPeer>& peers)
{
    constexpr u32 kNoVictim = ~0u;
    u32 best_id = kNoVictim;
    u32 best_excess = 0u;
    u8 best_dist = 0xFFu;
    for (const auto& p : peers)
    {
        if (!p.online || p.effective_load <= self_load)
            continue;
        const u32 excess = p.effective_load - self_load;
        const u32 req = TopologyBalanceMarginForDistance(base_margin, p.distance);
        if (excess < req)
            continue;
        if (best_id == kNoVictim || TopologyBalanceCandidateBeats(excess, p.distance, best_excess, best_dist))
        {
            best_id = p.cpu_id;
            best_excess = excess;
            best_dist = p.distance;
        }
    }
    return best_id;
}

void TestNumaDistanceBalancer()
{
    constexpr u32 kBaseMargin = 4u;

    // Margin scaling checks.
    EXPECT_EQ(TopologyBalanceMarginForDistance(kBaseMargin, 10u), 4u);
    EXPECT_EQ(TopologyBalanceMarginForDistance(kBaseMargin, 5u), 4u); // clamped to local
    EXPECT_EQ(TopologyBalanceMarginForDistance(kBaseMargin, 16u), 7u);
    EXPECT_EQ(TopologyBalanceMarginForDistance(kBaseMargin, 20u), 8u);
    EXPECT_EQ(TopologyBalanceMarginForDistance(kBaseMargin, 32u), 13u);
    EXPECT_EQ(TopologyBalanceMarginForDistance(kBaseMargin, 40u), 16u);

    // Distant peer with load=6 (dist=20, req=8) must NOT be migrated from.
    {
        const std::vector<SimPeer> peers = {
            {1u, 3u, 10u, true},  // local below margin 4
            {2u, 6u, 20u, true},  // remote below remote margin 8
            {3u, 12u, 32u, true}, // far remote below far margin 13
        };
        EXPECT_EQ(SimPickBalanceVictim(0u, kBaseMargin, peers), ~0u);
    }

    // Equal weighted score (local excess=4/dist=10 vs remote excess=8/dist=20)
    // must prefer same-node local peer!
    {
        const std::vector<SimPeer> peers = {
            {2u, 8u, 20u, true},
            {1u, 4u, 10u, true},
        };
        EXPECT_EQ(SimPickBalanceVictim(0u, kBaseMargin, peers), 1u);
    }

    // Remote peer with severe imbalance (excess=10 at dist=20 -> 0.50 > local 4/10 = 0.40)
    // justifies cross-node migration!
    {
        const std::vector<SimPeer> peers = {
            {1u, 4u, 10u, true},
            {2u, 10u, 20u, true},
        };
        EXPECT_EQ(SimPickBalanceVictim(0u, kBaseMargin, peers), 2u);
    }

    // Near remote (dist=16, excess=8 -> 0.50) beats far remote (dist=32, excess=14 -> 0.4375).
    {
        const std::vector<SimPeer> peers = {
            {3u, 14u, 32u, true},
            {2u, 8u, 16u, true},
        };
        EXPECT_EQ(SimPickBalanceVictim(0u, kBaseMargin, peers), 2u);
    }

    // Offline peer is always skipped regardless of load.
    {
        const std::vector<SimPeer> peers = {
            {1u, 50u, 10u, false},
            {2u, 8u, 20u, true},
        };
        EXPECT_EQ(SimPickBalanceVictim(0u, kBaseMargin, peers), 2u);
    }
}

// ---------------------------------------------------------------------------
// 3. SMP S3 AP park/resume state machine & suspend orchestration rollback
// ---------------------------------------------------------------------------

void TestSmpS3StateMachineAndSuspend()
{
    // A. Pure SmpS3State transitions: 3 APs (bits 1, 2, 3), bit 0 (BSP) masked out.
    SmpS3State st{};
    SmpS3BeginPrepare(st, 0x0Fu); // includes BSP bit 0 -> must be stripped
    EXPECT_TRUE(st.prepare_active);
    EXPECT_EQ(st.target_mask, 0x0Eu);
    EXPECT_EQ(st.parked_mask, 0u);
    EXPECT_FALSE(SmpS3AllParked(st));

    // Wrong generation or BSP cpu_id=0 rejected.
    EXPECT_FALSE(SmpS3RecordApParked(st, 0u, st.park_generation));
    EXPECT_FALSE(SmpS3RecordApParked(st, 1u, st.park_generation + 1u));
    EXPECT_FALSE(SmpS3RecordApParked(st, 5u, st.park_generation)); // not in target_mask

    // Park AP 1 and AP 2; AP 3 missing -> UnparkedMask reports bit 3.
    EXPECT_TRUE(SmpS3RecordApParked(st, 1u, st.park_generation));
    EXPECT_TRUE(SmpS3RecordApParked(st, 2u, st.park_generation));
    // Duplicate ack is idempotent (saved_parked_count stays 2).
    EXPECT_TRUE(SmpS3RecordApParked(st, 2u, st.park_generation));
    EXPECT_EQ(st.saved_parked_count, 2u);
    EXPECT_FALSE(SmpS3AllParked(st));
    EXPECT_EQ(SmpS3UnparkedMask(st), (1u << 3u));

    // Park AP 3 -> complete.
    EXPECT_TRUE(SmpS3RecordApParked(st, 3u, st.park_generation));
    EXPECT_TRUE(SmpS3AllParked(st));
    EXPECT_EQ(st.saved_parked_count, 3u);
    EXPECT_EQ(SmpS3UnparkedMask(st), 0u);

    // Resume all 3 APs.
    EXPECT_FALSE(SmpS3AllResumed(st));
    // Cycle-1 regression (#7): AP that times out waiting for `scheduler_ready`
    // MUST NOT be marked resumed or online.
    EXPECT_FALSE(SmpS3FinalizeApResume(st, 1u, /*scheduler_ready=*/false));
    EXPECT_EQ(st.resumed_mask, 0u);
    EXPECT_FALSE(SmpS3AllResumed(st));

    EXPECT_TRUE(SmpS3FinalizeApResume(st, 1u, /*scheduler_ready=*/true));
    EXPECT_TRUE(SmpS3FinalizeApResume(st, 2u, /*scheduler_ready=*/true));
    EXPECT_FALSE(SmpS3AllResumed(st));
    EXPECT_TRUE(SmpS3FinalizeApResume(st, 3u, /*scheduler_ready=*/true));
    EXPECT_TRUE(SmpS3AllResumed(st));

    SmpS3FinishResume(st);
    EXPECT_FALSE(st.prepare_active);
    EXPECT_EQ(st.parked_mask, 0u);
    EXPECT_EQ(st.saved_parked_count, 0u);

    // Cycle-1 regression (#5): non-BSP caller guard fails closed.
    EXPECT_TRUE(SmpS3CallerIsBsp(0u));
    EXPECT_FALSE(SmpS3CallerIsBsp(1u));
    EXPECT_FALSE(SmpS3CallerIsBsp(31u));

    // Cycle-1 regression (#6): atomic CAS park-commit vs BSP timeout-cancel.
    {
        SmpS3State race_st{};
        // Also verify generation wrap strips kApParkCommitBit and avoids 0.
        race_st.park_generation = kApParkCommitBit - 1ULL;
        SmpS3BeginPrepare(race_st, (1u << 1u) | (1u << 2u));
        EXPECT_EQ(race_st.park_generation, 1ULL);
        EXPECT_FALSE(SmpS3ParkIsCommitted(race_st.park_generation));

        const u64 gen = race_st.park_generation;
        u64 ap1_slot = SmpS3ParkRequestValue(gen);
        u64 ap2_slot = SmpS3ParkRequestValue(gen);

        // Case A (AP 1): BSP cancels BEFORE AP 1 commits -> AP 1 CAS fails and
        // returns cleanly to idle without halting; BSP treats AP 1 as unparked.
        const u64 prev1 = SmpS3CancelParkSlot(ap1_slot);
        EXPECT_FALSE(SmpS3ParkIsCommitted(prev1));
        EXPECT_EQ(SmpS3ParkRequestValue(prev1), gen);
        u64 ap1_committed_gen = 0ULL;
        EXPECT_FALSE(SmpS3TryCommitParkSlot(ap1_slot, &ap1_committed_gen));
        EXPECT_EQ(ap1_committed_gen, 0ULL);

        // Case B (AP 2): AP 2 commits BEFORE BSP cancels -> BSP sees commit bit
        // set, folds AP 2 into parked_mask, and revives it via INIT-SIPI-SIPI
        // instead of leaving a halted CPU marked online.
        u64 ap2_committed_gen = 0ULL;
        EXPECT_TRUE(SmpS3TryCommitParkSlot(ap2_slot, &ap2_committed_gen));
        EXPECT_EQ(ap2_committed_gen, gen);
        EXPECT_TRUE(SmpS3ParkIsCommitted(ap2_slot));

        const u64 prev2 = SmpS3CancelParkSlot(ap2_slot);
        EXPECT_TRUE(SmpS3ParkIsCommitted(prev2));
        EXPECT_EQ(SmpS3ParkRequestValue(prev2), gen);
        EXPECT_TRUE(SmpS3RecordApParked(race_st, 2u, SmpS3ParkRequestValue(prev2)));

        // Unparked mask contains ONLY AP 1 (proven not halted); parked mask
        // contains AP 2 (proven halted and queued for INIT-SIPI-SIPI resume).
        EXPECT_EQ(SmpS3UnparkedMask(race_st), (1u << 1u));
        EXPECT_EQ(race_st.parked_mask, (1u << 2u));
        EXPECT_EQ(race_st.saved_parked_count, 1u);
    }

    // B. Full PowerSuspendToRam SMP orchestration with 4 CPUs online!
    g_plat.Reset();
    PowerSuspendSetSmpHooksForHostTest(&MockSmpPrepare, &MockSmpResume, &MockSmpParkedCount);
    EXPECT_TRUE(PowerSuspendRegister("drv", &MockDriverPrepare, &MockDriverResume));

    // PowerSuspendCheck MUST allow SMP (UP-only gate retired).
    g_plat.cpus_online = 4u;
    EXPECT_EQ(PowerSuspendCheck(), SuspendOutcome::Cycled);

    // Happy path: drv:prepare -> smp:prepare -> S3 -> drv:resume -> smp:resume.
    EXPECT_EQ(PowerSuspendToRam(), SuspendOutcome::Cycled);
    EXPECT_EQ(g_plat.smp_prepare_calls, 1u);
    EXPECT_EQ(g_plat.smp_resume_calls, 1u);
    EXPECT_EQ(g_plat.trace.size(), 4u);
    EXPECT_EQ(g_plat.trace[0], "drv:prepare");
    EXPECT_EQ(g_plat.trace[1], "smp:prepare");
    EXPECT_EQ(g_plat.trace[2], "drv:resume");
    EXPECT_EQ(g_plat.trace[3], "smp:resume");

    // Park timeout: fail-closed rollback MUST resume prepared driver participants
    // and MUST NOT write SLP_TYP!
    g_plat.trace.clear();
    g_plat.smp_prepare_succeeds = false;
    const u32 sleeps_before = g_plat.sleep_write_calls;
    EXPECT_EQ(PowerSuspendToRam(), SuspendOutcome::MultipleCpusOnline);
    EXPECT_EQ(g_plat.sleep_write_calls, sleeps_before);
    EXPECT_EQ(g_plat.trace.size(), 4u);
    EXPECT_EQ(g_plat.trace[0], "drv:prepare");
    EXPECT_EQ(g_plat.trace[1], "smp:prepare");
    EXPECT_EQ(g_plat.trace[2], "smp:park-timeout-rollback");
    EXPECT_EQ(g_plat.trace[3], "drv:resume");

    // Platform declined S3 after APs parked: MUST roll back drivers AND resume APs!
    g_plat.trace.clear();
    g_plat.smp_prepare_succeeds = true;
    g_plat.suspend_enter_result = 0u;
    EXPECT_EQ(PowerSuspendToRam(), SuspendOutcome::PlatformDeclined);
    EXPECT_EQ(g_plat.trace.size(), 4u);
    EXPECT_EQ(g_plat.trace[0], "drv:prepare");
    EXPECT_EQ(g_plat.trace[1], "smp:prepare");
    EXPECT_EQ(g_plat.trace[2], "drv:resume");
    EXPECT_EQ(g_plat.trace[3], "smp:resume");
}

// ---------------------------------------------------------------------------
// 4. VT-d FECTL/FEADDR/FEUADDR/FEDATA unmask & fault-record drain tests
// ---------------------------------------------------------------------------

void TestVtdFaultIrqWiring()
{
    using namespace duetos::drivers::iommu::vtd;

    VtdResetForHostTest();

    // MSI address/data helpers for both legacy xAPIC and wide x2APIC IDs.
    EXPECT_EQ(MakeFeaddr(0x05u), 0xFEE05000u);
    EXPECT_EQ(MakeFeuaddr(0x05u), 0u);
    EXPECT_EQ(MakeFeaddr(0x123456ABu), 0xFEEAB000u);
    EXPECT_EQ(MakeFeuaddr(0x123456ABu), 0x12345600u);
    EXPECT_EQ(MakeFedata(kVtdFaultIrqVector), 0x58u);

    alignas(8) std::array<u8, 0x1000> mmio{};
    auto write32 = [&](u32 off, u32 val) { std::memcpy(mmio.data() + off, &val, sizeof(val)); };
    auto read32 = [&](u32 off) -> u32
    {
        u32 val = 0u;
        std::memcpy(&val, mmio.data() + off, sizeof(val));
        return val;
    };
    auto write64 = [&](u32 off, u64 val) { std::memcpy(mmio.data() + off, &val, sizeof(val)); };
    auto read64 = [&](u32 off) -> u64
    {
        u64 val = 0u;
        std::memcpy(&val, mmio.data() + off, sizeof(val));
        return val;
    };

    VtdIommuInfo info{};
    info.register_mmio = mmio.data();
    info.fault_record_offset = 0x400u;
    info.num_fault_records = 4u;

    // Seed masked FECTL + pre-existing sticky fault before arming.
    write32(kRegFectl, kFectlIm);
    write32(kRegFsts, kFstsPfo | kFstsPpf);
    write64(0x400u, 0x0000000011223456ULL);
    write64(0x408u, kFrcdFaultBit | (0x04ULL << 32) | 0x0018ULL);

    VtdArmFaultIrqOnMmio(info, 0x07u, kVtdFaultIrqVector);
    EXPECT_EQ(read32(kRegFeaddr), 0xFEE07000u);
    EXPECT_EQ(read32(kRegFeuaddr), 0u);
    EXPECT_EQ(read32(kRegFedata), 0x58u);
    EXPECT_EQ(read32(kRegFectl) & kFectlIm, 0u); // IM unmasked
    EXPECT_EQ(read64(0x408u), kFrcdFaultBit);    // RW1C issued on FRCD.F
    EXPECT_EQ(read32(kRegFsts), kFstsPfo);       // RW1C issued on sticky PFO

    // Register fake IOMMU and drive VtdHandleFaultIrq() end-to-end.
    VtdInstallFaultIrqHandler(kVtdFaultIrqVector);
    EXPECT_TRUE(VtdRegisterFakeIommuForHostTest(info));

    // Inject two valid fault records + overflow bit.
    write32(kRegFsts, kFstsPpf | kFstsPfo);
    write64(0x400u, 0x00000000ABCD1234ULL);
    write64(0x408u, kFrcdFaultBit | (0x05ULL << 32) | 0x0010ULL);
    write64(0x410u, 0x00000000CAFE9999ULL);
    write64(0x418u, kFrcdFaultBit | (0x0BULL << 32) | 0x0204ULL);
    write64(0x428u, 0ULL);
    write64(0x438u, 0ULL);

    VtdHandleFaultIrq();

    const VtdFaultStats st = VtdFaultStatsSnapshot();
    EXPECT_EQ(st.irq_count, 1u);
    EXPECT_EQ(st.faults_drained, 2u);
    EXPECT_EQ(st.overflows, 1u);
    EXPECT_EQ(st.vector, kVtdFaultIrqVector);
    EXPECT_TRUE(st.last_fault.valid);
    EXPECT_EQ(st.last_fault.reason, 0x0Bu);
    EXPECT_EQ(st.last_fault.sid, 0x0204u);
    EXPECT_EQ(st.last_fault.addr, 0x00000000CAFE9000ULL);
    EXPECT_EQ(read64(0x408u), kFrcdFaultBit);
    EXPECT_EQ(read64(0x418u), kFrcdFaultBit);
    EXPECT_EQ(read32(kRegFsts), kFstsPfo);

    // Cycle-1 regression (#8b): subsequent fault poll + IRQ drain updates
    // synchronized last_fault_record snapshot atomically without losing fields.
    write32(kRegFsts, kFstsPpf);
    write64(0x400u, 0x00000000DEAD789AULL);
    write64(0x408u, kFrcdFaultBit | (0x0DULL << 32) | 0x0318ULL);
    write64(0x418u, 0ULL);
    VtdFaultPoll();
    const VtdFaultStats st_poll = VtdFaultStatsSnapshot();
    EXPECT_EQ(st_poll.irq_count, 1u);
    EXPECT_EQ(st_poll.faults_drained, 3u);
    EXPECT_TRUE(st_poll.last_fault.valid);
    EXPECT_EQ(st_poll.last_fault.reason, 0x0Du);
    EXPECT_EQ(st_poll.last_fault.sid, 0x0318u);
    EXPECT_EQ(st_poll.last_fault.addr, 0x00000000DEAD7000ULL);

    // Bounds check: FRO near end of 4 KiB window must not read/write OOB.
    VtdIommuInfo oob_info = info;
    oob_info.fault_record_offset = 0xFF8u;
    oob_info.num_fault_records = 8u;
    write32(kRegFsts, kFstsPpf);
    EXPECT_EQ(VtdDrainFaultsOnMmio(oob_info, nullptr, nullptr, false), 0u);
}

// ---------------------------------------------------------------------------
// 5. Scoped GuardSelfTest non-interference contract
// ---------------------------------------------------------------------------

struct ScopedGuardModel
{
    std::atomic<security::Mode> global_mode{security::Mode::Advisory};
    security::GuardAllowlist allowlist{};

    struct Options
    {
        bool override_mode = false;
        security::Mode mode = security::Mode::Advisory;
        u64 timeout_ticks = 0u;
    };

    bool GateWithOptions(const u8 digest[32], security::Verdict inspect_verdict, const Options& opts,
                         bool prompt_allow) const
    {
        const security::Mode eff = opts.override_mode ? opts.mode : global_mode.load(std::memory_order_acquire);
        if (eff == security::Mode::Off)
            return true;
        if (security::GuardPreauthAllows(allowlist, digest, true, false))
            return true;
        if (inspect_verdict == security::Verdict::Allow)
            return true;
        if (eff == security::Mode::Advisory)
            return true;
        return prompt_allow; // Enforce: timeout -> default-deny (false)
    }

    bool Gate(const u8 digest[32], security::Verdict inspect_verdict, bool prompt_allow) const
    {
        return GateWithOptions(digest, inspect_verdict, Options{}, prompt_allow);
    }
};

void TestGuardScopedSelfTestNonInterference()
{
    ScopedGuardModel guard;
    guard.global_mode.store(security::Mode::Advisory, std::memory_order_release);

    u8 excepted_digest[32] = {};
    u8 control_digest[32] = {};
    u8 concurrent_loader_digest[32] = {};
    excepted_digest[0] = 0xA1u;
    control_digest[0] = 0xB2u;
    concurrent_loader_digest[0] = 0xC3u;

    EXPECT_TRUE(guard.allowlist.Append(excepted_digest));

    // Self-test runs with call-scoped Enforce + 200ms timeout.
    const ScopedGuardModel::Options selftest_opts{true, security::Mode::Enforce, 20u};

    // 1. Excepted image is allowed in scoped Enforce.
    EXPECT_TRUE(guard.GateWithOptions(excepted_digest, security::Verdict::Deny, selftest_opts, false));

    // 2. While self-test is exercising scoped Enforce, a concurrent image loader
    //    calling Gate() MUST still observe the untouched global Advisory mode!
    EXPECT_EQ(guard.global_mode.load(std::memory_order_acquire), security::Mode::Advisory);
    EXPECT_TRUE(guard.Gate(concurrent_loader_digest, security::Verdict::Deny, false));

    // 3. Control (non-excepted) image is still default-denied on timeout in scoped Enforce.
    EXPECT_FALSE(guard.GateWithOptions(control_digest, security::Verdict::Deny, selftest_opts, false));

    // 4. Same property holds when global mode is Off.
    guard.global_mode.store(security::Mode::Off, std::memory_order_release);
    EXPECT_TRUE(guard.Gate(concurrent_loader_digest, security::Verdict::Deny, false));
    EXPECT_FALSE(guard.GateWithOptions(control_digest, security::Verdict::Deny, selftest_opts, false));
    EXPECT_EQ(guard.global_mode.load(std::memory_order_acquire), security::Mode::Off);
}

// ---------------------------------------------------------------------------
// 6. F-040 HungTask saturation tolerance & clock-sanity tests
// ---------------------------------------------------------------------------

struct HungTaskModel
{
    static constexpr u32 kMaxSlots = 32u;

    struct Slot
    {
        u64 warned_tid = 0u;
        u64 warned_at_tick = 0u;
    };

    struct Stats
    {
        u64 total_ticks = 0u;
        u64 idle_ticks = 0u;
        u64 context_switches = 0u;
        u64 tasks_live = 0u;
    };

    struct BlockedTask
    {
        u64 tid = 0u;
        u64 block_start_tick = 0u;
    };

    Slot slots[kMaxSlots]{};
    u64 prev_total = 0u;
    u64 prev_idle = 0u;
    u64 prev_ctx = 0u;
    u64 last_now = 0u;
    bool primed = false;
    u64 deferrals = 0u;

    bool ObserveSaturation(u64 now_ticks, const Stats& cur, u64 online_cpus)
    {
        const u64 cpus = (online_cpus == 0u) ? 1u : online_cpus;
        bool sat = false;
        if (primed && cur.total_ticks > prev_total && cur.idle_ticks >= prev_idle && cur.context_switches >= prev_ctx)
        {
            const u64 d_idle = cur.idle_ticks - prev_idle;
            const u64 d_ctx = cur.context_switches - prev_ctx;
            sat = (d_idle == 0u) && (d_ctx > 0u) && (cur.tasks_live > cpus * 2u);
        }
        prev_total = cur.total_ticks;
        prev_idle = cur.idle_ticks;
        prev_ctx = cur.context_switches;
        last_now = now_ticks;
        primed = true;
        return sat;
    }

    Slot* FindOrClaim(u64 tid, u64 now_ticks)
    {
        if (tid == 0u)
            return nullptr;
        Slot* free_s = nullptr;
        Slot* exp_s = nullptr;
        for (u32 i = 0; i < kMaxSlots; ++i)
        {
            if (slots[i].warned_tid == tid)
                return &slots[i];
            if (free_s == nullptr && slots[i].warned_tid == 0u)
                free_s = &slots[i];
            else if (exp_s == nullptr && slots[i].warned_tid != 0u && now_ticks >= slots[i].warned_at_tick &&
                     (now_ticks - slots[i].warned_at_tick) >= diag::kHungTaskRewarmSuppressionTicks)
                exp_s = &slots[i];
        }
        if (free_s != nullptr)
            return free_s;
        if (exp_s != nullptr)
        {
            exp_s->warned_tid = 0u;
            exp_s->warned_at_tick = 0u;
            return exp_s;
        }
        return nullptr;
    }

    u64 Tick(u64 now_ticks, u64 threshold, const Stats& stats, u64 online_cpus, const std::vector<BlockedTask>& blocked)
    {
        if (now_ticks == 0u || threshold == 0u)
            return 0u;
        if (primed && now_ticks < last_now)
        {
            last_now = now_ticks;
            return 0u;
        }
        const bool sat = ObserveSaturation(now_ticks, stats, online_cpus);
        const u64 eff_thresh = sat ? ((threshold <= (~u64{0} / 2u)) ? (threshold * 2u) : ~u64{0}) : threshold;
        u64 emitted = 0u;
        for (const auto& b : blocked)
        {
            if (b.block_start_tick == 0u || b.block_start_tick > now_ticks)
                continue;
            const u64 stuck = now_ticks - b.block_start_tick;
            if (stuck < eff_thresh)
            {
                if (sat && stuck >= threshold)
                    ++deferrals;
                continue;
            }
            Slot* s = FindOrClaim(b.tid, now_ticks);
            if (s == nullptr)
                continue;
            const bool tracked = (s->warned_tid == b.tid);
            const bool suppressed = tracked && (now_ticks >= s->warned_at_tick) &&
                                    (now_ticks - s->warned_at_tick < diag::kHungTaskRewarmSuppressionTicks);
            if (suppressed)
                continue;
            s->warned_tid = b.tid;
            s->warned_at_tick = now_ticks;
            ++emitted;
        }
        return emitted;
    }
};

void TestHungTaskSaturationResilience()
{
    constexpr u64 kThresh = diag::kHungTaskThresholdTicks; // 3000
    HungTaskModel ht;

    // Prime baseline at tick 1000.
    EXPECT_EQ(ht.Tick(1000u, kThresh, {1000u, 500u, 200u, 2u}, 4u, {}), 0u);

    // 1. Heavy CPU saturation (0 idle delta, 12 runnable > 2*4 CPUs, ctx switches advancing):
    //    task blocked 3500 ticks (>= 3000, < 6000) MUST be deferred (F-040 tolerance).
    EXPECT_EQ(ht.Tick(4500u, kThresh, {4500u, 500u, 900u, 12u}, 4u, {{42u, 1000u}}), 0u);
    EXPECT_EQ(ht.deferrals, 1u);

    // 2. Genuine kernel deadlock under sustained saturation (blocked 6500 ticks >= 2*3000):
    //    MUST STILL FIRE so deadlocks are never masked!
    EXPECT_EQ(ht.Tick(7500u, kThresh, {7500u, 500u, 1800u, 12u}, 4u, {{42u, 1000u}}), 1u);

    // 3. Rate limit suppresses repeat on same TID inside 6000-tick window.
    EXPECT_EQ(ht.Tick(8000u, kThresh, {8000u, 500u, 2100u, 12u}, 4u, {{42u, 1000u}}), 0u);

    // 4. Stalled scheduler (delta_ctx == 0 even with 0 idle + backlog): NOT excused ->
    //    fires immediately at 1x threshold (3000)!
    EXPECT_EQ(ht.Tick(12000u, kThresh, {12000u, 500u, 2100u, 12u}, 4u, {{77u, 8500u}}), 1u);

    // 5. Clock sanity: zero now_ticks, regressed now_ticks, future block_start_tick -> 0 warnings.
    EXPECT_EQ(ht.Tick(0u, kThresh, {12500u, 600u, 2200u, 1u}, 4u, {{99u, 10u}}), 0u);
    EXPECT_EQ(ht.Tick(11000u, kThresh, {12500u, 600u, 2200u, 1u}, 4u, {{99u, 10u}}), 0u);
    EXPECT_EQ(ht.Tick(13000u, kThresh, {13000u, 700u, 2300u, 1u}, 4u, {{99u, 14000u}}), 0u);

    // 6. Expired slot reclamation: fill all 32 slots at tick 20000, advance past 6000-tick
    //    suppression window to tick 30000, verify TID 500 reclaims an expired slot and fires!
    std::vector<HungTaskModel::BlockedTask> flood;
    for (u64 tid = 100u; tid < 132u; ++tid)
        flood.push_back({tid, 15000u});
    EXPECT_EQ(ht.Tick(20000u, kThresh, {20000u, 2000u, 5000u, 2u}, 4u, flood), 32u);
    EXPECT_EQ(ht.Tick(30000u, kThresh, {30000u, 5000u, 8000u, 2u}, 4u, {{500u, 25000u}}), 1u);
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel symbol stubs required by linked TUs (suspend.cpp)
// ---------------------------------------------------------------------------

namespace duetos::arch
{
void SerialInit() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void LapicResume()
{
    ++g_plat.lapic_resumes;
}
void IoApicResume()
{
    ++g_plat.ioapic_resumes;
}
void HpetResume()
{
    ++g_plat.hpet_resumes;
}
u64 TssCurrentRsp0()
{
    return 0xFFFF800000100000ULL;
}
u64 SmpCpusOnline()
{
    return g_plat.cpus_online;
}
AcpiWakeContext& AcpiWakeContextGet()
{
    return g_plat.wake_ctx;
}
bool AcpiWakeArm()
{
    return g_plat.wake_arm_ok;
}
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)())
{
    if (enter_sleep != nullptr)
        enter_sleep();
    if (g_plat.suspend_enter_result != 0u && ctx != nullptr)
        ++ctx->resume_count;
    return g_plat.suspend_enter_result;
}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void Ps2KeyboardResume() {}
void Ps2MouseResume() {}
} // namespace duetos::drivers::input

namespace duetos::acpi
{
bool AcpiSleepTypeFor(u8 state, u8* a, u8* b)
{
    if (state != 3u || !g_plat.has_s3)
        return false;
    if (a != nullptr)
        *a = 5u;
    if (b != nullptr)
        *b = 5u;
    return true;
}
u64 FacsAddress()
{
    return g_plat.facs_addr;
}
u32 AcpiRunSleepPrep(u8)
{
    ++g_plat.sleep_prep_calls;
    return 0u;
}
void AcpiSleepWriteControl(u8, u8)
{
    ++g_plat.sleep_write_calls;
}
} // namespace duetos::acpi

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
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

int main()
{
    TestAcpiSlitParser();
    TestNumaDistanceBalancer();
    TestSmpS3StateMachineAndSuspend();
    TestVtdFaultIrqWiring();
    TestGuardScopedSelfTestNonInterference();
    TestHungTaskSaturationResilience();
    return duetos_host_test::finish_main("test_smp_s3_numa_iommu_wave15");
}
