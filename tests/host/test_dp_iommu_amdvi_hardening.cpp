// Deep Pass FIX-dp-iommu-dma host tests for IOMMU / AMD-Vi hardening:
//   - db:s13:00 / gm:s13:00: AMD-Vi per-unit command lock, atomic batch slot
//     reservation, monotonic non-zero completion cookies, SMP/TSan concurrent
//     invalidations, and AMD IRT flush error propagation.
//   - gm:s13:01: stale Status.ComWaitInt cleared before CmdTail and never
//     OR-ed with the memory-store completion cookie when use_store is true.
//   - gm:s13:02: !EFR.IASup bring-up invalidates every active DTE and every
//     16-bit DomainID in bounded batches (and fails closed when !wait_hw_ready).
//   - db:s13:01: boot-time PCI-class scan grants 0 legacy-identity domains;
//     explicit IommuRequestLegacyIdentity enforces driver-tag + class match.
//   - db:s13:02: skipped firmware IOMMU unit refuses Strict / REQUIRE enable.
//   - db:s13:03: alias sibling BME fencing and fail-closed attach refusal.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/iommu/amdvi.h"
#include "drivers/iommu/amdvi_regs.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_paging.h"
#include "drivers/iommu/vtd_regs.h"
#include "mm/dma.h"

#include <array>
#include <atomic>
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
using namespace duetos::drivers::iommu::amdvi;
using namespace duetos::drivers::iommu::vtd;
using namespace duetos::drivers::iommu::vtd_paging;

constexpr u32 kPoolFrames = 512u;
constexpr u64 kPoolBase = 0x0000000010000000ULL;

struct FramePool
{
    alignas(4096) std::array<std::array<u8, 4096>, kPoolFrames> frames{};
    std::array<bool, kPoolFrames> used{};
};

FramePool g_pool;

u64 PoolAlloc(void*)
{
    for (u32 i = 0u; i < kPoolFrames; ++i)
    {
        if (!g_pool.used[i])
        {
            g_pool.used[i] = true;
            g_pool.frames[i].fill(0u);
            return kPoolBase + static_cast<u64>(i) * 4096ULL;
        }
    }
    return 0ULL;
}

void PoolFree(void*, u64 phys)
{
    const u64 idx = (phys - kPoolBase) / 4096ULL;
    if (idx >= kPoolFrames)
        std::abort();
    g_pool.used[idx] = false;
}

void* PoolPhysToVirt(void*, u64 phys)
{
    const u64 idx = (phys - kPoolBase) / 4096ULL;
    if (idx >= kPoolFrames)
        std::abort();
    return g_pool.frames[idx].data() + (phys & 0xFFFULL);
}

void WriteU32(u8* buf, u32 off, u32 v)
{
    std::memcpy(buf + off, &v, sizeof(v));
}

void WriteU64(u8* buf, u32 off, u64 v)
{
    std::memcpy(buf + off, &v, sizeof(v));
}

u64 ReadU64(const u8* buf, u32 off)
{
    u64 v = 0ULL;
    std::memcpy(&v, buf + off, sizeof(v));
    return v;
}

PageTableMemOps g_vtd_ops{};
VtdPagingState g_vtd_state{};
alignas(8) std::array<u8, 0x1000> g_vtd_mmio{};

bool SetUpStrictVtd()
{
    IommuResetForHostTest();
    VtdResetForHostTest();
    AmdViResetForHostTest();
    DmarResetForHostTest();
    IvrsResetForHostTest();
    g_pool.used.fill(false);

    g_vtd_ops = PageTableMemOps{};
    g_vtd_ops.alloc_frame = &PoolAlloc;
    g_vtd_ops.free_frame = &PoolFree;
    g_vtd_ops.phys_to_virt = &PoolPhysToVirt;

    VtdPagingBuildConfig bcfg{};
    bcfg.policy = IommuPolicyMode::Strict;
    bcfg.hw_supports_pt = true;
    bcfg.hw_supports_39bit = true;
    bcfg.hw_supports_48bit = true;
    bcfg.strict_unity_only = true;
    auto st_r = VtdPagingBuildWithOps(g_vtd_ops, bcfg);
    if (!st_r.has_value())
        return false;
    g_vtd_state = st_r.value();

    g_vtd_mmio.fill(0u);
    WriteU32(g_vtd_mmio.data(), kRegGsts, kGstsTes | kGstsRtps);
    VtdIommuInfo vinfo{};
    vinfo.register_base_phys = 0xFED90000ULL;
    vinfo.register_mmio = g_vtd_mmio.data();
    vinfo.cap_raw = kCapDrd | kCapDwd;
    vinfo.iotlb_register_offset = 0x800u;
    if (!VtdRegisterFakeIommuForHostTest(vinfo))
        return false;

    IommuAttachVtdHostBackend(g_vtd_ops, &g_vtd_state);
    IommuSetPolicyMode(IommuPolicyMode::Strict);
    IommuSetEnableResultForHostTest(true);
    return IommuEnableAtBoot().has_value();
}

// ---------------------------------------------------------------------------
// 1. gm:s13:01 -- Stale Status.ComWaitInt cleared pre-tail & never OR-ed with store
// ---------------------------------------------------------------------------
void TestAmdViStaleComWaitIntNotFalselyCompleted()
{
    AmdViResetForHostTest();
    alignas(16) std::array<u8, kMmioWindowBytes> mmio{};
    AmdViCommandRing4K ring{};
    volatile u64 cw_slot = 0ULL;

    AmdViIommuInfo info{};
    info.register_mmio = mmio.data();
    info.cmd_buf_virt = &ring;
    info.cmd_buf_phys = 0x10400000ULL;
    info.completion_phys = 0x10600000ULL;
    info.completion_virt = &cw_slot;

    // Pre-latch stale Status.ComWaitInt (left over from an earlier wait).
    WriteU64(mmio.data(), kRegStatus, kStatusComWaitInt);

    struct OrderTracker
    {
        void* mmio = nullptr;
        bool saw_status_clear_before_tail = false;
        bool saw_tail_write = false;
        u64 written_cookie = 0ULL;
        AmdViCommandRing4K* ring = nullptr;
        volatile u64* cw_slot = nullptr;
        bool deliver_wrong_cookie = false;
        bool deliver_right_cookie = false;
    };
    static OrderTracker g_trk{};
    g_trk = OrderTracker{mmio.data(), false, false, 0ULL, &ring, &cw_slot, false, false};

    AmdViSetHostMmioWriteHookForHostTest(
        [](void* base, u32 off, u64 val)
        {
            if (base != g_trk.mmio)
                return;
            if (off == kRegStatus && (val & kStatusComWaitInt) != 0ULL)
            {
                // Model W1C clearing of Status.ComWaitInt.
                u64 zero = 0ULL;
                std::memcpy(static_cast<u8*>(base) + kRegStatus, &zero, sizeof(zero));
                if (!g_trk.saw_tail_write)
                    g_trk.saw_status_clear_before_tail = true;
            }
            else if (off == kRegCmdTail)
            {
                g_trk.saw_tail_write = true;
                // Re-latch Status.ComWaitInt to prove polling does NOT trust it
                // while use_store is true!
                u64 stale = kStatusComWaitInt;
                std::memcpy(static_cast<u8*>(base) + kRegStatus, &stale, sizeof(stale));
                const u32 mask = static_cast<u32>(kRingPtrMask);
                const u32 prev_off = (static_cast<u32>(val & kRingPtrMask) - kRingEntryBytes) & mask;
                const u32 prev_slot = prev_off / kRingEntryBytes;
                const AmdViCommand& cw = g_trk.ring->entries[prev_slot];
                g_trk.written_cookie = cw.qword[1];
                if (g_trk.deliver_wrong_cookie)
                    __atomic_store_n(const_cast<u64*>(g_trk.cw_slot), cw.qword[1] ^ 1ULL, __ATOMIC_RELEASE);
                else if (g_trk.deliver_right_cookie)
                    __atomic_store_n(const_cast<u64*>(g_trk.cw_slot), cw.qword[1], __ATOMIC_RELEASE);
            }
        });

    // (a) No completion store: must TIMEOUT even though Status.ComWaitInt is set.
    auto r_timeout = AmdViCompletePaging(info, 0x0010u, 2u, 0ULL, true, true, /*wait_hw_ready=*/true);
    EXPECT_FALSE(r_timeout.has_value());
    if (!r_timeout.has_value())
        EXPECT_EQ(r_timeout.error(), core::ErrorCode::Timeout);
    EXPECT_TRUE(g_trk.saw_status_clear_before_tail);
    EXPECT_NE(g_trk.written_cookie, 0ULL);

    // Advance head so next batch has space.
    WriteU64(mmio.data(), kRegCmdHead, ReadU64(mmio.data(), kRegCmdTail));
    const u64 cookie1 = g_trk.written_cookie;

    // (b) Wrong/stale cookie written to *completion_virt: must STILL timeout.
    g_trk.saw_status_clear_before_tail = false;
    g_trk.saw_tail_write = false;
    g_trk.deliver_wrong_cookie = true;
    auto r_wrong = AmdViCompletePaging(info, 0x0010u, 2u, 0ULL, true, true, /*wait_hw_ready=*/true);
    EXPECT_FALSE(r_wrong.has_value());
    EXPECT_NE(g_trk.written_cookie, cookie1); // monotonic distinct cookie
    const u64 cookie2 = g_trk.written_cookie;

    // (c) Exact matching monotonic cookie written: must SUCCEED.
    WriteU64(mmio.data(), kRegCmdHead, ReadU64(mmio.data(), kRegCmdTail));
    g_trk.saw_status_clear_before_tail = false;
    g_trk.saw_tail_write = false;
    g_trk.deliver_wrong_cookie = false;
    g_trk.deliver_right_cookie = true;
    auto r_ok = AmdViCompletePaging(info, 0x0010u, 2u, 0ULL, true, true, /*wait_hw_ready=*/true);
    EXPECT_TRUE(r_ok.has_value());
    EXPECT_TRUE(g_trk.saw_status_clear_before_tail);
    EXPECT_NE(g_trk.written_cookie, cookie2);
    EXPECT_NE(g_trk.written_cookie, cookie1);

    AmdViSetHostMmioWriteHookForHostTest(nullptr);
}

// ---------------------------------------------------------------------------
// 2. db:s13:00 + gm:s13:00 -- Atomic batch ring-full check, SMP/TSan concurrency,
//    and AMD IRT flush failure propagation
// ---------------------------------------------------------------------------
void TestAmdViAtomicBatchAndSmpConcurrency()
{
    IommuResetForHostTest();
    AmdViResetForHostTest();
    alignas(16) std::array<u8, kMmioWindowBytes> mmio{};
    AmdViCommandRing4K ring{};
    volatile u64 cw_slot = 0ULL;

    AmdViIommuInfo info{};
    info.register_mmio = mmio.data();
    info.cmd_buf_virt = &ring;
    info.cmd_buf_phys = 0x10400000ULL;
    info.completion_phys = 0x10600000ULL;
    info.completion_virt = &cw_slot;
    info.enabled = true;

    // (a) Leave only 2 free slots; AmdViCompletePaging(invalidate_devtab=true)
    //     needs 3 slots -> must fail BadState with ZERO partial enqueues and
    //     tail completely unchanged!
    WriteU64(mmio.data(), kRegCmdHead, 0ULL);
    const u32 near_full_tail = (kRing4KEntries - 3u) * kRingEntryBytes; // 253 used -> 2 free
    info.cmd_tail_offset = near_full_tail;
    WriteU64(mmio.data(), kRegCmdTail, near_full_tail);
    const u32 sentinel_slot = near_full_tail / kRingEntryBytes;
    ring.entries[sentinel_slot].qword[0] = 0xDEADBEEF11223344ULL;
    ring.entries[sentinel_slot].qword[1] = 0x5566778899AABBCCULL;

    auto r_full = AmdViCompletePaging(info, 0x0020u, 3u, 0ULL, /*invalidate_devtab=*/true, true, false);
    EXPECT_FALSE(r_full.has_value());
    if (!r_full.has_value())
        EXPECT_EQ(r_full.error(), core::ErrorCode::BadState);
    EXPECT_EQ(info.cmd_tail_offset, near_full_tail);
    EXPECT_EQ(ReadU64(mmio.data(), kRegCmdTail), static_cast<u64>(near_full_tail));
    EXPECT_EQ(ring.entries[sentinel_slot].qword[0], 0xDEADBEEF11223344ULL);

    // (b) SMP / TSan stress: 4 threads concurrently call AmdViCompletePaging
    //     and AmdViInvalidateInterruptTable on the SAME registered unit.
    WriteU64(mmio.data(), kRegCmdHead, 0ULL);
    WriteU64(mmio.data(), kRegCmdTail, 0ULL);
    info.cmd_tail_offset = 0u;
    EXPECT_TRUE(AmdViRegisterFakeIommuForHostTest(info));

    struct SmpSim
    {
        void* mmio = nullptr;
        AmdViCommandRing4K* ring = nullptr;
        volatile u64* cw = nullptr;
        std::atomic<u32> total_cmds{0u};
        std::atomic<u32> cw_count{0u};
        std::atomic<u32> bad_opcodes{0u};
        std::atomic<u64> last_cookie{0ULL};
        std::atomic<u32> duplicate_cookies{0u};
    };
    static SmpSim g_smp{};
    g_smp.mmio = mmio.data();
    g_smp.ring = &ring;
    g_smp.cw = &cw_slot;
    g_smp.total_cmds.store(0u);
    g_smp.cw_count.store(0u);
    g_smp.bad_opcodes.store(0u);
    g_smp.last_cookie.store(0ULL);
    g_smp.duplicate_cookies.store(0u);

    AmdViSetHostMmioWriteHookForHostTest(
        [](void* base, u32 off, u64 val)
        {
            if (base != g_smp.mmio || off != kRegCmdTail)
                return;
            u64 head = 0ULL;
            std::memcpy(&head, static_cast<u8*>(base) + kRegCmdHead, sizeof(head));
            u32 h = static_cast<u32>(head & kRingPtrMask);
            const u32 t = static_cast<u32>(val & kRingPtrMask);
            while (h != t)
            {
                const AmdViCommand& c = g_smp.ring->entries[h / kRingEntryBytes];
                const u8 op = CommandOpcode(c);
                g_smp.total_cmds.fetch_add(1u, std::memory_order_relaxed);
                if (op == static_cast<u8>(AmdViCmdOpcode::CompletionWait))
                {
                    g_smp.cw_count.fetch_add(1u, std::memory_order_relaxed);
                    const u64 prev = g_smp.last_cookie.exchange(c.qword[1], std::memory_order_relaxed);
                    if (c.qword[1] == 0ULL || c.qword[1] == prev)
                        g_smp.duplicate_cookies.fetch_add(1u, std::memory_order_relaxed);
                    __atomic_store_n(const_cast<u64*>(g_smp.cw), c.qword[1], __ATOMIC_RELEASE);
                }
                else if (op != static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry) &&
                         op != static_cast<u8>(AmdViCmdOpcode::InvalidateIommuPages) &&
                         op != static_cast<u8>(AmdViCmdOpcode::InvalidateIntTable))
                {
                    g_smp.bad_opcodes.fetch_add(1u, std::memory_order_relaxed);
                }
                h = RingAdvanceOffset(h, kRing4KBytes);
            }
            const u64 nh = static_cast<u64>(h);
            std::memcpy(static_cast<u8*>(base) + kRegCmdHead, &nh, sizeof(nh));
        });

    constexpr u32 kThreads = 4u;
    constexpr u32 kIters = 150u;
    std::atomic<u32> failures{0u};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (u32 t = 0u; t < kThreads; ++t)
    {
        workers.emplace_back(
            [t, &failures]()
            {
                AmdViIommuInfo* unit = const_cast<AmdViIommuInfo*>(AmdViGetIommu(0u));
                for (u32 i = 0u; i < kIters; ++i)
                {
                    if ((i & 1u) == 0u)
                    {
                        if (!AmdViCompletePaging(*unit, static_cast<u16>(0x10u + t), static_cast<u16>(2u + t), 0ULL,
                                                 true, true, /*wait_hw_ready=*/true)
                                 .has_value())
                            failures.fetch_add(1u, std::memory_order_relaxed);
                    }
                    else
                    {
                        if (!AmdViInvalidateInterruptTable(*unit, static_cast<u16>(0x10u + t), /*wait_hw_ready=*/true)
                                 .has_value())
                            failures.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
            });
    }
    for (auto& th : workers)
        th.join();

    AmdViSetHostMmioWriteHookForHostTest(nullptr);
    EXPECT_EQ(failures.load(), 0u);
    EXPECT_EQ(g_smp.bad_opcodes.load(), 0u);
    EXPECT_EQ(g_smp.duplicate_cookies.load(), 0u);
    EXPECT_EQ(g_smp.cw_count.load(), kThreads * kIters);
    // Half calls enqueue 3 cmds (devtab+pages+cw), half enqueue 2 cmds (inttab+cw).
    const u32 expected_cmds = kThreads * ((kIters / 2u) * 3u + (kIters / 2u) * 2u);
    EXPECT_EQ(g_smp.total_cmds.load(), expected_cmds);

    // (c) AMD IRT flush error propagation (db:s13:00):
    //     When the AMD-Vi command ring is full, IommuAllocIntrRemapEntry must
    //     fail AND roll back the IRTE slot, and IommuFreeIntrRemapEntry must
    //     return the flush error instead of discarding it.
    IommuResetForHostTest();
    AmdViResetForHostTest();
    alignas(4096) std::array<AmdViIrte16B, 64> irt_storage{};
    AmdViIntrRemapTable irt{};
    EXPECT_TRUE(irt.Init16B(irt_storage.data(), 0x20000000ULL, 64u, 0x00A0u).has_value());

    AmdViIommuInfo flush_unit{};
    mmio.fill(0u);
    flush_unit.register_mmio = mmio.data();
    flush_unit.cmd_buf_virt = &ring;
    flush_unit.cmd_buf_phys = 0x10400000ULL;
    flush_unit.completion_phys = 0x10600000ULL;
    flush_unit.completion_virt = &cw_slot;
    flush_unit.enabled = true;

    alignas(32) std::array<AmdViDte, 256> dte_tab{};
    AmdViPagingState amd_st{};
    amd_st.dev_table_entries = 256u;
    amd_st.default_unity_only = true;
    PageTableMemOps amd_ops{};
    amd_ops.alloc_frame = &PoolAlloc;
    amd_ops.free_frame = &PoolFree;
    amd_ops.phys_to_virt = &PoolPhysToVirt;
    IommuAttachAmdViHostBackend(amd_ops, dte_tab.data(), 256u, &amd_st, nullptr, 0u, &flush_unit);
    EXPECT_TRUE(IommuAttachAmdViIntrRemapTable(&irt));

    // Fill ring completely so next flush fails with BadState.
    WriteU64(mmio.data(), kRegCmdHead, 0ULL);
    flush_unit.cmd_tail_offset = (kRing4KEntries - 1u) * kRingEntryBytes;
    WriteU64(mmio.data(), kRegCmdTail, flush_unit.cmd_tail_offset);

    IommuIntrRemapRequest req{};
    req.source_id = 0x00A0u;
    req.vector = 0x45u;
    req.dest_apic_id = 0u;
    auto alloc_fail = IommuAllocIntrRemapEntry(req);
    EXPECT_FALSE(alloc_fail.has_value());
    EXPECT_EQ(irt.AllocatedCount(), 0u); // rolled back cleanly!

    // Drain ring so alloc succeeds, then fill ring again and verify Free propagates error.
    WriteU64(mmio.data(), kRegCmdHead, flush_unit.cmd_tail_offset);
    auto alloc_ok = IommuAllocIntrRemapEntry(req);
    EXPECT_TRUE(alloc_ok.has_value());
    EXPECT_EQ(irt.AllocatedCount(), 1u);

    WriteU64(mmio.data(), kRegCmdHead, 0ULL);
    flush_unit.cmd_tail_offset = (kRing4KEntries - 1u) * kRingEntryBytes;
    WriteU64(mmio.data(), kRegCmdTail, flush_unit.cmd_tail_offset);
    auto free_fail = IommuFreeIntrRemapEntry(alloc_ok.value());
    EXPECT_FALSE(free_fail.has_value());
}

// ---------------------------------------------------------------------------
// 3. gm:s13:02 -- !EFR.IASup invalidates EVERY active DTE and EVERY 16-bit domain
// ---------------------------------------------------------------------------
void TestAmdViNoIaSupFullInvalidationCoverage()
{
    AmdViResetForHostTest();
    alignas(16) std::array<u8, kMmioWindowBytes> mmio{};
    AmdViCommandRing4K ring{};
    AmdViEventRing4K ev_ring{};
    volatile u64 cw_slot = 0ULL;

    AmdViIommuInfo info{};
    info.register_mmio = mmio.data();
    info.cmd_buf_virt = &ring;
    info.cmd_buf_phys = 0x10400000ULL;
    info.event_log_virt = &ev_ring;
    info.event_log_phys = 0x10500000ULL;
    info.completion_phys = 0x10600000ULL;
    info.completion_virt = &cw_slot;
    info.ia_sup = false;

    AmdViPagingState paging{};
    paging.dev_table_phys = 0x20000000ULL;
    paging.dev_table_bytes = 64u * 1024u;
    paging.dev_table_entries = 2048u;
    paging.pml4_phys = 0x20100000ULL;
    paging.pdpt_phys = 0x20200000ULL;
    paging.pt_levels = 4u;

    // Must fail closed without hardware progress.
    auto r_nowait = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/false);
    EXPECT_FALSE(r_nowait.has_value());
    EXPECT_FALSE(info.enabled);

    static std::vector<bool> g_seen_dev;
    static std::vector<bool> g_seen_dom;
    static void* g_sim_mmio = nullptr;
    static AmdViCommandRing4K* g_sim_ring = nullptr;
    static volatile u64* g_sim_cw = nullptr;
    static u32 g_max_batch_seen = 0u;

    g_seen_dev.assign(2048u, false);
    g_seen_dom.assign(65536u, false);
    g_sim_mmio = mmio.data();
    g_sim_ring = &ring;
    g_sim_cw = &cw_slot;
    g_max_batch_seen = 0u;

    AmdViSetHostMmioWriteHookForHostTest(
        [](void* base, u32 off, u64 val)
        {
            if (base != g_sim_mmio)
                return;
            if (off == kRegControl)
            {
                u64 st = 0ULL;
                if ((val & kCtrlCmdBufEn) != 0ULL)
                    st |= kStatusCmdBufRun;
                if ((val & kCtrlEventLogEn) != 0ULL)
                    st |= kStatusEventLogRun;
                std::memcpy(static_cast<u8*>(base) + kRegStatus, &st, sizeof(st));
                return;
            }
            if (off != kRegCmdTail)
                return;
            u64 head = 0ULL;
            std::memcpy(&head, static_cast<u8*>(base) + kRegCmdHead, sizeof(head));
            u32 h = static_cast<u32>(head & kRingPtrMask);
            const u32 t = static_cast<u32>(val & kRingPtrMask);
            u32 batch = 0u;
            while (h != t)
            {
                ++batch;
                const AmdViCommand& c = g_sim_ring->entries[h / kRingEntryBytes];
                const u8 op = CommandOpcode(c);
                if (op == static_cast<u8>(AmdViCmdOpcode::InvalidateDevtabEntry))
                {
                    const u16 devid = static_cast<u16>(c.qword[0] & 0xFFFFULL);
                    if (devid < g_seen_dev.size())
                        g_seen_dev[devid] = true;
                }
                else if (op == static_cast<u8>(AmdViCmdOpcode::InvalidateIommuPages))
                {
                    const u16 dom = static_cast<u16>((c.qword[0] >> 32u) & 0xFFFFULL);
                    const bool all_flags =
                        (c.qword[1] & (kCmdInvPagesSize | kCmdInvPagesPde)) == (kCmdInvPagesSize | kCmdInvPagesPde);
                    if (all_flags)
                        g_seen_dom[dom] = true;
                }
                else if (op == static_cast<u8>(AmdViCmdOpcode::CompletionWait))
                {
                    __atomic_store_n(const_cast<u64*>(g_sim_cw), c.qword[1], __ATOMIC_RELEASE);
                }
                h = RingAdvanceOffset(h, kRing4KBytes);
            }
            if (batch > g_max_batch_seen)
                g_max_batch_seen = batch;
            const u64 nh = static_cast<u64>(h);
            std::memcpy(static_cast<u8*>(base) + kRegCmdHead, &nh, sizeof(nh));
        });

    auto r_ok = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/true);
    AmdViSetHostMmioWriteHookForHostTest(nullptr);
    EXPECT_TRUE(r_ok.has_value());
    EXPECT_TRUE(info.enabled);
    EXPECT_TRUE(g_max_batch_seen > 0u && g_max_batch_seen <= 255u);

    u32 missing_devs = 0u;
    for (bool b : g_seen_dev)
        if (!b)
            ++missing_devs;
    u32 missing_doms = 0u;
    for (bool b : g_seen_dom)
        if (!b)
            ++missing_doms;
    EXPECT_EQ(missing_devs, 0u);
    EXPECT_EQ(missing_doms, 0u);
}

// ---------------------------------------------------------------------------
// 4. db:s13:02 -- Skipped firmware IOMMU unit fails closed under Strict/Require
// ---------------------------------------------------------------------------
void TestSkippedIommuUnitRefusesStrictEnable()
{
    IommuResetForHostTest();
    VtdResetForHostTest();
    AmdViResetForHostTest();

    // Pure verdict matrix.
    EXPECT_TRUE(IommuApplyUnitCoverageVerdict(IommuPolicyMode::Strict, false, 0u).has_value());
    EXPECT_TRUE(IommuApplyUnitCoverageVerdict(IommuPolicyMode::Passthrough, false, 1u).has_value());
    EXPECT_FALSE(IommuApplyUnitCoverageVerdict(IommuPolicyMode::Passthrough, true, 1u).has_value());
    EXPECT_FALSE(IommuApplyUnitCoverageVerdict(IommuPolicyMode::Strict, false, 1u).has_value());

    // End-to-end Intel Strict enable fails closed when 1 DRHD unit was skipped.
    IommuResetForHostTest();
    VtdResetForHostTest();
    IommuSetPolicyMode(IommuPolicyMode::Strict);
    IommuSetDetectedVendorForHostTest(IommuVendor::Intel);
    IommuSetEnableResultForHostTest(true);
    VtdSetSkippedUnitCountForHostTest(1u);

    auto intel_r = IommuEnableAtBoot();
    EXPECT_FALSE(intel_r.has_value());
    if (!intel_r.has_value())
        EXPECT_EQ(intel_r.error(), core::ErrorCode::BadState);
    EXPECT_FALSE(IommuTranslationActive());
    EXPECT_FALSE(IommuStrictIsolationActive());
    EXPECT_EQ(IommuDmaOps(), nullptr);

    // End-to-end AMD Strict enable fails closed when 1 IVHD unit was skipped.
    IommuResetForHostTest();
    AmdViResetForHostTest();
    IommuSetPolicyMode(IommuPolicyMode::Strict);
    IommuSetDetectedVendorForHostTest(IommuVendor::Amd);
    IommuSetEnableResultForHostTest(true);
    AmdViSetSkippedUnitCountForHostTest(2u);

    auto amd_r = IommuEnableAtBoot();
    EXPECT_FALSE(amd_r.has_value());
    EXPECT_FALSE(IommuTranslationActive());
    EXPECT_FALSE(IommuStrictIsolationActive());
    EXPECT_EQ(IommuDmaOps(), nullptr);
}

// ---------------------------------------------------------------------------
// 5. db:s13:01 -- No boot-time class auto-grant; explicit driver-bound opt-in only
// ---------------------------------------------------------------------------
void TestLegacyIdentityRequiresTrustedDriverOptIn()
{
    EXPECT_TRUE(SetUpStrictVtd());
    EXPECT_TRUE(IommuStrictIsolationActive());

    // Register a synthetic xHCI (0C/03/30) and a converted AHCI (01/06/01).
    IommuRegisterHostPciFunctionForHostTest(IommuHostPciFunction{0x00A0u, 0x1B36u, 0x0Cu, 0x03u, 0x30u});
    IommuRegisterHostPciFunctionForHostTest(IommuHostPciFunction{0x00FAu, 0x8086u, 0x01u, 0x06u, 0x01u});

    // Boot-time class scan must grant ZERO legacy-identity domains.
    EXPECT_EQ(IommuAssignLegacyIdentityDevices(), 0u);
    constexpr u64 kArbitraryRam = 0x0000000040000000ULL;
    EXPECT_FALSE(VtdWalkWithOps(g_vtd_ops, g_vtd_state, 0u, 0x14u, 0u, kArbitraryRam, true).has_value());

    // Spoofed/unknown tag refused.
    auto bad_tag = IommuRequestLegacyIdentity(0u, 0u, 0x14u, 0u, "untrusted-card");
    EXPECT_FALSE(bad_tag.has_value());
    EXPECT_EQ(bad_tag.error(), core::ErrorCode::PermissionDenied);

    // Mismatched driver tag vs class refused.
    auto wrong_driver = IommuRequestLegacyIdentity(0u, 0u, 0x14u, 0u, "intel-gpu");
    EXPECT_FALSE(wrong_driver.has_value());
    EXPECT_EQ(wrong_driver.error(), core::ErrorCode::PermissionDenied);

    // Converted class (AHCI) refused even with "xhci" or "ahci".
    auto conv_r = IommuRequestLegacyIdentity(0u, 0u, 0x1Fu, 2u, "xhci");
    EXPECT_FALSE(conv_r.has_value());
    EXPECT_EQ(conv_r.error(), core::ErrorCode::PermissionDenied);

    // Still trapped in unity-only default domain.
    EXPECT_FALSE(VtdWalkWithOps(g_vtd_ops, g_vtd_state, 0u, 0x14u, 0u, kArbitraryRam, true).has_value());

    // Trusted driver ("xhci") explicitly opting in succeeds, translates RAM,
    // is idempotent on restart, and blocks a later converted attach on that BDF.
    EXPECT_TRUE(IommuRequestLegacyIdentity(0u, 0u, 0x14u, 0u, "xhci").has_value());
    auto w = VtdWalkWithOps(g_vtd_ops, g_vtd_state, 0u, 0x14u, 0u, kArbitraryRam, true);
    EXPECT_TRUE(w.has_value());
    if (w.has_value())
        EXPECT_EQ(w.value(), kArbitraryRam);

    // Idempotent restart for same driver.
    EXPECT_TRUE(IommuRequestLegacyIdentity(0u, 0u, 0x14u, 0u, "xhci").has_value());
    // Converted attach on same BDF refused.
    const mm::DmaIommuOps* ops = IommuDmaOps();
    EXPECT_NE(ops, nullptr);
    if (ops != nullptr)
        EXPECT_FALSE(ops->attach(0u, 0u, 0x14u, 0u, "other").has_value());
}

// ---------------------------------------------------------------------------
// 6. db:s13:03 -- Alias sibling BME fencing & fail-closed refusal
// ---------------------------------------------------------------------------
void TestAliasSiblingBmeFencingAndFailClosed()
{
    EXPECT_TRUE(SetUpStrictVtd());
    const mm::DmaIommuOps* ops = IommuDmaOps();
    EXPECT_NE(ops, nullptr);
    if (ops == nullptr)
        return;

    constexpr u32 kCmdMemIoBme = 0x0007u;
    constexpr u32 kCmdMemIoNoBme = 0x0003u;

    // (a) Unbound sibling 05:02.0 behind alias 05:00.0 has BME=1; ancestor
    //     bridge 00:1e.0 also has BME=1. Attaching 05:01.0 must clear BME on
    //     05:02.0 while preserving BME on the ancestor bridge!
    IommuSetDmaAliasForHostTest(0x0508u, 0x0500u);
    IommuAddHostAliasSiblingForHostTest(IommuHostAliasSibling{0x0510u, 0x0500u, kCmdMemIoBme, false, false, false});
    IommuAddHostAliasSiblingForHostTest(IommuHostAliasSibling{0x0500u, 0x0500u, kCmdMemIoBme, false, false, true});

    auto a = ops->attach(0u, 0x05u, 0x01u, 0u, "virtio-rng");
    EXPECT_TRUE(a.has_value());
    u32 sib_cmd = 0u;
    EXPECT_TRUE(IommuGetHostAliasSiblingCmdForHostTest(0x0510u, &sib_cmd));
    EXPECT_EQ(sib_cmd, kCmdMemIoNoBme); // sibling BME cleared!
    u32 br_cmd = 0u;
    EXPECT_TRUE(IommuGetHostAliasSiblingCmdForHostTest(0x0500u, &br_cmd));
    EXPECT_EQ(br_cmd, kCmdMemIoBme); // ancestor bridge BME preserved!
    if (a.has_value())
        EXPECT_TRUE(ops->detach(a.value()).has_value());

    // (b) Sticky-BME sibling refuses to clear BME -> attach MUST fail closed!
    EXPECT_TRUE(SetUpStrictVtd());
    ops = IommuDmaOps();
    IommuSetDmaAliasForHostTest(0x0508u, 0x0500u);
    IommuAddHostAliasSiblingForHostTest(IommuHostAliasSibling{0x0510u, 0x0500u, kCmdMemIoBme, true, false, false});
    auto sticky_r = ops->attach(0u, 0x05u, 0x01u, 0u, "virtio-rng");
    EXPECT_FALSE(sticky_r.has_value());
    if (!sticky_r.has_value())
        EXPECT_EQ(sticky_r.error(), core::ErrorCode::BadState);
    EXPECT_FALSE(VtdWalkWithOps(g_vtd_ops, g_vtd_state, 0x05u, 0x00u, 0u, 0x40000000ULL, true).has_value());

    // (c) Unreadable sibling config space -> attach MUST fail closed!
    EXPECT_TRUE(SetUpStrictVtd());
    ops = IommuDmaOps();
    IommuSetDmaAliasForHostTest(0x0508u, 0x0500u);
    IommuAddHostAliasSiblingForHostTest(IommuHostAliasSibling{0x0510u, 0x0500u, 0xFFFFu, false, true, false});
    auto unread_r = ops->attach(0u, 0x05u, 0x01u, 0u, "virtio-rng");
    EXPECT_FALSE(unread_r.has_value());
    if (!unread_r.has_value())
        EXPECT_EQ(unread_r.error(), core::ErrorCode::Corrupt);
}

} // namespace

int main()
{
    TestAmdViStaleComWaitIntNotFalselyCompleted();
    TestAmdViAtomicBatchAndSmpConcurrency();
    TestAmdViNoIaSupFullInvalidationCoverage();
    TestSkippedIommuUnitRefusesStrictEnable();
    TestLegacyIdentityRequiresTrustedDriverOptIn();
    TestAliasSiblingBmeFencingAndFailClosed();
    return ::duetos_host_test::finish_main("dp_iommu_amdvi_hardening");
}
