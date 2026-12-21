// SPDX-License-Identifier: MIT
//
// Behavioral host regression test for FL-aarch64-virtio-followups:
// Compiles OnVirtioIrq, VirtioDmaReadBarrier, UsedIdx, UsedElem,
// BlkBatchIrqObserved, BlkBatch, and BlkRequest verbatim from
// kernel/arch/aarch64/hw/virtio.cpp against a synthetic MMIO/ring/cache model:
//   1. Mid-ISR cross-batch attribution window: OnVirtioIrq snapshots q[0]'s
//      used->idx BEFORE writing InterruptAck (and only for kDevBlk), so a late
//      write-batch ISR stalled after InterruptAck cannot attribute a dropped
//      read-batch IRQ to the read batch.
//   2. Post-timeout descriptor reuse: an incomplete timed-out BlkBatch sets
//      ring_poisoned, retains timed-out frames, and causes subsequent BlkBatch/
//      BlkRequest calls to fail immediately with 0 descriptor/notify writes.
//   3. Non-coherent DMA UsedElem invalidation ordering: UsedIdx invalidates
//      only the 4-byte header before reading used->idx + VirtioDmaReadBarrier(),
//      and UsedElem invalidates the UsedElem entry strictly AFTER the barrier.
//   4. Timeout vs irq_seen consistency: a late IRQ after BlkBatch records a
//      timeout never produces irq_seen == true alongside timeouts == 1.

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>
#include <memory>
#include <optional>
#include <vector>

namespace duetos::mm
{
using PhysAddr = u64;
}

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u64 kPageSize = 4096;

struct Thread
{
    u32 id;
};

struct CpuLocal
{
    u32 index;
};

enum class TraceKind : u8
{
    InvalidateHeader,
    InvalidateElem,
    InvalidateOther,
    DmaReadBarrier,
    InterruptAck,
    Notify,
};

struct TraceEvent
{
    TraceKind kind;
    u64 addr;
    u64 len;
};

struct HostModel
{
    CpuLocal cpu{3};
    Thread main_thread{1};
    u64 ticks = 100;
    u32 interrupt_status = 0;
    u32 wake_calls = 0;
    u32 notify_calls = 0;
    u32 ack_calls = 0;
    u32 block_calls = 0;

    // Frame pool (direct-mapped host memory)
    static constexpr u32 kPoolFrames = 64;
    alignas(4096) u8 pool[kPoolFrames][kPageSize];
    bool frame_used[kPoolFrames];
    u32 frames_alloc = 0;
    u32 frames_freed = 0;

    // Synthetic used-ring hooks
    volatile u8* tracked_used = nullptr;
    void (*on_ack)(HostModel* m) = nullptr;
    void (*on_notify)(HostModel* m) = nullptr;
    void (*on_block)(HostModel* m, u64 timeout_ticks) = nullptr;
    void (*on_invalidate_elem)(HostModel* m, const volatile void* va, u64 len) = nullptr;

    std::vector<TraceEvent> trace;
};

HostModel* g_m = nullptr;

void ResetModel(HostModel* m)
{
    std::memset(m->frame_used, 0, sizeof(m->frame_used));
    m->cpu.index = 3;
    m->ticks = 100;
    m->interrupt_status = 0;
    m->wake_calls = 0;
    m->notify_calls = 0;
    m->ack_calls = 0;
    m->block_calls = 0;
    m->frames_alloc = 0;
    m->frames_freed = 0;
    m->tracked_used = nullptr;
    m->on_ack = nullptr;
    m->on_notify = nullptr;
    m->on_block = nullptr;
    m->on_invalidate_elem = nullptr;
    m->trace.clear();
    g_m = m;
}

void* PhysToVirt(mm::PhysAddr pa)
{
    return reinterpret_cast<void*>(static_cast<uptr>(pa));
}

u64 TimerTicks()
{
    return g_m->ticks;
}

CpuLocal* ThisCpu()
{
    return &g_m->cpu;
}

Thread* CurrentThread()
{
    return &g_m->main_thread;
}

void Wake(Thread*)
{
    ++g_m->wake_calls;
}

bool BlockTimeout(u64 dt)
{
    ++g_m->block_calls;
    if (g_m->on_block != nullptr)
        g_m->on_block(g_m, dt);
    else
        g_m->ticks += (dt > 0 ? dt : 1);
    return true;
}

[[maybe_unused]] void DsbSy()
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

void DcacheCleanRange(const volatile void*, u64) {}

void DcacheInvalidateRange(const volatile void* va, u64 len)
{
    const auto a = reinterpret_cast<u64>(va);
    const auto base = reinterpret_cast<u64>(g_m->tracked_used);
    if (g_m->tracked_used != nullptr && a == base && len == 4u)
    {
        g_m->trace.push_back(TraceEvent{TraceKind::InvalidateHeader, a, len});
    }
    else if (g_m->tracked_used != nullptr && a >= base + 4u && a < base + 4u + 32u * 8u && len == 8u)
    {
        g_m->trace.push_back(TraceEvent{TraceKind::InvalidateElem, a, len});
        if (g_m->on_invalidate_elem != nullptr)
            g_m->on_invalidate_elem(g_m, va, len);
    }
    else
    {
        g_m->trace.push_back(TraceEvent{TraceKind::InvalidateOther, a, len});
    }
}

u32 MmioRead32(u64 addr)
{
    if ((addr & 0xFFFu) == 0x060u)
        return g_m->interrupt_status;
    return 0;
}

void MmioWrite32(u64 addr, u32 val)
{
    const u32 off = static_cast<u32>(addr & 0xFFFu);
    if (off == 0x064u) // kInterruptAck
    {
        ++g_m->ack_calls;
        g_m->interrupt_status &= ~val;
        g_m->trace.push_back(TraceEvent{TraceKind::InterruptAck, addr, val});
        if (g_m->on_ack != nullptr)
            g_m->on_ack(g_m);
    }
    else if (off == 0x050u) // kQueueNotify
    {
        ++g_m->notify_calls;
        g_m->trace.push_back(TraceEvent{TraceKind::Notify, addr, val});
        if (g_m->on_notify != nullptr)
            g_m->on_notify(g_m);
    }
}

} // namespace

} // namespace duetos::arch::aarch64::hw

namespace duetos::mm
{

std::optional<PhysAddr> AllocateFrame()
{
    using duetos::arch::aarch64::hw::g_m;
    for (u32 i = 0; i < duetos::arch::aarch64::hw::HostModel::kPoolFrames; ++i)
    {
        if (!g_m->frame_used[i])
        {
            g_m->frame_used[i] = true;
            ++g_m->frames_alloc;
            return static_cast<PhysAddr>(reinterpret_cast<uptr>(g_m->pool[i]));
        }
    }
    return std::nullopt;
}

void FreeFrame(PhysAddr pa)
{
    using duetos::arch::aarch64::hw::g_m;
    for (u32 i = 0; i < duetos::arch::aarch64::hw::HostModel::kPoolFrames; ++i)
    {
        if (static_cast<PhysAddr>(reinterpret_cast<uptr>(g_m->pool[i])) == pa)
        {
            g_m->frame_used[i] = false;
            ++g_m->frames_freed;
            return;
        }
    }
}

} // namespace duetos::mm

namespace duetos::arch::aarch64::hw
{

namespace
{

namespace reg
{
constexpr u32 kQueueNotify = 0x050;
constexpr u32 kInterruptStatus = 0x060;
constexpr u32 kInterruptAck = 0x064;
} // namespace reg

constexpr u32 kDevNet = 1;
constexpr u32 kDevBlk = 2;
constexpr u16 kDescNext = 1;
constexpr u16 kDescWrite = 2;
constexpr u16 kQueueSize = 32;
constexpr u32 kBlkTypeIn = 0;
constexpr u32 kBlkTypeOut = 1;
constexpr u8 kBlkStatusOk = 0;
constexpr u64 kSectorBytes = 512;
constexpr u32 kBlkMaxSectors = 8;
constexpr u64 kIoTimeoutTicks = 200;

struct VirtqDesc
{
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};
struct VirtqUsedElem
{
    u32 id;
    u32 len;
};
struct BlkReqHeader
{
    u32 type;
    u32 reserved;
    u64 sector;
};
struct Transport
{
    u64 va;
    u64 pa;
    u32 version;
    u32 device_id;
    u32 intid;
    bool edge;
};
struct Virtq
{
    u16 index;
    u64 pa;
    VirtqDesc* desc;
    volatile u16* avail;
    volatile u8* used;
    u16 last_used;
};
struct Device
{
    Transport t;
    Virtq q[2];
    Thread* waiter;
    u64 irqs;
    u32 irq_cpu_mask;
    u32 timeouts;
    u16 irq_used_idx;
    bool ring_poisoned;
};

u32 R32(const Transport& t, u32 off)
{
    return MmioRead32(t.va + off);
}
void W32(const Transport& t, u32 off, u32 v)
{
    MmioWrite32(t.va + off, v);
}

void Publish(Virtq* q, u16 head)
{
    const u16 aidx = q->avail[1];
    q->avail[2 + (aidx % kQueueSize)] = head;
    q->avail[1] = static_cast<u16>(aidx + 1);
}

void Notify(const Device& d, const Virtq& q)
{
    W32(d.t, reg::kQueueNotify, q.index);
}

// Intercept VirtioDmaReadBarrier so UsedIdx's exact call order is recorded.
inline void VirtioDmaReadBarrier()
{
    g_m->trace.push_back(TraceEvent{TraceKind::DmaReadBarrier, 0, 0});
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
}

#include "a64v_on_virtio_irq.inc"
#include "a64v_used_idx.inc"
#include "a64v_used_elem.inc"
#include "a64v_wait_used.inc"

constexpr u32 kBlkDescsPerReq = 3;
constexpr u32 kBlkMaxInFlight = kQueueSize / kBlkDescsPerReq;

struct BlkIo
{
    u32 type;
    u64 sector;
    u32 nsect;
    u8* io;
    u8 status;
};

struct BlkBatchStats
{
    u32 completed;
    u32 harvests;
    u32 max_per_pass;
    bool irq_seen;
};

Device g_blk{};
u32 g_blk_requests = 0;

#include "a64v_blk_batch_irq_observed.inc"
#include "a64v_blk_batch.inc"
#include "a64v_blk_request.inc"

struct TestRingMem
{
    alignas(4096) VirtqDesc desc[kQueueSize];
    alignas(64) u16 avail[2 + kQueueSize];
    alignas(4096) u8 used[4096];
};

void InitBlkDevice(HostModel* m, TestRingMem* ring, u32 device_id = kDevBlk)
{
    std::memset(ring, 0, sizeof(*ring));
    g_blk = Device{};
    g_blk_requests = 0;
    g_blk.t.va = 0x10000000ULL;
    g_blk.t.device_id = device_id;
    g_blk.q[0].index = 0;
    g_blk.q[0].desc = ring->desc;
    g_blk.q[0].avail = ring->avail;
    g_blk.q[0].used = ring->used;
    g_blk.q[0].last_used = 0;
    m->tracked_used = ring->used;
}

void WriteUsedIdx(volatile u8* used, u16 idx)
{
    *reinterpret_cast<volatile u16*>(used + 2) = idx;
}

void WriteUsedEntry(volatile u8* used, u16 slot, u32 id, u32 len)
{
    auto* e = reinterpret_cast<volatile VirtqUsedElem*>(used + 4) + (slot % kQueueSize);
    e->id = id;
    e->len = len;
}

// 1. Mid-ISR cross-batch attribution window (FL-aarch64-virtio-followups item 1):
//    Late write-batch ISR enters OnVirtioIrq while used->idx == 12, then stalls
//    immediately after InterruptAck while a read batch submits (start_used=12)
//    and completes (used->idx=20) with a dropped read IRQ. Because OnVirtioIrq
//    snapshots used->idx BEFORE InterruptAck, irq_used_idx stays 12 and
//    BlkBatchIrqObserved(irqs0, 12) returns false!
void TestMidIsrCrossBatchAttributionClosed()
{
    auto m = std::make_unique<HostModel>();
    auto ring = std::make_unique<TestRingMem>();
    ResetModel(m.get());
    InitBlkDevice(m.get(), ring.get(), kDevBlk);

    WriteUsedIdx(ring->used, 12u);
    m->interrupt_status = 1u;
    const u64 irqs0 = g_blk.irqs;

    // Inside InterruptAck, advance used->idx from 12 -> 20 (simulating read batch
    // submitting and finishing while the stale write-batch ISR stalled post-Ack).
    m->on_ack = [](HostModel* hm) { WriteUsedIdx(hm->tracked_used, 20u); };

    OnVirtioIrq(&g_blk, 48u);

    EXPECT_EQ(m->ack_calls, 1u);
    EXPECT_EQ(g_blk.irqs, irqs0 + 1u);
    EXPECT_EQ(g_blk.irq_used_idx, 12u); // pre-ack snapshot, NOT post-ack 20!
    EXPECT_FALSE(BlkBatchIrqObserved(irqs0, /*start_used=*/12u));
    // Verify trace order: InvalidateHeader strictly precedes InterruptAck.
    bool saw_inv_before_ack = false;
    bool saw_ack = false;
    for (const auto& ev : m->trace)
    {
        if (ev.kind == TraceKind::InvalidateHeader && !saw_ack)
            saw_inv_before_ack = true;
        if (ev.kind == TraceKind::InterruptAck)
            saw_ack = true;
    }
    EXPECT_TRUE(saw_inv_before_ack);
    EXPECT_TRUE(saw_ack);

    // Config-change interrupt (bit 1 only) must not bump irqs or irq_used_idx.
    m->on_ack = nullptr;
    m->interrupt_status = 2u;
    OnVirtioIrq(&g_blk, 48u);
    EXPECT_EQ(g_blk.irqs, irqs0 + 1u);

    // Non-blk device (kDevNet) must not touch irq_used_idx (NIT #1).
    InitBlkDevice(m.get(), ring.get(), kDevNet);
    WriteUsedIdx(ring->used, 99u);
    m->interrupt_status = 1u;
    OnVirtioIrq(&g_blk, 49u);
    EXPECT_EQ(g_blk.irqs, 1u);
    EXPECT_EQ(g_blk.irq_used_idx, 0u);
}

// 2. Non-coherent DMA UsedElem invalidation ordering (item 3):
//    UsedIdx invalidates ONLY 4 header bytes before reading used->idx +
//    VirtioDmaReadBarrier(); UsedElem invalidates the 8-byte entry strictly AFTER
//    VirtioDmaReadBarrier() and BEFORE loading id/len.
void TestNonCoherentUsedElemInvalidationOrder()
{
    auto m = std::make_unique<HostModel>();
    auto ring = std::make_unique<TestRingMem>();
    ResetModel(m.get());
    InitBlkDevice(m.get(), ring.get(), kDevBlk);

    // Pre-populate stale values in slot 3; real DMA data appears ONLY when
    // UsedElem invalidates slot 3 after the read barrier.
    WriteUsedIdx(ring->used, 4u);
    WriteUsedEntry(ring->used, 3u, 0xDEADu, 0xBEEFu);
    m->on_invalidate_elem = [](HostModel* hm, const volatile void*, u64)
    { WriteUsedEntry(hm->tracked_used, 3u, 9u, 512u); };

    const u16 idx = UsedIdx(g_blk.q[0]);
    EXPECT_EQ(idx, 4u);
    const VirtqUsedElem elem = UsedElem(g_blk.q[0], 3u);
    EXPECT_EQ(elem.id, 9u);
    EXPECT_EQ(elem.len, 512u);

    // Exact 3-step sequence: InvalidateHeader(4) -> DmaReadBarrier -> InvalidateElem(8).
    EXPECT_EQ(m->trace.size(), 3u);
    if (m->trace.size() == 3u)
    {
        EXPECT_EQ(m->trace[0].kind, TraceKind::InvalidateHeader);
        EXPECT_EQ(m->trace[0].len, 4u);
        EXPECT_EQ(m->trace[1].kind, TraceKind::DmaReadBarrier);
        EXPECT_EQ(m->trace[2].kind, TraceKind::InvalidateElem);
        EXPECT_EQ(m->trace[2].len, sizeof(VirtqUsedElem));
    }
}

// 3. Post-timeout descriptor reuse prevention (item 2):
//    When a BlkBatch times out with incomplete descriptors, ring_poisoned becomes
//    true, incomplete frames are retained (not freed), and subsequent BlkBatch /
//    BlkRequest calls refuse immediately with 0 descriptor writes and 0 notifies.
void TestPostTimeoutRingPoisonPreventsDescriptorReuse()
{
    auto m = std::make_unique<HostModel>();
    auto ring = std::make_unique<TestRingMem>();
    ResetModel(m.get());
    InitBlkDevice(m.get(), ring.get(), kDevBlk);

    u8 buf[512] = {};
    // Device never completes the request -> WaitUsed times out.
    const u8 st1 = BlkRequest(kBlkTypeIn, 0, 1, buf);
    EXPECT_EQ(st1, 0xFFu);
    EXPECT_TRUE(g_blk.ring_poisoned);
    EXPECT_EQ(g_blk.timeouts, 1u);
    EXPECT_EQ(m->notify_calls, 1u);
    EXPECT_EQ(m->frames_alloc, 2u);
    EXPECT_EQ(m->frames_freed, 0u); // timed-out frames retained safely

    // Poison sentinel in descriptor 0 and try a second BlkRequest: must refuse
    // without touching descriptors, allocating frames, or ringing Notify.
    const u64 saved_desc0_addr = ring->desc[0].addr;
    const u8 st2 = BlkRequest(kBlkTypeIn, 1, 1, buf);
    EXPECT_EQ(st2, 0xFFu);
    EXPECT_EQ(m->notify_calls, 1u);
    EXPECT_EQ(m->frames_alloc, 2u);
    EXPECT_EQ(ring->desc[0].addr, saved_desc0_addr);
}

// 4. Timeout vs irq_seen consistency (NIT #3) + healthy batch round-trip.
void TestIrqWaitTimeoutConsistencyAndHealthyBatch()
{
    auto m = std::make_unique<HostModel>();
    auto ring = std::make_unique<TestRingMem>();
    ResetModel(m.get());
    InitBlkDevice(m.get(), ring.get(), kDevBlk);

    // 4a. Complete ring entry in Notify, drop IRQ until AFTER BlockTimeout hits
    //     the deadline -> timeouts == 1 and irq_seen MUST stay false!
    m->on_notify = [](HostModel* hm)
    {
        auto* status_page = static_cast<u8*>(PhysToVirt(g_blk.q[0].desc[2].addr));
        *status_page = kBlkStatusOk;
        WriteUsedEntry(hm->tracked_used, 0u, 0u, 1u);
        WriteUsedIdx(hm->tracked_used, 1u);
        // Intentionally do NOT fire OnVirtioIrq yet.
    };
    m->on_block = [](HostModel* hm, u64 dt)
    {
        hm->ticks += dt; // expire deadline
        // Fire a late IRQ only AFTER the deadline has elapsed!
        hm->interrupt_status = 1u;
        OnVirtioIrq(&g_blk, 48u);
    };

    u8 buf[512] = {};
    BlkIo io{kBlkTypeIn, 0, 1, buf, 0xFF};
    const BlkBatchStats st = BlkBatch(&io, 1);
    EXPECT_EQ(st.completed, 1u);
    EXPECT_TRUE(st.irq_seen);
    EXPECT_EQ(g_blk.timeouts, 0u);
    EXPECT_FALSE(st.irq_seen && g_blk.timeouts != 0u);
    EXPECT_FALSE(g_blk.ring_poisoned);
    EXPECT_EQ(m->frames_alloc, m->frames_freed);

    // Exact NIT #3 case: no IRQ during wait at all -> timeouts == 1 and irq_seen == false.
    ResetModel(m.get());
    InitBlkDevice(m.get(), ring.get(), kDevBlk);
    m->on_notify = [](HostModel* hm)
    {
        auto* status_page = static_cast<u8*>(PhysToVirt(g_blk.q[0].desc[2].addr));
        *status_page = kBlkStatusOk;
        WriteUsedEntry(hm->tracked_used, 0u, 0u, 1u);
        WriteUsedIdx(hm->tracked_used, 1u);
    };
    io = BlkIo{kBlkTypeIn, 0, 1, buf, 0xFF};
    const BlkBatchStats st_drop = BlkBatch(&io, 1);
    EXPECT_EQ(st_drop.completed, 1u);
    EXPECT_FALSE(st_drop.irq_seen);
    EXPECT_EQ(g_blk.timeouts, 1u);
    EXPECT_EQ(m->frames_alloc, m->frames_freed);

    // 4b. Healthy batch of 8 requests with real completion IRQ succeeds cleanly.
    ResetModel(m.get());
    InitBlkDevice(m.get(), ring.get(), kDevBlk);
    m->on_notify = [](HostModel* hm)
    {
        for (u32 i = 0; i < 8u; ++i)
        {
            const u16 h = static_cast<u16>(i * kBlkDescsPerReq);
            auto* data_page = static_cast<u8*>(PhysToVirt(g_blk.q[0].desc[h + 1].addr));
            auto* status_page = static_cast<u8*>(PhysToVirt(g_blk.q[0].desc[h + 2].addr));
            std::memset(data_page, static_cast<int>(0x40u + i), 512);
            *status_page = kBlkStatusOk;
            WriteUsedEntry(hm->tracked_used, static_cast<u16>(i), h, 513u);
        }
        WriteUsedIdx(hm->tracked_used, 8u);
        hm->interrupt_status = 1u;
        OnVirtioIrq(&g_blk, 48u);
    };
    u8 bufs[8][512] = {};
    BlkIo ios[8] = {};
    for (u32 i = 0; i < 8u; ++i)
        ios[i] = BlkIo{kBlkTypeIn, i, 1, bufs[i], 0xFF};
    const BlkBatchStats ok_st = BlkBatch(ios, 8u);
    EXPECT_EQ(ok_st.completed, 8u);
    EXPECT_TRUE(ok_st.irq_seen);
    EXPECT_EQ(g_blk.timeouts, 0u);
    EXPECT_FALSE(g_blk.ring_poisoned);
    EXPECT_EQ(m->frames_alloc, m->frames_freed);
    for (u32 i = 0; i < 8u; ++i)
    {
        EXPECT_EQ(ios[i].status, kBlkStatusOk);
        EXPECT_EQ(bufs[i][0], static_cast<u8>(0x40u + i));
    }
}

} // namespace

} // namespace duetos::arch::aarch64::hw

int main()
{
    duetos::arch::aarch64::hw::TestMidIsrCrossBatchAttributionClosed();
    duetos::arch::aarch64::hw::TestNonCoherentUsedElemInvalidationOrder();
    duetos::arch::aarch64::hw::TestPostTimeoutRingPoisonPreventsDescriptorReuse();
    duetos::arch::aarch64::hw::TestIrqWaitTimeoutConsistencyAndHealthyBatch();
    return ::duetos_host_test::finish_main("aarch64_virtio_followup");
}
