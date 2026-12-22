// SPDX-License-Identifier: MIT
//
// Lost completion wake-ups in the NVMe, AHCI and virtio-blk waits.
//
// Each driver looks at the device, sees the command pending, then goes to
// sleep. When the interrupt handler runs on another CPU between those two
// steps its wake finds an empty wait queue, and the waiter used to sleep until
// its timeout: 1 tick (10 ms) for NVMe / AHCI, 2 ticks for virtio-blk.
//
// Production code, compiled verbatim via host_kernel_function: the wait loops
// (WaitForCqe, IssueSlot0, WaitForSlot), the NVMe and virtio-blk interrupt
// handlers' work functions, and the scheduler wait primitives they block on.
// Mirrored: the file-local driver structs and register accessors. The AHCI
// handler is modelled by its two externally visible steps (publish irq_seq,
// wake io_wait) because it walks HBA-global state.

#include "host_test_helper.h"
#include "storage_wait_model.h"

#include "drivers/storage/ahci.h"
#include "drivers/storage/nvme.h"
#include "log/klog.h"
#include "time/timekeeper.h"

#define DUETOS_VIRTIO_BLK_PURE_ONLY 1
#include "drivers/virtio/virtio_blk.cpp"
#include "drivers/virtio/virtio_pci.h"

#include <cstring>

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::arch
{
void Cli() {}
void Sti() {}
bool IsEmulator()
{
    return false;
}
u64 TimerTicks()
{
    return sched::g_tick_now;
}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return sched::g_tick_now * 10'000'000ull;
}
} // namespace duetos::time

// ---- NVMe ------------------------------------------------------------------
namespace duetos::drivers::storage::nvme_ut
{
constexpr u64 kRegCsts = 0x1C;
constexpr u64 kFallbackPauseBudget = 500ULL * 1000ULL * 1000ULL;

struct alignas(16) CqEntry
{
    u32 cmd_specific;
    u32 rsvd;
    u32 sqhd_sqid;
    u32 cid_phase_status;
};
struct Queue
{
    volatile CqEntry* cq;
    u32 entries;
    u32 cq_head;
    u32 expected_phase;
    u32 id;
    bool orphan;
    u16 orphan_cid;
};
struct Controller
{
    u32 index;
    Queue io;
    sync::SpinLock cq_irq_lock;
    u64 cq_irq_seq;
    u64 cq_backstop_hits;
    bool io_cq_ready_hint;
    u8 irq_vector;
    sched::WaitQueue cq_wait;
};
Controller g_ctrls[kMaxNvmeControllers];
CqEntry g_cq[4];
u32 g_csts = 1u;
u32 g_doorbell = 0u;

u32& Reg32(Controller&, u64)
{
    return g_csts;
}
volatile u32* CqHeadDoorbell(Controller&, u32)
{
    return &g_doorbell;
}
bool NvmeCstsGone(u32)
{
    return false;
}
void NvmeMarkGone(Controller&, u32) {}
bool HpetOnline()
{
    return true;
}
u64 HpetDeadlineMs(u64 ms)
{
    return sched::g_tick_now * 10u + ms;
}
bool HpetDeadlinePassed(u64 deadline)
{
    return sched::g_tick_now * 10u >= deadline;
}
bool NvmePanicWriteOnThisCpu()
{
    return false;
}
void CpuPause() {}
enum class CqeWait : u8
{
    Matched,
    Gone,
    TimedOut,
};
#include "swl_nvme_consume_cq_slot.inc"
#include "swl_nvme_irq_handler_for.inc"
#include "swl_nvme_wait_for_cqe.inc"

constexpr u16 kCid = 7u;
void PostCqe()
{
    g_cq[0].sqhd_sqid = 1u << 16u;
    g_cq[0].cid_phase_status = kCid | (1u << 16u);
}
void CompleteWithIrq()
{
    PostCqe();
    NvmeIrqHandlerFor(0u);
}
void Setup()
{
    sched::ModelReset();
    std::memset(static_cast<void*>(g_cq), 0, sizeof(g_cq));
    g_ctrls[0] = Controller{};
    g_ctrls[0].io.cq = g_cq;
    g_ctrls[0].io.entries = 4u;
    g_ctrls[0].io.expected_phase = 1u;
    g_ctrls[0].io.id = 1u;
    g_ctrls[0].irq_vector = 0x40u;
}
bool Wait()
{
    u32 dw3 = 0;
    u32 spec = 0;
    return WaitForCqe(g_ctrls[0], g_ctrls[0].io, kCid, 5000u, &dw3, &spec) == CqeWait::Matched;
}
} // namespace duetos::drivers::storage::nvme_ut

// ---- AHCI ------------------------------------------------------------------
namespace duetos::drivers::storage::ahci_ut
{
constexpr u64 kPortRegIs = 0x10;
constexpr u64 kPortRegTfd = 0x20;
constexpr u64 kPortRegSerr = 0x30;
constexpr u64 kPortRegCi = 0x38;
constexpr u32 kIsTfes = 1u << 30;
constexpr u32 kMmioGone = 0xFFFFFFFFu;

struct Port
{
    volatile u8* regs;
    u32 ctrl_idx;
    sync::SpinLock irq_lock;
    u64 irq_seq;
    u64 irq_backstop_hits;
    u32 irq_status_latched;
    sched::WaitQueue io_wait;
};
alignas(8) u8 g_regs[0x80];
Port g_port;

// PxIS / PxSERR are RW1C, PxCI is write-1-to-set.
struct RegRef
{
    volatile u8* base;
    u64 off;
    volatile u32& Raw() const { return *reinterpret_cast<volatile u32*>(base + off); }
    operator u32() const { return Raw(); }
    RegRef& operator=(u32 v)
    {
        if (off == kPortRegIs || off == kPortRegSerr)
            Raw() = Raw() & ~v;
        else
            Raw() = Raw() | v;
        return *this;
    }
};
RegRef Reg(volatile u8* base, u64 off)
{
    return RegRef{base, off};
}
bool AhciPanicBypassLocks()
{
    return false;
}
bool AhciPanicWriteOnThisCpu()
{
    return false;
}
bool ControllerUsesMsi(u32)
{
    return true;
}
void ClearPortSerrRw1c(volatile u8*) {}
bool AhciHpetOnline()
{
    return true;
}
u64 AhciHpetDeadlineMs(u64 ms)
{
    return sched::g_tick_now * 10u + ms;
}
bool AhciHpetDeadlinePassed(u64 deadline)
{
    return sched::g_tick_now * 10u >= deadline;
}
void Slot0FailedLocked(Port&) {}
void CpuPause() {}
#include "swl_ahci_issue_slot0.inc"

void ClearCi()
{
    Reg(g_regs, kPortRegCi).Raw() = 0u;
}
void CompleteWithIrq()
{
    ClearCi();
    __atomic_fetch_add(&g_port.irq_seq, 1u, __ATOMIC_SEQ_CST);
    sched::WaitQueueWakeAll(&g_port.io_wait);
}
void Setup()
{
    sched::ModelReset();
    std::memset(g_regs, 0, sizeof(g_regs));
    g_port = Port{};
    g_port.regs = g_regs;
}
} // namespace duetos::drivers::storage::ahci_ut

// ---- virtio-blk ------------------------------------------------------------
namespace duetos::drivers::virtio
{
namespace
{
u32 g_gone_reads = 0;
u32 g_used_ids[8];
u32 g_used_write = 0;
u32 g_used_read = 0;
} // namespace
bool VirtioPciDeviceGone(const VirtioPciLayout*)
{
    ++g_gone_reads;
    return false;
}
bool VirtioQueueTryPop(VirtioQueue*, u32* id, u32* len)
{
    if (g_used_read == g_used_write)
        return false;
    *id = g_used_ids[g_used_read++];
    *len = 0;
    return true;
}
} // namespace duetos::drivers::virtio

namespace duetos::drivers::virtio::vblk_ut
{
constexpr u32 kBlkSlots = 10;
constexpr u32 kBlkDescsPerSlot = 3;
constexpr u64 kBlkWaitChunkTicks = 2;

struct ReqSlot
{
    volatile u8 done;
    u8 in_use;
    u64 wake_seq;
    sched::WaitQueue wait;
};
struct DeviceState
{
    bool up;
    u8 irq_vector;
    u8 num_slots;
    VirtioPciLayout layout;
    VirtioQueue q;
    u64 irq_completions;
    u64 chunk_recoveries;
    ReqSlot slots[kBlkSlots];
    sync::SpinLock vq_lock;
    sched::WaitQueue cq_wait;
};
DeviceState g_blk;
struct FinalSweepCtx
{
    DeviceState* dev;
    u32 slot;
};
#include "swl_vblk_drain_used_ring_locked.inc"
#include "swl_vblk_wake_slots.inc"
#include "swl_vblk_drain_completed_slots.inc"
#include "swl_vblk_final_sweep.inc"
#include "swl_vblk_wait_for_slot.inc"

template <u32 kSlot> void PostUsed()
{
    g_used_ids[g_used_write++] = kSlot * kBlkDescsPerSlot;
}
template <u32 kSlot> void CompleteWithIrq()
{
    PostUsed<kSlot>();
    (void)DrainCompletedSlots(&g_blk, /*from_irq=*/true);
}
void Setup()
{
    sched::ModelReset();
    g_used_write = 0;
    g_used_read = 0;
    g_gone_reads = 0;
    g_blk = DeviceState{};
    g_blk.up = true;
    g_blk.irq_vector = 0x41u;
    g_blk.num_slots = 4;
    g_blk.slots[0].in_use = 1;
    g_blk.slots[1].in_use = 1;
}
} // namespace duetos::drivers::virtio::vblk_ut

namespace
{
using duetos::sched::g_at_sched_lock;
using duetos::sched::g_blocks;
using duetos::sched::g_slept_ticks;
using duetos::sched::g_while_asleep;

// The interrupt lands between the waiter's last look at the device and its
// enqueue: the command is already complete, so the waiter must not sleep.
void TestCompletionRacesEnqueue()
{
    {
        namespace ut = duetos::drivers::storage::nvme_ut;
        ut::Setup();
        g_at_sched_lock = &ut::CompleteWithIrq;
        EXPECT_TRUE(ut::Wait());
        EXPECT_EQ(g_slept_ticks, 0u);
        EXPECT_EQ(ut::g_ctrls[0].cq_backstop_hits, 0u);
    }
    {
        namespace ut = duetos::drivers::storage::ahci_ut;
        ut::Setup();
        g_at_sched_lock = &ut::CompleteWithIrq;
        EXPECT_TRUE(ut::IssueSlot0(ut::g_port, true));
        EXPECT_EQ(g_slept_ticks, 0u);
        EXPECT_EQ(ut::g_port.irq_backstop_hits, 0u);
    }
    {
        namespace ut = duetos::drivers::virtio::vblk_ut;
        ut::Setup();
        g_at_sched_lock = &ut::CompleteWithIrq<0>;
        EXPECT_TRUE(ut::WaitForSlot(&ut::g_blk, 0u, 0u));
        EXPECT_EQ(g_slept_ticks, 0u);
        EXPECT_EQ(ut::g_blk.chunk_recoveries, 0u);
    }
}

// Ordinary case: the interrupt wakes a sleeping waiter. Exactly one block, no
// tick spent, and virtio-blk pays no device-present MMIO read for it.
void TestInterruptWakesSleeper()
{
    {
        namespace ut = duetos::drivers::storage::nvme_ut;
        ut::Setup();
        g_while_asleep = &ut::CompleteWithIrq;
        EXPECT_TRUE(ut::Wait());
        EXPECT_EQ(g_blocks, 1u);
        EXPECT_EQ(g_slept_ticks, 0u);
        EXPECT_EQ(ut::g_ctrls[0].cq_backstop_hits, 0u);
    }
    {
        namespace ut = duetos::drivers::storage::ahci_ut;
        ut::Setup();
        g_while_asleep = &ut::CompleteWithIrq;
        EXPECT_TRUE(ut::IssueSlot0(ut::g_port, true));
        EXPECT_EQ(g_blocks, 1u);
        EXPECT_EQ(g_slept_ticks, 0u);
        EXPECT_EQ(ut::g_port.irq_backstop_hits, 0u);
    }
    {
        namespace ut = duetos::drivers::virtio::vblk_ut;
        ut::Setup();
        g_while_asleep = &ut::CompleteWithIrq<0>;
        EXPECT_TRUE(ut::WaitForSlot(&ut::g_blk, 0u, 0u));
        EXPECT_EQ(g_blocks, 1u);
        EXPECT_EQ(g_slept_ticks, 0u);
        EXPECT_EQ(ut::g_blk.irq_completions, 1u);
        EXPECT_EQ(ut::g_blk.chunk_recoveries, 0u);
        EXPECT_EQ(duetos::drivers::virtio::g_gone_reads, 0u);
    }
}

// The device completes the command but its interrupt never arrives: the
// timeout is still the backstop, and it is counted.
void TestMissedInterruptUsesCountedBackstop()
{
    {
        namespace ut = duetos::drivers::storage::nvme_ut;
        ut::Setup();
        g_while_asleep = &ut::PostCqe;
        EXPECT_TRUE(ut::Wait());
        EXPECT_EQ(g_slept_ticks, 1u);
        EXPECT_EQ(ut::g_ctrls[0].cq_backstop_hits, 1u);
    }
    {
        namespace ut = duetos::drivers::storage::ahci_ut;
        ut::Setup();
        g_while_asleep = &ut::ClearCi;
        EXPECT_TRUE(ut::IssueSlot0(ut::g_port, true));
        EXPECT_EQ(g_slept_ticks, 1u);
        EXPECT_EQ(ut::g_port.irq_backstop_hits, 1u);
    }
    {
        namespace ut = duetos::drivers::virtio::vblk_ut;
        ut::Setup();
        g_while_asleep = &ut::PostUsed<0>;
        EXPECT_TRUE(ut::WaitForSlot(&ut::g_blk, 0u, 0u));
        EXPECT_EQ(g_slept_ticks, 2u);
        EXPECT_EQ(ut::g_blk.chunk_recoveries, 1u);
    }
}

// virtio-blk: another slot's completion must not wake slot 0's owner.
void TestVirtioWakesOnlyTheOwner()
{
    namespace ut = duetos::drivers::virtio::vblk_ut;
    ut::Setup();
    g_while_asleep = []
    {
        ut::CompleteWithIrq<1>();
        EXPECT_TRUE(duetos::sched::g_task.state == duetos::sched::TaskState::Blocked);
        EXPECT_EQ(ut::g_blk.slots[1].done, 1u);
        ut::CompleteWithIrq<0>();
    };
    EXPECT_TRUE(ut::WaitForSlot(&ut::g_blk, 0u, 0u));
    EXPECT_EQ(g_blocks, 1u);
    EXPECT_EQ(g_slept_ticks, 0u);
}
} // namespace

int main()
{
    TestCompletionRacesEnqueue();
    TestInterruptWakesSleeper();
    TestMissedInterruptUsesCountedBackstop();
    TestVirtioWakesOnlyTheOwner();
    return ::duetos_host_test::finish_main("storage_wait_lost_wake");
}
