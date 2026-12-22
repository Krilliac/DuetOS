// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass findings C-S2 and C-S8 (NVMe part):
//
//   S2  SubmitAndWait must match a completion to its command by CID/SQID
//       (NVMe base spec 2.0 sec 4.6), discard stale CQEs, and reclaim a
//       timed-out command before it reports failure: Abort (admin 08h), or a
//       controller reset (CC.EN=0, CSTS.RDY=0) when the Abort fails. The DSM
//       path must not free its range page while the controller may still own it.
//   S8  The panic writer must never read (and persist) bytes past the end of
//       the caller's payload when the payload is not sector-sized.
//   Review r1: S3 resume (IF=0, tasks frozen) re-creates the I/O queues
//       without taking any queue mutex, and a ring-3 crash dump (trap
//       context, IF=0) only try-locks the staging/queue locks: when one is
//       held it skips the persist and never blocks on it.
//   DP-10: ResumeController keeps `suspended` set until it has finished (so
//       NvmeHotplugPoll / HandleDetachController cannot detach a controller
//       mid-resume), HandleDetachController refuses a suspended controller,
//       and the resume lock bypass belongs to the resuming CPU only (a suspend
//       rolled back with the APs live must not let their lock takers bypass).
//   DP-11: a ring-3 dump write (TryOnly) that times out while admin.lock is
//       held elsewhere must not quiesce the live disk: the command is left
//       as the queue's orphan, a later TryOnly persist never reuses the
//       staging buffer it names, and task-context I/O reclaims it first.
//   B21 (G3): the panic writer belongs to one CPU; another CPU's live I/O on
//       an MSI-X controller keeps sleeping on cq_wait instead of polling.
//
// The production functions are compiled verbatim from kernel/drivers/storage/
// nvme.cpp via host_kernel_function (SubmitAndWait and its helpers,
// SubmitDsmTrimInternal, NvmeDoIo/NvmeDoIoBounded, BuildPrp,
// PanicWriteChunked). Mirrored (not linked): the file-local Controller/Queue/
// SqEntry/CqEntry layouts and constants, the lock scopes, and the register
// accessors. Physical addresses are identity-mapped host pointers.
//
// A fake controller runs on every CpuPause / HpetDeadlinePassed call: it
// consumes SQEs up to the SQ tail doorbell, performs reads/writes against an
// in-memory medium, and posts CQEs per scenario (immediately, after a delay,
// never, as a late completion, or preceded by a stray CQE). It honours or
// ignores Abort and drops CSTS.RDY (aborting everything) when CC.EN is cleared.

#include "host_test_helper.h"

#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "diag/fma/ereport.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace duetos::mm
{
using PhysAddr = u64;
constexpr u64 kPageSize = 4096;
// Direct DMA from caller pages: whether the buffer translates and whether the
// controller's IOMMU domain covers it are inputs of the tests.
struct DmaDevice
{
    bool maps_caller_pages;
};
u64 g_range_checks = 0;
bool TryVirtToPhys(uptr virt, PhysAddr* out_phys)
{
    *out_phys = virt;
    return true;
}
bool DmaRangeIsMapped(const DmaDevice& dev, PhysAddr, u64)
{
    ++g_range_checks;
    return dev.maps_caller_pages;
}
} // namespace duetos::mm

namespace
{
int g_mutex_depth = 0;
int g_mutex_acquires = 0;
int g_msix_set_calls = 0;
int g_msix_unmask_calls = 0;
duetos::u8 g_msix_last_apic_id = 0;
bool g_panic_in_progress = false;
std::vector<duetos::u64> g_freed_frames;
// Mutexes another (frozen / preempted) task holds. MutexLock on one of them
// would sleep in the kernel: counted in g_blocked_on_held, never acquired.
std::vector<const duetos::sched::Mutex*> g_held_elsewhere;
int g_blocked_on_held = 0;
int g_wait_blocks = 0; // B21: MSI-X completion sleeps (WaitForCqe)
void OnSleepTick();    // a driver sleep outside WaitForCqe (defined with the direct-DMA tests)
bool HeldElsewhere(const duetos::sched::Mutex* m)
{
    return std::find(g_held_elsewhere.begin(), g_held_elsewhere.end(), m) != g_held_elsewhere.end();
}
} // namespace

namespace duetos::sched
{
void MutexLock(Mutex* m)
{
    if (HeldElsewhere(m))
        ++g_blocked_on_held;
    ++g_mutex_depth;
    ++g_mutex_acquires;
}
bool MutexTryLock(Mutex* m)
{
    if (HeldElsewhere(m))
        return false;
    ++g_mutex_depth;
    ++g_mutex_acquires;
    return true;
}
void MutexUnlock(Mutex*)
{
    --g_mutex_depth;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeout(WaitQueue*, const u64* sequence, u64 observed, u64)
{
    if (*sequence != observed)
        return WaitQueueBlockResult::SequenceChanged;
    ++g_wait_blocks;
    return WaitQueueBlockResult::TimedOut;
}
void SchedSleepTicks(u64)
{
    OnSleepTick();
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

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
u32 LapicRead(u64)
{
    return 0;
}
bool IsEmulator()
{
    return false;
}
// DP-10: the CPU the test pretends to run on (production: arch/x86_64/lapic.cpp).
duetos::u32 g_fake_apic_id = 0;
u32 LapicCurrentId()
{
    return g_fake_apic_id;
}
// Production: arch/x86_64/traps.cpp, set by core::Panic / the trap panic path
// before the NMI broadcast; never set by the ring-3 crash minidump path.
bool PanicInProgress()
{
    return g_panic_in_progress;
}
} // namespace duetos::arch

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::fs::gpt
{
bool GptFindCrashDumpRegion(u32, u64*, u64*)
{
    return false;
}
} // namespace duetos::fs::gpt

namespace
{
struct PciCfgWrite
{
    duetos::u8 offset;
    duetos::u32 value;
};
std::vector<PciCfgWrite> g_pci_writes;
duetos::u32 g_pci_cmd = 0x0006u; // MMIO + bus master
bool g_pci_cmd_stuck = false;    // config writes to Command are ignored
duetos::u8 g_pci_disk_slot = 0;  // the disk's PCI device number; 0 = as Setup leaves pci_addr
} // namespace

namespace duetos::drivers::pci
{
// Only the disk's own function answers; any other one is not a bus master.
u32 PciConfigRead32(DeviceAddress addr, u8 offset)
{
    if (addr.device != g_pci_disk_slot)
        return 0u;
    return offset == 0x04 ? g_pci_cmd : 0u;
}
void PciConfigWrite32(DeviceAddress addr, u8 offset, u32 value)
{
    if (addr.device != g_pci_disk_slot)
        return;
    g_pci_writes.push_back({offset, value});
    if (offset == 0x04 && !g_pci_cmd_stuck)
        g_pci_cmd = value;
}
void PciMsixSetEntry(volatile void*, u16, u16, u8 apic_id, u8)
{
    ++g_msix_set_calls;
    g_msix_last_apic_id = apic_id;
}
void PciMsixUnmaskEntry(volatile void*, u16, u16)
{
    ++g_msix_unmask_calls;
}
void PciMsixEnable(DeviceAddress) {}
void PciMsixFunctionUnmask(DeviceAddress) {}
void PciMsixFunctionMask(DeviceAddress) {}
} // namespace duetos::drivers::pci

namespace duetos::drivers::storage
{
const char* NvmeStatusName(u8, u8)
{
    return "status";
}
const char* NvmeOpcodeName(u8, u8)
{
    return "opcode";
}
bool NvmeNoDiskWriteEnabled()
{
    return false;
}
bool g_buffer_is_direct = true;
bool BlockBufferIsDmaDirect(const void*, u64)
{
    return g_buffer_is_direct;
}
duetos::u32 g_unregistered_handles = 0;
u32 BlockDeviceReattach(u32, const BlockDesc&)
{
    return kBlockHandleInvalid;
}
bool BlockDeviceUnregister(u32)
{
    ++g_unregistered_handles;
    return true;
}
u64 NvmeDumpReservedLba()
{
    return 100u;
}

void ModelTick();              // fake controller step (defined below)
void ModelQueueReset();        // controller (re-)enable: queue state back to empty
void ModelZeroFrame(u64 phys); // ZeroFrame on one of the test's queue arrays

namespace
{
// ---- mirrored constants / types from nvme.cpp -----------------------------
constexpr u64 kRegCc = 0x14;
constexpr u64 kRegCsts = 0x1C;
constexpr u64 kRegAqa = 0x24;
constexpr u64 kRegAsq = 0x28;
constexpr u64 kRegAcq = 0x30;
constexpr u32 kHostMpsEncoding = 0;
constexpr u8 kAdminOpCreateSq = 0x01;
constexpr u8 kAdminOpCreateCq = 0x05;
constexpr u64 kDoorbellBase = 0x1000;
constexpr u32 kCcEnable = 1U << 0;
constexpr u32 kCstsReady = 1U << 0;
constexpr u32 kCstsCfs = 1U << 1;
constexpr u16 kPciCmdBusMaster = 1U << 2;
constexpr u8 kAdminOpAbort = 0x08;
constexpr u8 kIoOpWrite = 0x01;
constexpr u8 kIoOpRead = 0x02;
constexpr u32 kIoBufPages = 16;
constexpr u32 kIoBufBytes = kIoBufPages * mm::kPageSize;
constexpr u32 kDirectMaxBytes = 1024u * 1024u;
constexpr u64 kDmaStopPollTicks = 10;
constexpr u64 kFallbackPauseBudget = 500ULL * 1000ULL * 1000ULL;
constexpr u32 kMmioGone = 0xFFFFFFFFu;

struct alignas(64) SqEntry
{
    u32 cdw0;
    u32 nsid;
    u64 rsvd;
    u64 mptr;
    u64 prp1;
    u64 prp2;
    u32 cdw10;
    u32 cdw11;
    u32 cdw12;
    u32 cdw13;
    u32 cdw14;
    u32 cdw15;
};
static_assert(sizeof(SqEntry) == 64);

struct alignas(16) CqEntry
{
    u32 cmd_specific;
    u32 rsvd;
    u32 sqhd_sqid;
    u32 cid_phase_status;
};
static_assert(sizeof(CqEntry) == 16);

struct Queue
{
    volatile SqEntry* sq;
    volatile CqEntry* cq;
    mm::PhysAddr sq_phys;
    mm::PhysAddr cq_phys;
    u32 entries;
    u32 sq_tail;
    u32 cq_head;
    u32 expected_phase;
    u32 id;
    bool orphan; // DP-11
    u16 orphan_cid;
    sched::Mutex lock;
};

struct NvmeNsCookie
{
    u32 ctrl_idx;
    u32 slot_idx;
    u32 nsid;
};

struct Controller
{
    u32 index;
    volatile u8* mmio;
    u64 cap;
    u32 version;
    u32 max_queue_entries;
    u32 mps_min;
    u32 mps_max;
    u16 pci_vendor_id;
    u16 pci_device_id;
    bool bar0_is_64bit;
    NvmeNsCookie ns_cookies[kNvmeMaxNamespaces];
    NvmeControllerCaps id_caps;
    NvmeCmbInfo cmb;
    NvmeQuirkMatch quirks;
    NvmeSmartLog last_smart;
    bool id_caps_valid;
    u32 held_buffers;
    u64 cap_to_ms;
    u32 admin_queue_entries;
    u32 io_queue_entries;
    u32 doorbell_stride_bytes;
    u32 mdts_max_bytes;
    Queue admin;
    Queue io;
    u32 ns_sector_size;
    NvmeNamespaceDesc namespaces[kNvmeMaxNamespaces];
    u32 ns_count;
    u32 next_cid;
    mm::PhysAddr io_buf_phys;
    u8* io_buf_virt;
    mm::PhysAddr prp_list_phys;
    u64* prp_list_virt;
    mm::DmaDevice* dma;
    u32 block_handle;
    bool online;
    bool has_pci_addr;
    pci::DeviceAddress pci_addr;
    sched::Mutex staging_lock;
    sync::SpinLock cq_irq_lock;
    u64 cq_irq_seq;
    u64 cq_backstop_hits;
    bool io_cq_ready_hint;
    u8 irq_vector;
    sched::WaitQueue cq_wait;
    bool pending_detach;
    bool faulted;
    bool dma_quiesce_failed;
    pci::MsixRoute msix_route;
    bool suspended;
    bool suspended_online;
    // DP-10 (HandleDetachController).
    sched::Mutex lifecycle_lock;
    u64 ns_sector_count;
    u32 ns_block_handles[kNvmeMaxNamespaces];
    u32 prev_ns_block_handles[kNvmeMaxNamespaces];
    bool detached;
};

Controller g_ctrls[1];
u32 g_ctrl_count = 1;
bool g_nvme_init_done = true;
constinit bool g_panic_write_active = false;
constinit bool g_resume_polled_active = false;
constinit bool g_panic_write_lock_busy = false;
constinit bool g_panic_last_ok = false;
constinit u64 g_panic_last_bytes = 0;
constinit u32 g_nvme_in_flight = 0;

// B21: production nvme.cpp keys the panic writer on its CPU.
[[maybe_unused]] constexpr u32 kNoPanicWriteCpu = 0xFFFFFFFFu;
[[maybe_unused]] constinit u32 g_panic_write_apic = kNoPanicWriteCpu;
// DP-10 state: the resuming CPU owns the lock bypass (production nvme.cpp).
[[maybe_unused]] constexpr u32 kNoResumeCpu = 0xFFFFFFFFu;
[[maybe_unused]] constinit u32 g_resume_polled_apic = kNoResumeCpu;
[[maybe_unused]] u32 NvmeCurrentApicId()
{
    return arch::LapicCurrentId();
}
// B21: the production owner-word updates and the suspend in-flight test.
#include "nvc_panic_write_begin.inc"
#include "nvc_panic_write_end.inc"
#include "nvc_io_or_dump_in_flight.inc"
// Mirror of the production PanicWriteScope (a struct cannot be extracted);
// both halves are the production functions.
struct PanicWriteScope
{
    PanicWriteScope() { NvmePanicWriteBegin(); }
    ~PanicWriteScope() { NvmePanicWriteEnd(); }
};
// DP-10 ordering: g_ctrls[0].online as seen when the resume bypass ended.
// The production ResumeController must end ResumePolledScope before it
// publishes `online`, so this must read false on a successful resume.
bool g_bypass_ended = false;
bool g_online_when_bypass_ended = true;
// Mirror of the production ResumePolledScope. Sets the pre-DP-10 global flag
// too, so a HEAD NvmePanicBypassLocks (which reads it) behaves as it did.
struct ResumePolledScope
{
    ResumePolledScope()
    {
        g_resume_polled_active = true;
        g_resume_polled_apic = NvmeCurrentApicId();
    }
    ~ResumePolledScope()
    {
        g_resume_polled_active = false;
        g_resume_polled_apic = kNoResumeCpu;
        g_bypass_ended = true;
        g_online_when_bypass_ended = __atomic_load_n(&g_ctrls[0].online, __ATOMIC_ACQUIRE);
    }
};
// Mirror of the production ResumeSuspendedScope (absent before DP-10).
struct ResumeSuspendedScope
{
    Controller& ctrl;
    explicit ResumeSuspendedScope(Controller& c) : ctrl(c) {}
    ~ResumeSuspendedScope() { ctrl.suspended = false; }
};
constinit u32 g_nvme_lifecycle_busy = 0;
struct NvmeLifecycleBusyScope
{
    NvmeLifecycleBusyScope() { ++g_nvme_lifecycle_busy; }
    ~NvmeLifecycleBusyScope() { --g_nvme_lifecycle_busy; }
};

// Pre-fix lock-bypass rule (HEAD QueueSubmitScope: held = !g_panic_write_active),
// used only when the production NvmePanicBypassLocks is absent from the source:
// a non-template function of the same name always wins overload resolution.
template <int = 0> bool NvmePanicBypassLocks()
{
    return g_panic_write_active;
}
// Pre-B21 there is no per-CPU owner: only the fixed tree defines this.
template <int = 0> bool NvmePanicWriteOnThisCpu()
{
    return g_panic_write_active;
}
#include "nvc_panic_write_on_cpu.inc"
#include "nvc_panic_bypass.inc"

// Mirrored enums (production nvme.cpp, review r1).
enum class NvmeLockWait : u8
{
    Block,
    TryOnly,
};
enum class NvmeLockTake : u8
{
    Bypassed,
    Held,
    Busy,
};
// Pre-r1 acquire rule (always sleep unless bypassed), used only when the
// production NvmeTakeQueueLock is absent from the source.
template <int = 0> NvmeLockTake NvmeTakeQueueLock(sched::Mutex* m, NvmeLockWait)
{
    if (NvmePanicBypassLocks())
        return NvmeLockTake::Bypassed;
    sched::MutexLock(m);
    return NvmeLockTake::Held;
}
#include "nvc_take_queue_lock.inc"

// Mirror of the production QueueSubmitScope; the acquire decision itself is
// the production NvmeTakeQueueLock.
struct QueueSubmitScope
{
    sched::Mutex* m;
    NvmeLockTake take;
    explicit QueueSubmitScope(sched::Mutex& mu, NvmeLockWait wait = NvmeLockWait::Block)
        : m(&mu), take(NvmeTakeQueueLock(&mu, wait))
    {
    }
    ~QueueSubmitScope()
    {
        if (take == NvmeLockTake::Held)
            sched::MutexUnlock(m);
    }
    bool Acquired() const { return take != NvmeLockTake::Busy; }
};

struct NvmeIoFlightScope
{
    NvmeIoFlightScope() { ++g_nvme_in_flight; }
    ~NvmeIoFlightScope() { --g_nvme_in_flight; }
};

volatile u32* SqTailDoorbell(Controller& ctrl, u32 qid)
{
    return reinterpret_cast<volatile u32*>(ctrl.mmio + kDoorbellBase +
                                           static_cast<u64>(2u * qid) * ctrl.doorbell_stride_bytes);
}
volatile u32* CqHeadDoorbell(Controller& ctrl, u32 qid)
{
    return reinterpret_cast<volatile u32*>(ctrl.mmio + kDoorbellBase +
                                           static_cast<u64>(2u * qid + 1u) * ctrl.doorbell_stride_bytes);
}
inline volatile u32& Reg32(Controller& ctrl, u64 offset)
{
    return *reinterpret_cast<volatile u32*>(ctrl.mmio + offset);
}
inline volatile u64& Reg64(Controller& ctrl, u64 offset)
{
    return *reinterpret_cast<volatile u64*>(ctrl.mmio + offset);
}
void CpuPause()
{
    ModelTick();
}
bool NvmeCstsGone(u32 csts)
{
    return csts == kMmioGone || (csts & kCstsCfs) != 0;
}
void NvmeMarkGone(Controller& ctrl, u32)
{
    if (__atomic_exchange_n(&ctrl.online, false, __ATOMIC_SEQ_CST))
        __atomic_store_n(&ctrl.pending_detach, true, __ATOMIC_RELEASE);
}

// Fake HPET: 1 ms per deadline poll; every poll also steps the controller.
u64 g_clock_ms = 0;
bool HpetOnline()
{
    return true;
}
u64 HpetDeadlineMs(u64 ms)
{
    return g_clock_ms + ms;
}
bool HpetDeadlinePassed(u64 deadline)
{
    ++g_clock_ms;
    ModelTick();
    return g_clock_ms >= deadline;
}

// ---- mm fakes (identity-mapped) -------------------------------------------
alignas(4096) u8 g_dsm_page[4096];
u64 g_dsm_page_allocs = 0;
mm::PhysAddr AllocZeroedPage()
{
    ++g_dsm_page_allocs;
    std::memset(g_dsm_page, 0, sizeof(g_dsm_page));
    return reinterpret_cast<mm::PhysAddr>(g_dsm_page);
}

// ---- ResumeController dependencies ------------------------------------------
struct CachedNvmeCtrl
{
    volatile u8* mmio;
};
CachedNvmeCtrl g_cached_ctrls[1];
void RestoreCachedBar0(Controller&, const CachedNvmeCtrl&) {}
[[maybe_unused]] void EnablePciDecode(pci::DeviceAddress addr)
{
    pci::PciConfigWrite32(addr, 0x04, pci::PciConfigRead32(addr, 0x04) | 0x2u);
}
void EnablePciBusMaster(pci::DeviceAddress addr)
{
    pci::PciConfigWrite32(addr, 0x04, pci::PciConfigRead32(addr, 0x04) | 0x6u);
}
void ZeroFrame(mm::PhysAddr phys)
{
    ModelZeroFrame(phys);
}
// CC.EN transitions complete at once; enabling resets the model's queues the
// way a controller reset does.
bool WaitReady(Controller& ctrl, u32 expected)
{
    Reg32(ctrl, kRegCsts) = (Reg32(ctrl, kRegCsts) & ~kCstsReady) | expected;
    if (expected == kCstsReady)
        ModelQueueReset();
    return true;
}
// The Set Features commands are not under test; CreateCq/CreateSq are.
u32 g_configure_calls = 0;
// DP-10 observations taken while the resume is mid-flight.
bool g_suspended_in_configure = false;
bool g_bypass_on_resume_cpu = false;
bool g_bypass_on_other_cpu = true;
void ConfigurePowerAndQueues(Controller& ctrl)
{
    ++g_configure_calls;
    g_suspended_in_configure = ctrl.suspended;
    const u32 saved = arch::g_fake_apic_id;
    g_bypass_on_resume_cpu = NvmePanicBypassLocks();
    arch::g_fake_apic_id = saved + 1u;
    g_bypass_on_other_cpu = NvmePanicBypassLocks();
    arch::g_fake_apic_id = saved;
}
} // namespace
} // namespace duetos::drivers::storage

namespace duetos::mm
{
void* PhysToVirt(PhysAddr p)
{
    return reinterpret_cast<void*>(p);
}
void FreeFrame(PhysAddr p)
{
    g_freed_frames.push_back(p);
}
} // namespace duetos::mm

namespace duetos::drivers::storage
{
namespace
{
// Production code, verbatim. Optional extracts are empty when the function
// does not exist in the source (pre-fix tree has CompleteCqSlot; the fixed
// tree has the CID-matching helpers and NvmeDoIoBounded).
#include "nvc_complete_cq_slot.inc"
#include "nvc_consume_cq_slot.inc"
#include "nvc_cqe_status_ok.inc"
enum class CqeWait : u8
{
    Matched,
    Gone,
    TimedOut,
};
#include "nvc_wait_for_cqe.inc"
#include "nvc_post_sqe.inc"
#include "nvc_wait_not_ready.inc"
#include "nvc_quiesce_controller.inc"
#include "nvc_recover_timed_out.inc"
#include "nvc_submit_and_wait.inc"
// DP-20: production DSM takes its range page from the controller's DMA domain
// (NvmeDmaAlloc / NvmeDmaFree). No IOMMU here: they reduce to the page fakes.
mm::PhysAddr NvmeDmaAlloc(Controller&, u64 pages)
{
    return pages == 1u ? AllocZeroedPage() : 0;
}
void NvmeDmaFree(Controller&, mm::PhysAddr phys, u64)
{
    if (phys != 0)
        mm::FreeFrame(phys);
}
#include "nvc_dsm_trim.inc"
#include "nvc_build_prp.inc"
#include "storage_io_nvme_rw_entry.inc"
// DP-11: absent before the fix (NvmeDoIoBounded then never calls it).
#include "nvc_reclaim_orphan.inc"
#include "nvc_do_io_bounded.inc"
#include "storage_io_nvme_direct_phys.inc"
#include "storage_io_nvme_dma_stopped.inc"
enum class NvmeDirectResult : u8
{
    Done,
    Failed,
    DmaMayFollow,
};
#include "storage_io_nvme_do_io_direct.inc"
#include "nvc_do_io.inc"
#include "nvc_panic_write_chunked.inc"
#include "nvc_resume_controller.inc"
#include "nvc_handle_detach.inc"

// ReattachController and the teardown. The steps after the reset are not under
// test: no queue page is allocated and IDENTIFY fails.
constexpr u64 kRegCap = 0x00;
constexpr u32 kAdminQueueEntriesCap = 8;
constexpr u32 kIoQueueEntriesCap = 64;
constexpr const char* kNvmeNsNames[kMaxNvmeControllers][kNvmeMaxNamespaces] = {};
constexpr BlockOps kNvmeBlockOps{};
bool QueueInit(Controller&, Queue&, u32, u32)
{
    return false;
}
bool IdentifyController(Controller&)
{
    return false;
}
bool EnumerateNamespaces(Controller&)
{
    return false;
}
int g_dma_stops = 0;
void StopControllerDma(Controller&)
{
    ++g_dma_stops;
}
void FreeControllerDmaResources(Controller&) {}
void NvmeDmaDetach(Controller& ctrl)
{
    ctrl.dma = nullptr;
}
#include "storage_io_nvme_reattach.inc"
#include "storage_io_nvme_teardown_ctrl.inc"
} // namespace
#include "storage_io_nvme_teardown.inc"

// ---- fake controller --------------------------------------------------------
enum class Mode
{
    Immediate, // complete on the tick the SQE is seen
    Hold,      // never complete (until Abort or reset)
    Delay,     // complete after `delay_ticks`
};

struct Pending
{
    u32 qid;
    u16 cid;
    SqEntry sqe;
    u64 due; // tick at which to complete
    bool hold;
};

struct Model
{
    u64 tick = 0;
    u32 sq_head[2] = {0, 0};
    u32 cq_tail[2] = {0, 0};
    u32 phase[2] = {1, 1};
    std::vector<Pending> pending;
    Mode io_mode = Mode::Immediate;
    Mode admin_mode = Mode::Immediate;
    u64 delay_ticks = 5;
    bool honor_abort = true;        // Abort: DW0 bit0 = 0 and post the target CQE (SC 07h)
    bool ready_drops = true;        // CC.EN=0 -> CSTS.RDY=0 and drop all commands
    bool late_release = false;      // on the next I/O SQE, first complete a held command (status 0)
    bool stray_before_next = false; // on the next I/O SQE, first post a CQE with a bogus CID
    std::vector<SqEntry> admin_seen;
    std::vector<SqEntry> io_seen;
    std::vector<u8> media; // sector-addressed, sector size = ss
    u32 ss = 512;
    bool enabled = true;
};

Model g_m;
Controller& C()
{
    return g_ctrls[0];
}

void PostCqe(u32 qid, u16 cid, u32 status_full, u32 dw0)
{
    Queue& q = (qid == 0u) ? C().admin : C().io;
    volatile CqEntry& e = q.cq[g_m.cq_tail[qid]];
    e.cmd_specific = dw0;
    e.rsvd = 0;
    e.sqhd_sqid = (qid << 16u) | (g_m.sq_head[qid] & 0xFFFFu);
    e.cid_phase_status = static_cast<u32>(cid) | (g_m.phase[qid] << 16u) | ((status_full & 0x7FFFu) << 17u);
    g_m.cq_tail[qid] = (g_m.cq_tail[qid] + 1u) % q.entries;
    if (g_m.cq_tail[qid] == 0u)
        g_m.phase[qid] ^= 1u;
}

// NVMe base spec 2.0 sec 4.1.1: PRP1 may start inside a page (dword aligned);
// every later entry is a whole page. PRP2 is the second page, or a PRP list
// when more than two pages are touched. Violations are counted, not executed.
struct PrpSegment
{
    u8* host;
    u64 bytes;
};
u32 g_prp_errors = 0;
std::vector<PrpSegment> WalkPrps(const SqEntry& sqe, u64 bytes)
{
    std::vector<PrpSegment> out;
    const u64 in_first = mm::kPageSize - (sqe.prp1 & (mm::kPageSize - 1u));
    if (sqe.prp1 == 0u || (sqe.prp1 & 3u) != 0u)
    {
        ++g_prp_errors;
        return out;
    }
    out.push_back({reinterpret_cast<u8*>(sqe.prp1), std::min(in_first, bytes)});
    u64 left = bytes - out[0].bytes;
    if (left == 0u)
        return out;
    const bool has_list = left > mm::kPageSize;
    if ((sqe.prp2 & (mm::kPageSize - 1u)) != 0u || sqe.prp2 == 0u || (has_list && left > 512u * mm::kPageSize))
    {
        ++g_prp_errors;
        return {};
    }
    for (u32 i = 0; left != 0u; ++i)
    {
        const u64 page = has_list ? reinterpret_cast<const u64*>(sqe.prp2)[i] : sqe.prp2;
        if (page == 0u || (page & (mm::kPageSize - 1u)) != 0u)
        {
            ++g_prp_errors;
            return {};
        }
        out.push_back({reinterpret_cast<u8*>(page), std::min<u64>(left, mm::kPageSize)});
        left -= out.back().bytes;
    }
    return out;
}

void Execute(const Pending& p)
{
    const u8 op = static_cast<u8>(p.sqe.cdw0 & 0xFFu);
    if (p.qid == 1u && (op == kIoOpRead || op == kIoOpWrite))
    {
        const u64 lba = p.sqe.cdw10 | (static_cast<u64>(p.sqe.cdw11) << 32u);
        const u64 n = (p.sqe.cdw12 & 0xFFFFu) + 1u;
        const u64 bytes = n * g_m.ss;
        if ((lba + n) * g_m.ss > g_m.media.size())
        {
            PostCqe(1u, p.cid, 0x80u /* LBA out of range */, 0);
            return;
        }
        u64 done = 0;
        for (const PrpSegment& seg : WalkPrps(p.sqe, bytes))
        {
            u8* media = g_m.media.data() + lba * g_m.ss + done;
            if (op == kIoOpRead)
                std::memcpy(seg.host, media, seg.bytes);
            else
                std::memcpy(media, seg.host, seg.bytes);
            done += seg.bytes;
        }
    }
    PostCqe(p.qid, p.cid, 0u, 0u);
}

void HandleAbort(const SqEntry& sqe)
{
    const u16 abort_cid = static_cast<u16>(sqe.cdw0 >> 16u);
    const u32 tgt_sq = sqe.cdw10 & 0xFFFFu;
    const u16 tgt_cid = static_cast<u16>(sqe.cdw10 >> 16u);
    if (!g_m.honor_abort)
    {
        PostCqe(0u, abort_cid, 0u, 1u); // DW0 bit 0 = 1: command not aborted
        return;
    }
    for (size_t i = 0; i < g_m.pending.size(); ++i)
    {
        if (g_m.pending[i].qid == tgt_sq && g_m.pending[i].cid == tgt_cid)
        {
            g_m.pending.erase(g_m.pending.begin() + static_cast<long>(i));
            PostCqe(0u, abort_cid, 0u, 0u);
            PostCqe(tgt_sq, tgt_cid, 0x07u /* Command Abort Requested */, 0u);
            return;
        }
    }
    PostCqe(0u, abort_cid, 0u, 1u);
}
} // namespace duetos::drivers::storage

namespace duetos::drivers::storage
{
bool g_fault_on_sqe = false; // see TestFaultedElsewhereStillStopsDma
// B21: the panic-writer owner the controller saw while it ran.
u32 g_owner_seen_by_model = kNoPanicWriteCpu;
void ModelTick()
{
    if (g_panic_write_apic != kNoPanicWriteCpu)
        g_owner_seen_by_model = g_panic_write_apic;
    ++g_m.tick;
    Controller& ctrl = C();
    const u32 cc = Reg32(ctrl, kRegCc);
    if ((cc & kCcEnable) == 0u)
    {
        if (g_m.enabled && g_m.ready_drops)
        {
            Reg32(ctrl, kRegCsts) = Reg32(ctrl, kRegCsts) & ~kCstsReady;
            g_m.pending.clear(); // controller reset aborts everything, no CQEs
        }
        g_m.enabled = false;
        return;
    }
    for (u32 qid = 0; qid < 2u; ++qid)
    {
        Queue& q = (qid == 0u) ? ctrl.admin : ctrl.io;
        const u32 tail = *SqTailDoorbell(ctrl, qid);
        while (g_m.sq_head[qid] != tail)
        {
            SqEntry sqe;
            std::memcpy(&sqe, const_cast<const SqEntry*>(&q.sq[g_m.sq_head[qid]]), sizeof(sqe));
            g_m.sq_head[qid] = (g_m.sq_head[qid] + 1u) % q.entries;
            const u16 cid = static_cast<u16>(sqe.cdw0 >> 16u);
            if (qid == 0u)
            {
                g_m.admin_seen.push_back(sqe);
                if ((sqe.cdw0 & 0xFFu) == kAdminOpAbort)
                {
                    HandleAbort(sqe);
                    continue;
                }
            }
            else
            {
                g_m.io_seen.push_back(sqe);
                if (g_fault_on_sqe)
                {
                    // Another path quiesces the controller at this moment.
                    __atomic_store_n(&ctrl.faulted, true, __ATOMIC_SEQ_CST);
                    Reg32(ctrl, kRegCsts) = Reg32(ctrl, kRegCsts) | kCstsCfs;
                }
                if (g_m.late_release)
                {
                    g_m.late_release = false;
                    for (size_t i = 0; i < g_m.pending.size(); ++i)
                    {
                        if (g_m.pending[i].qid == 1u && g_m.pending[i].hold)
                        {
                            const Pending late = g_m.pending[i];
                            g_m.pending.erase(g_m.pending.begin() + static_cast<long>(i));
                            Execute(late);
                            break;
                        }
                    }
                }
                if (g_m.stray_before_next)
                {
                    g_m.stray_before_next = false;
                    PostCqe(1u, static_cast<u16>(cid ^ 0x5A5Au), 0u, 0u);
                }
            }
            const Mode mode = (qid == 0u) ? g_m.admin_mode : g_m.io_mode;
            Pending p{qid, cid, sqe, g_m.tick, mode == Mode::Hold};
            if (mode == Mode::Immediate)
                Execute(p);
            else
            {
                p.due = g_m.tick + g_m.delay_ticks;
                g_m.pending.push_back(p);
            }
        }
    }
    for (size_t i = 0; i < g_m.pending.size();)
    {
        if (!g_m.pending[i].hold && g_m.pending[i].due <= g_m.tick)
        {
            const Pending p = g_m.pending[i];
            g_m.pending.erase(g_m.pending.begin() + static_cast<long>(i));
            Execute(p);
            continue;
        }
        ++i;
    }
}

// Test entry points (the extracted functions live in an anonymous namespace).
bool TSubmit(Queue& q, SqEntry e)
{
    return SubmitAndWait(C(), q, e);
}
bool TDsm(const NvmeNamespaceDesc& ns, const NvmeDsmRange* r)
{
    return SubmitDsmTrimInternal(C(), ns, r, 1u);
}
u64 TPanic(u64 lba, const u8* bytes, u64 len)
{
    return PanicWriteChunked(lba, bytes, len);
}
void TResume()
{
    ResumeController(C());
}
bool TDetach()
{
    return HandleDetachController(C());
}
i32 TDoIo(bool write, u64 lba, u32 count, void* buf)
{
    return NvmeDoIo(C(), C().namespaces[0], write, lba, count, buf);
}
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

alignas(4096) u8 g_mmio[0x2000];
alignas(4096) SqEntry g_admin_sq[8];
alignas(4096) CqEntry g_admin_cq[8];
alignas(4096) SqEntry g_io_sq[64];
alignas(4096) CqEntry g_io_cq[64];
alignas(4096) u8 g_io_buf[kIoBufBytes];
alignas(4096) u64 g_prp_list[512];
alignas(4096) u8 g_buf_a[4096];
alignas(4096) u8 g_buf_b[4096];

mm::DmaDevice g_dma_dev{};

u8 Pattern(u64 lba, u64 i)
{
    return static_cast<u8>((lba * 31u + i * 7u + 1u) & 0xFFu);
}

void Setup(u32 ss)
{
    std::memset(g_mmio, 0, sizeof(g_mmio));
    std::memset(static_cast<void*>(g_admin_sq), 0, sizeof(g_admin_sq));
    std::memset(static_cast<void*>(g_admin_cq), 0, sizeof(g_admin_cq));
    std::memset(static_cast<void*>(g_io_sq), 0, sizeof(g_io_sq));
    std::memset(static_cast<void*>(g_io_cq), 0, sizeof(g_io_cq));
    std::memset(g_io_buf, 0, sizeof(g_io_buf));
    std::memset(g_buf_a, 0, sizeof(g_buf_a));
    std::memset(g_buf_b, 0, sizeof(g_buf_b));
    g_freed_frames.clear();
    g_pci_writes.clear();
    g_pci_cmd = 0x0006u;
    g_clock_ms = 0;
    g_dsm_page_allocs = 0;
    g_panic_write_active = false;
    g_panic_write_apic = kNoPanicWriteCpu;
    g_owner_seen_by_model = kNoPanicWriteCpu;
    g_wait_blocks = 0;
    g_resume_polled_active = false;
    g_resume_polled_apic = kNoResumeCpu;
    arch::g_fake_apic_id = 0;
    g_suspended_in_configure = false;
    g_bypass_on_resume_cpu = false;
    g_bypass_on_other_cpu = true;
    g_unregistered_handles = 0;
    g_panic_write_lock_busy = false;
    g_held_elsewhere.clear();
    g_blocked_on_held = 0;
    g_m = Model{};
    g_m.ss = ss;
    g_m.media.assign(static_cast<size_t>(512u) * ss, 0);
    for (u64 lba = 0; lba < 64; ++lba)
        for (u64 i = 0; i < ss; ++i)
            g_m.media[lba * ss + i] = Pattern(lba, i);

    Controller& c = g_ctrls[0];
    std::memset(static_cast<void*>(&c), 0, sizeof(c));
    c.index = 0;
    c.mmio = g_mmio;
    c.cap_to_ms = 0; // budget = 500 fake ms
    c.doorbell_stride_bytes = 4;
    c.admin.sq = g_admin_sq;
    c.admin.cq = g_admin_cq;
    c.admin.entries = 8;
    c.admin.expected_phase = 1;
    c.admin.id = 0;
    c.io.sq = g_io_sq;
    c.io.cq = g_io_cq;
    c.io.entries = 64;
    c.io.expected_phase = 1;
    c.io.id = 1;
    c.io_buf_virt = g_io_buf;
    c.io_buf_phys = reinterpret_cast<u64>(g_io_buf);
    c.prp_list_virt = g_prp_list;
    c.prp_list_phys = reinterpret_cast<u64>(g_prp_list);
    g_dma_dev.maps_caller_pages = true;
    c.dma = &g_dma_dev;
    g_buffer_is_direct = true;
    g_pci_cmd_stuck = false;
    g_pci_disk_slot = 0;
    g_ctrl_count = 1;
    g_nvme_init_done = true;
    g_prp_errors = 0;
    c.online = true;
    c.has_pci_addr = false;
    c.ns_count = 1;
    c.ns_sector_size = ss;
    c.namespaces[0].nsid = 1;
    c.namespaces[0].sector_size = ss;
    c.namespaces[0].sector_count = 1u << 20;
    c.namespaces[0].active = true;
    c.block_handle = 0;
    Reg32(c, kRegCc) = kCcEnable;
    Reg32(c, kRegCsts) = kCstsReady;
}

} // namespace

namespace duetos::drivers::storage
{
void ModelQueueReset()
{
    for (u32 qid = 0; qid < 2u; ++qid)
    {
        g_m.sq_head[qid] = 0;
        g_m.cq_tail[qid] = 0;
        g_m.phase[qid] = 1;
    }
    g_m.pending.clear();
}
void ModelZeroFrame(u64 phys)
{
    void* p = reinterpret_cast<void*>(phys);
    if (p == static_cast<void*>(g_admin_sq))
        std::memset(p, 0, sizeof(g_admin_sq));
    else if (p == static_cast<void*>(g_admin_cq))
        std::memset(p, 0, sizeof(g_admin_cq));
    else if (p == static_cast<void*>(g_io_sq))
        std::memset(p, 0, sizeof(g_io_sq));
    else if (p == static_cast<void*>(g_io_cq))
        std::memset(p, 0, sizeof(g_io_cq));
}
} // namespace duetos::drivers::storage

// DP-10 review: NvmeReadSmartLog (compiled verbatim) must enter the in-flight
// scope before it samples `online`, like the I/O entry points, so a suspend
// that saw g_nvme_in_flight == 0 cannot be followed by this admin command.
namespace duetos::drivers::storage
{
namespace
{
u32 g_in_flight_at_online_check = 0xFFFFFFFFu;
u32 g_smart_reads = 0;
bool g_fake_online = true;
bool ReadSmartLogInternal(Controller&, NvmeSmartLog*)
{
    ++g_smart_reads;
    return true;
}
} // namespace
bool NvmeControllerOnline(u32 ctrl_idx)
{
    g_in_flight_at_online_check = g_nvme_in_flight;
    return ctrl_idx == 0u && g_fake_online;
}
#include "nvc_read_smart_log.inc"
} // namespace duetos::drivers::storage

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

SqEntry ReadCmd(u64 lba, u8* buf)
{
    SqEntry e{};
    e.cdw0 = kIoOpRead;
    e.nsid = 1;
    e.prp1 = reinterpret_cast<u64>(buf);
    e.cdw10 = static_cast<u32>(lba);
    e.cdw12 = 0; // one sector
    return e;
}

bool BufIsLba(const u8* buf, u64 lba)
{
    for (u64 i = 0; i < g_m.ss; ++i)
        if (buf[i] != Pattern(lba, i))
            return false;
    return true;
}

u16 CidOf(const SqEntry& e)
{
    return static_cast<u16>(e.cdw0 >> 16u);
}

// S2: command A times out and completes late. The late CQE must never be
// taken as command B's result: before the fix B "succeeded" on A's CQE
// before the controller had executed B (B's buffer still empty).
void TestLateCompletionNotTakenAsNextResult()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    EXPECT_FALSE(TSubmit(C().io, ReadCmd(3, g_buf_a)));
    // The fix reclaims A with Abort (SQID 1, CID A) and consumes its CQE.
    EXPECT_EQ(g_m.io_seen.size(), 1u);
    const u16 cid_a = CidOf(g_m.io_seen[0]);
    bool saw_abort = false;
    for (const auto& a : g_m.admin_seen)
        if ((a.cdw0 & 0xFFu) == kAdminOpAbort && a.cdw10 == (1u | (static_cast<u32>(cid_a) << 16u)))
            saw_abort = true;
    EXPECT_TRUE(saw_abort);
    EXPECT_FALSE(C().faulted); // Abort succeeded: no controller reset needed
    EXPECT_TRUE(C().online);

    // B: the model first releases A's late completion (if A is still held),
    // then executes B after a delay.
    g_m.io_mode = Mode::Delay;
    g_m.late_release = true;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(7, g_buf_b)));
    EXPECT_TRUE(BufIsLba(g_buf_b, 7)); // B's own data, not a premature return
    EXPECT_TRUE(g_m.pending.empty());
    EXPECT_EQ(g_mutex_depth, 0);
}

// S2: a stray CQE (CID/SQID of no outstanding command) at the CQ head is
// discarded; the driver keeps waiting for its own command.
void TestStrayCqeDiscarded()
{
    Setup(512);
    g_m.io_mode = Mode::Delay;
    g_m.stray_before_next = true;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(9, g_buf_a)));
    EXPECT_TRUE(BufIsLba(g_buf_a, 9));
    // Both CQEs were consumed: the next command lines up again.
    EXPECT_EQ(C().io.cq_head, 2u);
    g_m.io_mode = Mode::Immediate;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(10, g_buf_b)));
    EXPECT_TRUE(BufIsLba(g_buf_b, 10));
}

// S2: Abort refused and the command never completes -> controller reset
// (CC.EN=0, wait RDY=0), faulted + offline, later commands refused.
void TestAbortRefusedResetsController()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    EXPECT_FALSE(TSubmit(C().io, ReadCmd(3, g_buf_a)));
    EXPECT_EQ(Reg32(C(), kRegCc) & kCcEnable, 0u);
    EXPECT_EQ(Reg32(C(), kRegCsts) & kCstsReady, 0u);
    EXPECT_TRUE(C().faulted);
    EXPECT_FALSE(C().online);
    EXPECT_TRUE(C().pending_detach);
    EXPECT_FALSE(C().dma_quiesce_failed);
    const size_t admin_before = g_m.admin_seen.size();
    EXPECT_FALSE(TSubmit(C().admin, SqEntry{})); // admin also refused while faulted
    EXPECT_EQ(g_m.admin_seen.size(), admin_before);
    EXPECT_EQ(g_mutex_depth, 0);
}

// S2: admin-queue timeout -> reset directly (no Abort on the hung queue).
void TestAdminTimeoutResets()
{
    Setup(512);
    g_m.admin_mode = Mode::Hold;
    SqEntry ident{};
    ident.cdw0 = 0x06;
    EXPECT_FALSE(TSubmit(C().admin, ident));
    EXPECT_EQ(g_m.admin_seen.size(), 1u);
    EXPECT_EQ(Reg32(C(), kRegCc) & kCcEnable, 0u);
    EXPECT_TRUE(C().faulted);
}

// S2: DSM timeout where the controller never drops RDY and bus mastering
// cannot be cleared: the range page must not be freed (it may still be read).
void TestDsmTimeoutDoesNotFreeRangePageWhileOwned()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    const NvmeDsmRange r{0u, 8u, 16u};
    EXPECT_FALSE(TDsm(C().namespaces[0], &r));
    EXPECT_EQ(g_dsm_page_allocs, 1u);
    EXPECT_TRUE(C().dma_quiesce_failed);
    bool freed = false;
    for (u64 f : g_freed_frames)
        if (f == reinterpret_cast<u64>(g_dsm_page))
            freed = true;
    EXPECT_FALSE(freed);
}

// S2: same, but the controller has a PCI address: clearing Command.BME
// quiesces it, so the range page is safe to free.
void TestDsmTimeoutBusMasterClearedThenFrees()
{
    Setup(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    C().has_pci_addr = true;
    const NvmeDsmRange r{0u, 8u, 16u};
    EXPECT_FALSE(TDsm(C().namespaces[0], &r));
    EXPECT_FALSE(C().dma_quiesce_failed);
    EXPECT_EQ(g_pci_cmd & kPciCmdBusMaster, 0u);
    bool freed = false;
    for (u64 f : g_freed_frames)
        if (f == reinterpret_cast<u64>(g_dsm_page))
            freed = true;
    EXPECT_TRUE(freed);
}

// S8: the panic writer persists exactly `len` payload bytes; the rest of the
// last sector is zero even though the source buffer continues with other data.
void PanicCase(u32 ss)
{
    Setup(ss);
    constexpr u64 kLen = 16u + 1024u * 128u;  // full fix journal: 131,088 B
    std::vector<u8> src(kLen + 8192u, 0xA5u); // guard bytes after the payload
    for (u64 i = 0; i < kLen; ++i)
        src[i] = static_cast<u8>((i * 13u + 5u) & 0xFFu) | 1u; // never zero
    const u64 base = 100u;
    const u64 written = TPanic(base, src.data(), kLen);
    EXPECT_EQ(written, kLen);
    EXPECT_TRUE(g_panic_last_ok);
    const u64 sectors = (kLen + ss - 1u) / ss;
    const u8* media = g_m.media.data() + base * ss;
    bool payload_ok = true;
    for (u64 i = 0; i < kLen; ++i)
        if (media[i] != src[i])
            payload_ok = false;
    EXPECT_TRUE(payload_ok);
    u64 leaked = 0;
    for (u64 i = kLen; i < sectors * ss; ++i)
        if (media[i] != 0u)
            ++leaked;
    EXPECT_EQ(leaked, 0u);
}

void TestPanicWriterNoOverread512()
{
    PanicCase(512);
}
void TestPanicWriterNoOverread4096()
{
    PanicCase(4096);
}

// The regular block path (NvmeDoIo -> staging buffer) still moves whole
// sectors in both directions.
void TestRegularIoRoundTrip()
{
    Setup(512);
    std::vector<u8> out(4u * 512u);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<u8>((i * 5u + 3u) & 0xFFu);
    EXPECT_EQ(TDoIo(/*write=*/true, 200u, 4u, out.data()), 0);
    std::vector<u8> in(4u * 512u, 0u);
    EXPECT_EQ(TDoIo(/*write=*/false, 200u, 4u, in.data()), 0);
    EXPECT_TRUE(in == out);
}
// B21: a ring-3 crash minidump runs the panic writer on a live system
// (g_panic_write_active set, no kernel panic). The staging and queue locks
// must still be taken, by the writer and by every other CPU's I/O.
void TestRing3MinidumpWriteStillTakesQueueLocks()
{
    Setup(512);
    g_panic_in_progress = false;
    std::vector<u8> src(1024u, 0x5Au); // whole sectors: independent of S8
    g_mutex_acquires = 0;
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 1024u);
    EXPECT_TRUE(g_mutex_acquires >= 2); // staging_lock + io.lock per chunk
    EXPECT_EQ(g_mutex_depth, 0);

    // Another CPU's live I/O while the writer's flag is up still locks.
    g_panic_write_active = true;
    g_mutex_acquires = 0;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(3, g_buf_a)));
    EXPECT_EQ(g_mutex_acquires, 1);
    g_panic_write_active = false;
    EXPECT_EQ(g_mutex_depth, 0);
}

// A real kernel panic (PanicInProgress, other CPUs NMI-halted) keeps the
// lock bypass so a CPU that died holding a queue lock cannot block the dump.
void TestRealPanicWriteBypassesQueueLocks()
{
    Setup(512);
    g_panic_in_progress = true;
    std::vector<u8> src(1024u, 0x5Au); // whole sectors: independent of S8
    g_mutex_acquires = 0;
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 1024u);
    EXPECT_EQ(g_mutex_acquires, 0);
    g_panic_in_progress = false;
}

// Review r1 (BLOCKING 1): S3 resume runs with IF=0 and every other task
// frozen, possibly holding a queue lock. Re-creating the I/O queues must not
// take (and so never sleep on) any queue mutex. Before the fix the resume
// relied on PanicWriteScope, whose bypass now also needs PanicInProgress().
void TestS3ResumeTakesNoQueueMutex()
{
    Setup(512);
    g_panic_in_progress = false;
    Controller& c = C();
    c.admin.sq_phys = reinterpret_cast<u64>(g_admin_sq);
    c.admin.cq_phys = reinterpret_cast<u64>(g_admin_cq);
    c.io.sq_phys = reinterpret_cast<u64>(g_io_sq);
    c.io.cq_phys = reinterpret_cast<u64>(g_io_cq);
    c.admin_queue_entries = 8;
    c.io_queue_entries = 64;
    c.has_pci_addr = true;
    c.online = false;
    c.suspended = true;
    c.suspended_online = true;
    g_configure_calls = 0;
    g_held_elsewhere = {&c.admin.lock, &c.io.lock, &c.staging_lock};
    g_mutex_acquires = 0;
    TResume();
    EXPECT_EQ(g_blocked_on_held, 0);
    EXPECT_EQ(g_mutex_acquires, 0);
    EXPECT_EQ(g_mutex_depth, 0);
    EXPECT_EQ(g_configure_calls, 1u);
    bool saw_create_cq = false;
    bool saw_create_sq = false;
    for (const auto& a : g_m.admin_seen)
    {
        saw_create_cq = saw_create_cq || (a.cdw0 & 0xFFu) == kAdminOpCreateCq;
        saw_create_sq = saw_create_sq || (a.cdw0 & 0xFFu) == kAdminOpCreateSq;
    }
    EXPECT_TRUE(saw_create_cq);
    EXPECT_TRUE(saw_create_sq);
    EXPECT_TRUE(c.online);
    EXPECT_FALSE(c.faulted);
    EXPECT_FALSE(g_resume_polled_active);

    // Once resumed, live I/O takes the queue lock again.
    g_held_elsewhere.clear();
    g_mutex_acquires = 0;
    EXPECT_TRUE(TSubmit(c.io, ReadCmd(3, g_buf_a)));
    EXPECT_TRUE(BufIsLba(g_buf_a, 3));
    EXPECT_EQ(g_mutex_acquires, 1);
    EXPECT_EQ(g_mutex_depth, 0);
}

// DP-10: a suspend rolled back with the APs live runs ResumeController while
// NvmeHotplugPoll keeps running on another CPU. `suspended` must stay set until
// the resume is done (the poll skips suspended controllers), and the lock
// bypass must apply to the resuming CPU only.
void TestResumeKeepsSuspendedAndScopesBypass()
{
    Setup(512);
    g_panic_in_progress = false;
    Controller& c = C();
    c.admin.sq_phys = reinterpret_cast<u64>(g_admin_sq);
    c.admin.cq_phys = reinterpret_cast<u64>(g_admin_cq);
    c.io.sq_phys = reinterpret_cast<u64>(g_io_sq);
    c.io.cq_phys = reinterpret_cast<u64>(g_io_cq);
    c.admin_queue_entries = 8;
    c.io_queue_entries = 64;
    c.has_pci_addr = true;
    c.online = false;
    c.suspended = true;
    c.suspended_online = true;
    arch::g_fake_apic_id = 3;
    g_bypass_ended = false;
    g_online_when_bypass_ended = true;
    TResume();
    // The bypass ended while `online` was still false: no I/O submitter on the
    // resuming CPU can pass the `online` gate and then skip q.lock.
    EXPECT_TRUE(g_bypass_ended);
    EXPECT_FALSE(g_online_when_bypass_ended);
    EXPECT_TRUE(g_suspended_in_configure);
    EXPECT_TRUE(g_bypass_on_resume_cpu);
    EXPECT_FALSE(g_bypass_on_other_cpu);
    EXPECT_TRUE(c.online);
    EXPECT_FALSE(c.suspended);
    // Once the resume is over nobody bypasses any more.
    EXPECT_FALSE(NvmePanicBypassLocks());
    arch::g_fake_apic_id = 4;
    EXPECT_FALSE(NvmePanicBypassLocks());

    // A resume that bails out early still ends with `suspended` clear.
    c.suspended = true;
    c.suspended_online = false;
    c.online = false;
    TResume();
    EXPECT_FALSE(c.suspended);
    EXPECT_FALSE(c.online);
    // Not suspended: a stray resume is a no-op.
    g_configure_calls = 0;
    TResume();
    EXPECT_EQ(g_configure_calls, 0u);
}

// DP-10 review: the SMART read samples `online` inside NvmeIoFlightScope, and
// leaves the in-flight count balanced on both outcomes.
void TestSmartReadChecksOnlineInsideFlightScope()
{
    NvmeSmartLog log{};
    g_nvme_in_flight = 0;
    g_smart_reads = 0;
    g_fake_online = true;
    g_in_flight_at_online_check = 0xFFFFFFFFu;
    EXPECT_TRUE(NvmeReadSmartLog(0u, &log));
    EXPECT_EQ(g_in_flight_at_online_check, 1u);
    EXPECT_EQ(g_smart_reads, 1u);
    EXPECT_EQ(g_nvme_in_flight, 0u);

    g_fake_online = false;
    g_in_flight_at_online_check = 0xFFFFFFFFu;
    EXPECT_FALSE(NvmeReadSmartLog(0u, &log));
    EXPECT_EQ(g_in_flight_at_online_check, 1u);
    EXPECT_EQ(g_smart_reads, 1u);
    EXPECT_EQ(g_nvme_in_flight, 0u);
    EXPECT_FALSE(NvmeReadSmartLog(0u, nullptr));
    EXPECT_EQ(g_nvme_in_flight, 0u);
    g_fake_online = true;
}

// DP-10: detaching a suspended controller would unregister the handles the
// resume is about to bring back. HandleDetachController must leave it alone,
// keep pending_detach for the poll after the resume, and work again afterwards.
void TestDetachRefusesSuspendedController()
{
    Setup(512);
    Controller& c = C();
    for (u32 i = 0; i < kNvmeMaxNamespaces; ++i)
        c.ns_block_handles[i] = kBlockHandleInvalid;
    c.ns_block_handles[0] = 5u;
    c.online = false;
    c.pending_detach = true;
    c.suspended = true;
    EXPECT_FALSE(TDetach());
    EXPECT_EQ(c.ns_block_handles[0], 5u);
    EXPECT_EQ(g_unregistered_handles, 0u);
    EXPECT_TRUE(c.pending_detach);
    EXPECT_FALSE(c.detached);
    EXPECT_EQ(g_mutex_depth, 0);

    c.suspended = false;
    EXPECT_TRUE(TDetach());
    EXPECT_EQ(g_unregistered_handles, 1u);
    EXPECT_TRUE(c.detached);
    EXPECT_FALSE(c.pending_detach);
    EXPECT_EQ(g_mutex_depth, 0);
}

// Review r1 (IMPORTANT 2): a ring-3 crash dump runs the panic writer in trap
// context with IF=0. When the staging lock is held elsewhere the writer skips
// the persist: nothing is posted and the lock is never blocked on.
void TestRing3DumpSkipsPersistWhenStagingBusy()
{
    Setup(512);
    g_panic_in_progress = false;
    g_held_elsewhere = {&C().staging_lock};
    std::vector<u8> src(1024u, 0x5Au);
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 0u);
    EXPECT_FALSE(g_panic_last_ok);
    EXPECT_EQ(g_blocked_on_held, 0);
    EXPECT_TRUE(g_m.io_seen.empty());
    EXPECT_TRUE(g_panic_write_lock_busy);
    EXPECT_EQ(g_mutex_depth, 0);
}

// Same, with the I/O queue lock held: the staging lock is released again and
// no SQE reaches the controller.
void TestRing3DumpSkipsPersistWhenQueueBusy()
{
    Setup(512);
    g_panic_in_progress = false;
    g_held_elsewhere = {&C().io.lock};
    std::vector<u8> src(1024u, 0x5Au);
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 0u);
    EXPECT_FALSE(g_panic_last_ok);
    EXPECT_EQ(g_blocked_on_held, 0);
    EXPECT_TRUE(g_m.io_seen.empty());
    EXPECT_TRUE(g_panic_write_lock_busy);
    EXPECT_EQ(g_mutex_depth, 0);

    // Normal I/O on the same controller still sleeps on the lock (Block).
    g_held_elsewhere.clear();
    g_mutex_acquires = 0;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(5, g_buf_b)));
    EXPECT_EQ(g_mutex_acquires, 1);
}
// D-a6+c3: S3 resume must use LapicCurrentId + ApicIdToDestination8 for MSI-X
// programming; an x2APIC ID > 0xFF leaves MSI-X masked instead of truncating.
void TestResumeMsixX2ApicDestination()
{
    auto prep = [](Controller& c, void* msix_table)
    {
        c.admin.sq_phys = reinterpret_cast<u64>(g_admin_sq);
        c.admin.cq_phys = reinterpret_cast<u64>(g_admin_cq);
        c.io.sq_phys = reinterpret_cast<u64>(g_io_sq);
        c.io.cq_phys = reinterpret_cast<u64>(g_io_cq);
        c.admin_queue_entries = 8;
        c.io_queue_entries = 64;
        c.has_pci_addr = true;
        c.online = false;
        c.suspended = true;
        c.suspended_online = true;
        c.irq_vector = 0x52u;
        c.msix_route.table_base = msix_table;
        c.msix_route.table_size = 4u;
        c.msix_route.entry_index = 0u;
    };

    u8 fake_msix_table[64] = {};

    // 1. x2APIC ID > 0xFF: refuse to program or unmask MSI-X (leave masked).
    Setup(512);
    prep(C(), fake_msix_table);
    duetos::arch::g_fake_apic_id = 0x105u;
    g_msix_set_calls = 0;
    g_msix_unmask_calls = 0;
    g_msix_last_apic_id = 0xFFu;
    TResume();
    EXPECT_EQ(g_msix_set_calls, 0);
    EXPECT_EQ(g_msix_unmask_calls, 0);
    EXPECT_TRUE(C().online);

    // 2. Compat APIC ID <= 0xFF: program exact ID and unmask.
    Setup(512);
    prep(C(), fake_msix_table);
    duetos::arch::g_fake_apic_id = 0x42u;
    g_msix_set_calls = 0;
    g_msix_unmask_calls = 0;
    g_msix_last_apic_id = 0u;
    TResume();
    EXPECT_EQ(g_msix_set_calls, 1);
    EXPECT_EQ(g_msix_unmask_calls, 1);
    EXPECT_EQ(g_msix_last_apic_id, 0x42u);
    EXPECT_TRUE(C().online);
    duetos::arch::g_fake_apic_id = 0u;
}

// DP-11: a ring-3 crash dump write (TryOnly, IF=0, other CPUs live) times out
// while another task holds admin.lock. The Abort cannot be issued, but the
// disk the rest of the system uses must not be quiesced: the command is left
// as the I/O queue's orphan. A second TryOnly persist must not reuse the
// staging buffer the orphan names; task-context I/O reclaims it (Abort) first.
void TestDp11Ring3TimeoutWithAdminBusyKeepsDiskLive()
{
    Setup(512);
    g_panic_in_progress = false;
    g_m.io_mode = Mode::Hold;
    g_held_elsewhere = {&C().admin.lock};
    std::vector<u8> src(1024u, 0x5Au);
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 0u);
    EXPECT_FALSE(g_panic_last_ok);
    EXPECT_EQ(g_blocked_on_held, 0);
    EXPECT_EQ(Reg32(C(), kRegCc) & kCcEnable, kCcEnable);
    EXPECT_EQ(Reg32(C(), kRegCsts) & kCstsReady, kCstsReady);
    EXPECT_FALSE(C().faulted);
    EXPECT_TRUE(C().online);
    EXPECT_FALSE(C().pending_detach);
    EXPECT_TRUE(C().io.orphan);
    EXPECT_TRUE(g_panic_write_lock_busy);
    EXPECT_EQ(g_mutex_depth, 0);
    EXPECT_EQ(g_m.io_seen.size(), 1u);

    // The fix-journal persist right after it: the device may still read the
    // staging buffer, so nothing is copied into it or posted.
    g_held_elsewhere.clear();
    std::memset(g_io_buf, 0xEE, 512u);
    std::vector<u8> journal(512u, 0x77u);
    EXPECT_EQ(TPanic(100u, journal.data(), journal.size()), 0u);
    EXPECT_EQ(g_m.io_seen.size(), 1u);
    EXPECT_EQ(static_cast<u32>(g_io_buf[0]), 0xEEu);
    EXPECT_TRUE(g_panic_write_lock_busy);
    EXPECT_EQ(g_mutex_depth, 0);

    // Task context: the orphan is reclaimed with Abort, then the read runs.
    g_m.io_mode = Mode::Immediate;
    std::vector<u8> in(512u, 0u);
    EXPECT_EQ(TDoIo(/*write=*/false, 3u, 1u, in.data()), 0);
    EXPECT_TRUE(BufIsLba(in.data(), 3));
    EXPECT_FALSE(C().io.orphan);
    EXPECT_FALSE(C().faulted);
    EXPECT_EQ(Reg32(C(), kRegCc) & kCcEnable, kCcEnable);
    bool abort_sent = false;
    for (const SqEntry& e : g_m.admin_seen)
        abort_sent = abort_sent || (e.cdw0 & 0xFFu) == kAdminOpAbort;
    EXPECT_TRUE(abort_sent);
    EXPECT_EQ(g_mutex_depth, 0);
}

// DP-11: the orphan completes late while another command waits on the queue.
// Its CQE is consumed as stale and clears the orphan, so the next staging user
// needs no Abort.
void TestDp11OrphanClearedByLateCompletion()
{
    Setup(512);
    g_panic_in_progress = false;
    g_m.io_mode = Mode::Hold;
    g_held_elsewhere = {&C().admin.lock};
    std::vector<u8> src(512u, 0x5Au);
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 0u);
    EXPECT_TRUE(C().io.orphan);
    EXPECT_FALSE(C().faulted);

    g_held_elsewhere.clear();
    g_m.io_mode = Mode::Immediate;
    g_m.late_release = true; // next I/O SQE: the held command completes first
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(7, g_buf_a)));
    EXPECT_TRUE(BufIsLba(g_buf_a, 7));
    EXPECT_FALSE(C().io.orphan);

    const size_t admin_before = g_m.admin_seen.size();
    std::vector<u8> in(512u, 0u);
    EXPECT_EQ(TDoIo(/*write=*/false, 4u, 1u, in.data()), 0);
    EXPECT_TRUE(BufIsLba(in.data(), 4));
    EXPECT_EQ(g_m.admin_seen.size(), admin_before);
    EXPECT_FALSE(C().faulted);
    EXPECT_EQ(g_mutex_depth, 0);
}

// DP-11 review (cycle 2): CIDs come from a wrapping 16-bit counter and flush /
// DSM submit without reclaiming the orphan. When the counter reaches the
// orphan's CID, PostSqe must skip it; otherwise the new command would take the
// orphan's late CQE as its own (Matched is checked before the orphan) and leave
// the orphan set with its own CQE still queued.
void TestDp11NewCommandNeverReusesOrphanCid()
{
    Setup(512);
    g_panic_in_progress = false;
    g_m.io_mode = Mode::Hold;
    g_held_elsewhere = {&C().admin.lock};
    std::vector<u8> src(512u, 0x5Au);
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 0u);
    EXPECT_TRUE(C().io.orphan);
    const u16 orphan_cid = C().io.orphan_cid;

    g_held_elsewhere.clear();
    g_m.io_mode = Mode::Immediate;
    C().next_cid = orphan_cid; // the counter has wrapped round to the orphan
    g_m.late_release = true;   // the orphan completes just before the new command
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(7, g_buf_a)));
    EXPECT_TRUE(!g_m.io_seen.empty());
    const u16 new_cid = static_cast<u16>(g_m.io_seen.back().cdw0 >> 16u);
    EXPECT_TRUE(new_cid != orphan_cid);
    EXPECT_FALSE(C().io.orphan);
    EXPECT_TRUE(BufIsLba(g_buf_a, 7));
    EXPECT_FALSE(C().faulted);
    EXPECT_EQ(g_mutex_depth, 0);
}

// B21 (G3): a ring-3 crash dump writing on CPU 0 must not change how CPU 1's
// live I/O waits (MSI-X sleep, not a busy poll) or locks (only the writer's
// CPU bypasses the queue locks, and only inside a real panic).
void TestB21PanicWriterIsPerCpu()
{
    Setup(512);
    C().irq_vector = 0x52u;
    g_m.io_mode = Mode::Delay;
    // CPU 0 owns the panic writer (mirrored PanicWriteScope state).
    g_panic_write_active = true;
    g_panic_write_apic = 0u;

    arch::g_fake_apic_id = 1u;
    g_wait_blocks = 0;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(3, g_buf_a)));
    EXPECT_TRUE(BufIsLba(g_buf_a, 3));
    EXPECT_TRUE(g_wait_blocks > 0);

    // The writer's own CPU polls: it runs in trap context and must not sleep.
    arch::g_fake_apic_id = 0u;
    g_wait_blocks = 0;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(4, g_buf_b)));
    EXPECT_EQ(g_wait_blocks, 0);

    // Real panic window (peers not halted yet): CPU 1 still takes the lock.
    g_panic_in_progress = true;
    arch::g_fake_apic_id = 1u;
    g_mutex_acquires = 0;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(5, g_buf_a)));
    EXPECT_EQ(g_mutex_acquires, 1);
    // ...while the writer's CPU bypasses it.
    arch::g_fake_apic_id = 0u;
    g_mutex_acquires = 0;
    EXPECT_TRUE(TSubmit(C().io, ReadCmd(6, g_buf_b)));
    EXPECT_EQ(g_mutex_acquires, 0);

    g_panic_in_progress = false;
    g_panic_write_active = false;
    g_panic_write_apic = kNoPanicWriteCpu;
    arch::g_fake_apic_id = 0u;
    EXPECT_EQ(g_mutex_depth, 0);
}

// B21: the production PanicWriteChunked publishes the writing CPU as owner for
// the whole write and clears it on every return (no stale owner keeps polling,
// bypassing or refusing suspend afterwards).
void TestB21PanicWriteScopeOwnsWriterCpu()
{
    Setup(512);
    g_panic_in_progress = false;
    arch::g_fake_apic_id = 3u;
    std::vector<u8> src(1024u, 0x5Au);
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 1024u);
    EXPECT_EQ(g_owner_seen_by_model, 3u);
    EXPECT_EQ(g_panic_write_apic, kNoPanicWriteCpu);

    // The busy-staging skip path clears it too.
    Setup(512);
    arch::g_fake_apic_id = 2u;
    g_held_elsewhere = {&C().staging_lock};
    EXPECT_EQ(TPanic(100u, src.data(), src.size()), 0u);
    EXPECT_EQ(g_panic_write_apic, kNoPanicWriteCpu);
    arch::g_fake_apic_id = 0u;
    EXPECT_EQ(g_mutex_depth, 0);
}

// B21 decision: NvmeSuspendPrepare still refuses while any CPU writes a crash
// dump, even between its chunks (g_nvme_in_flight 0), and from another CPU.
void TestB21SuspendRefusesWhileAnyCpuWritesDump()
{
    Setup(512);
    g_nvme_in_flight = 0;
    EXPECT_FALSE(NvmeIoOrDumpWriteInFlight());
    arch::g_fake_apic_id = 2u;
    NvmePanicWriteBegin(); // CPU 2 is writing a dump, between chunks
    arch::g_fake_apic_id = 1u;
    EXPECT_TRUE(NvmeIoOrDumpWriteInFlight());
    arch::g_fake_apic_id = 2u;
    EXPECT_TRUE(NvmeIoOrDumpWriteInFlight());
    NvmePanicWriteEnd();
    EXPECT_FALSE(NvmeIoOrDumpWriteInFlight());
    g_nvme_in_flight = 1;
    EXPECT_TRUE(NvmeIoOrDumpWriteInFlight());
    g_nvme_in_flight = 0;
    arch::g_fake_apic_id = 0u;
}
} // namespace

// ---- transfers longer than one command, and DMA straight from caller pages --
namespace
{

constexpr u32 kMiB = 1024u * 1024u;
alignas(4096) u8 g_big[kMiB + 2u * 4096u];
alignas(4096) u8 g_big_expect[kMiB];

void SetupBig(u32 ss)
{
    Setup(ss);
    g_m.media.assign(4u * static_cast<size_t>(kMiB), 0);
    for (size_t i = 0; i < g_m.media.size(); ++i)
        g_m.media[i] = static_cast<u8>(i * 11u + (i >> 9) + (i >> 17));
    std::memset(g_big, 0xEE, sizeof(g_big));
    C().has_pci_addr = true; // bus mastering can be cleared: direct DMA is allowed
}

bool PrpInside(const SqEntry& e, const u8* buf, u64 bytes)
{
    return e.prp1 >= reinterpret_cast<u64>(buf) && e.prp1 < reinterpret_cast<u64>(buf) + bytes;
}

// A read or write of `bytes` at `offset` into the buffer moves exactly the
// right bytes and nothing around them.
void RoundTrip(u32 ss, u32 bytes, u32 offset, u32 max_commands, bool expect_direct)
{
    u8* buf = g_big + offset;
    EXPECT_EQ(TDoIo(false, 3, bytes / ss, buf), 0);
    EXPECT_EQ(std::memcmp(buf, g_m.media.data() + 3u * ss, bytes), 0);
    EXPECT_TRUE(offset == 0u || g_big[offset - 1u] == 0xEEu);
    EXPECT_EQ(g_big[offset + bytes], 0xEEu);
    EXPECT_FALSE(g_m.io_seen.empty());
    EXPECT_TRUE(g_m.io_seen.size() <= max_commands);
    for (const SqEntry& e : g_m.io_seen)
        EXPECT_EQ(PrpInside(e, buf, bytes), expect_direct);

    for (u32 i = 0; i < bytes; ++i)
        g_big_expect[i] = buf[i] = static_cast<u8>(i * 5u + (i >> 8) + 1u);
    g_m.io_seen.clear();
    EXPECT_EQ(TDoIo(true, 9, bytes / ss, buf), 0);
    EXPECT_EQ(std::memcmp(g_m.media.data() + 9u * ss, g_big_expect, bytes), 0);
    EXPECT_TRUE(g_m.io_seen.size() <= max_commands);
    EXPECT_EQ(g_prp_errors, 0u);
    EXPECT_EQ(g_mutex_depth, 0);
    EXPECT_EQ(g_nvme_in_flight, 0u);
}

// Any length works, also when the buffer has to be staged (64 KiB per command).
void TestLongTransferIsSplit()
{
    SetupBig(512);
    g_buffer_is_direct = false;
    RoundTrip(512, 256u * 1024u, 0, 4, false);
    SetupBig(4096);
    g_buffer_is_direct = false;
    RoundTrip(4096, 256u * 1024u, 0, 4, false);
    SetupBig(512);
    C().mdts_max_bytes = 8192; // a small MDTS splits further, never fails
    RoundTrip(512, 65u * 512u, 0, 5, true);
}

// The PRPs name the caller's pages: aligned, inside a page, one, two and many pages.
void TestDirectPrps()
{
    const u32 sizes[] = {512u, 4096u, 8192u, 12288u, 65536u, 65536u + 512u, kMiB};
    const u32 offsets[] = {0u, 4u, 512u, 4092u};
    for (const u32 bytes : sizes)
    {
        for (const u32 offset : offsets)
        {
            SetupBig(512);
            RoundTrip(512, bytes, offset, 1, true);
        }
    }
    SetupBig(4096);
    RoundTrip(4096, kMiB, 0, 1, true);
}

// Whatever the controller must not or cannot reach is staged instead.
void TestUnfitBuffersAreStaged()
{
    SetupBig(512);
    g_dma_dev.maps_caller_pages = false; // isolated IOMMU domain
    RoundTrip(512, 65536u, 0, 1, false);
    SetupBig(512);
    RoundTrip(512, 8192u, 2, 1, false); // not dword aligned
    SetupBig(512);
    C().has_pci_addr = false; // no way to cut bus mastering if a command hangs
    RoundTrip(512, 65536u, 0, 1, false);
}

// The device writes its answer long after the driver gave up.
bool LateDeviceWrite()
{
    if ((g_pci_cmd & 0x4u) == 0u)
        return false;
    for (const Pending& p : g_m.pending)
    {
        if (p.qid == 1u)
        {
            Execute(p);
            return true;
        }
    }
    return false;
}

int g_sleeps = 0;
int g_stop_after_sleeps = 0;
int g_locks_held_in_sleep = 0;
u32 g_in_flight_in_sleep = 0;

// After a failed direct transfer the caller owns its pages again: nothing may
// write to them, whichever way the command was reclaimed.
void TestNoDmaAfterTimeoutReturns()
{
    // Abort works.
    SetupBig(512);
    g_m.io_mode = Mode::Hold;
    EXPECT_EQ(TDoIo(false, 3, 128, g_big), -1);
    EXPECT_FALSE(LateDeviceWrite());
    EXPECT_EQ(g_big[0], 0xEEu);
    EXPECT_TRUE(C().online);

    // Abort refused, the reset works.
    SetupBig(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    EXPECT_EQ(TDoIo(false, 3, 128, g_big), -1);
    EXPECT_FALSE(LateDeviceWrite());
    EXPECT_EQ(g_big[0], 0xEEu);

    // Neither works: bus mastering is cut.
    SetupBig(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    EXPECT_EQ(TDoIo(false, 3, 128, g_big), -1);
    EXPECT_FALSE(LateDeviceWrite());
    EXPECT_EQ(g_big[0], 0xEEu);
}

// ...and it stays that way when the hotplug poll tries to bring the disk back:
// bus mastering returns only after the reset is confirmed.
void TestReattachWaitsForTheResetBeforeDma()
{
    SetupBig(512);
    Reg32(C(), 0x00) = 63u;  // CAP.MQES
    Reg32(C(), 0x04) = 0u;   // CAP: DSTRD 0, 4 KiB pages
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    EXPECT_EQ(TDoIo(false, 3, 128, g_big), -1);
    EXPECT_FALSE(ReattachController(C()));
    EXPECT_FALSE(LateDeviceWrite());
    EXPECT_EQ(g_big[0], 0xEEu);
    // The reset completes late: now DMA may be on again.
    g_m.pending.clear();
    Reg32(C(), kRegCsts) = 0u;
    EXPECT_FALSE(ReattachController(C())); // no queue pages in this model
    EXPECT_NE(g_pci_cmd & 0x4u, 0u);
}

// Another command's fault already marked the controller faulted, but its reset
// has not taken effect: this transfer must not trust that alone.
void TestFaultedElsewhereStillStopsDma()
{
    SetupBig(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    g_fault_on_sqe = true;
    EXPECT_EQ(TDoIo(false, 3, 128, g_big), -1);
    g_fault_on_sqe = false;
    EXPECT_FALSE(LateDeviceWrite());
    EXPECT_EQ(g_big[0], 0xEEu);
}

// Not even bus mastering can be cut: the buffer is kept until the controller is
// seen stopped, with no lock held meanwhile.
void TestUnstoppableControllerKeepsTheBuffer()
{
    SetupBig(512);
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    g_pci_cmd_stuck = true;
    g_sleeps = 0;
    g_stop_after_sleeps = 3;
    g_locks_held_in_sleep = 0;
    EXPECT_EQ(TDoIo(false, 3, 128, g_big), -1);
    EXPECT_EQ(g_sleeps, 3);
    EXPECT_EQ(g_locks_held_in_sleep, 0);
    EXPECT_EQ(g_in_flight_in_sleep, 1u); // suspend still sees the transfer
    EXPECT_FALSE(LateDeviceWrite());
    EXPECT_EQ(g_big[0], 0xEEu);
    EXPECT_EQ(g_nvme_in_flight, 0u);
}

// The driver is restarted while a request holds on to its buffer: the teardown
// must leave that controller alone, or the request looks at the wrong device
// and gives the buffer back.
bool g_teardown_in_sleep = false;
void TestTeardownKeepsAHeldBuffer()
{
    SetupBig(512);
    g_pci_disk_slot = 4;
    C().pci_addr.device = 4;
    g_m.io_mode = Mode::Hold;
    g_m.honor_abort = false;
    g_m.ready_drops = false;
    g_pci_cmd_stuck = true;
    g_sleeps = 0;
    g_stop_after_sleeps = 3;
    g_dma_stops = 0;
    g_teardown_in_sleep = true;
    EXPECT_EQ(TDoIo(false, 3, 128, g_big), -1);
    g_teardown_in_sleep = false;
    EXPECT_EQ(g_sleeps, 3); // held until the controller really stopped
    EXPECT_FALSE(LateDeviceWrite());
    EXPECT_EQ(g_big[0], 0xEEu);
    EXPECT_EQ(g_dma_stops, 0);
    EXPECT_TRUE(g_nvme_init_done);
    // Nothing is held any more: the teardown goes through.
    NvmeTeardown();
    EXPECT_EQ(g_dma_stops, 1);
    EXPECT_FALSE(g_nvme_init_done);
    EXPECT_TRUE(C().mmio == nullptr);
    EXPECT_EQ(g_mutex_depth, 0);
}

void OnSleepTick()
{
    if (g_teardown_in_sleep && g_sleeps == 0)
        NvmeTeardown();
    ++g_sleeps;
    g_locks_held_in_sleep += g_mutex_depth;
    g_in_flight_in_sleep = g_nvme_in_flight;
    if (g_sleeps >= g_stop_after_sleeps && C().mmio != nullptr)
    {
        Reg32(C(), kRegCsts) = Reg32(C(), kRegCsts) & ~kCstsReady;
        g_m.pending.clear();
    }
}

// The first failed command ends the transfer.
void TestFailedCommandStopsTransfer()
{
    SetupBig(512);
    g_buffer_is_direct = false;
    C().namespaces[0].sector_count = 1u << 20;
    g_m.media.resize(65536u); // the second 64 KiB command runs off the medium
    EXPECT_EQ(TDoIo(false, 0, 384, g_big), -1);
    EXPECT_EQ(g_m.io_seen.size(), 2u);
    EXPECT_EQ(g_big[65536], 0xEEu);
    // The range check covers the whole request before anything is issued.
    SetupBig(512);
    C().namespaces[0].sector_count = 200;
    EXPECT_EQ(TDoIo(true, 0, 256, g_big), -1);
    EXPECT_TRUE(g_m.io_seen.empty());
}
} // namespace

int main()
{
    TestLongTransferIsSplit();
    TestDirectPrps();
    TestUnfitBuffersAreStaged();
    TestNoDmaAfterTimeoutReturns();
    TestFaultedElsewhereStillStopsDma();
    TestUnstoppableControllerKeepsTheBuffer();
    TestReattachWaitsForTheResetBeforeDma();
    TestTeardownKeepsAHeldBuffer();
    TestFailedCommandStopsTransfer();
    TestS3ResumeTakesNoQueueMutex();
    TestResumeKeepsSuspendedAndScopesBypass();
    TestResumeMsixX2ApicDestination();
    TestDetachRefusesSuspendedController();
    TestSmartReadChecksOnlineInsideFlightScope();
    TestRing3DumpSkipsPersistWhenStagingBusy();
    TestRing3DumpSkipsPersistWhenQueueBusy();
    TestRing3MinidumpWriteStillTakesQueueLocks();
    TestRealPanicWriteBypassesQueueLocks();
    TestRegularIoRoundTrip();
    TestLateCompletionNotTakenAsNextResult();
    TestStrayCqeDiscarded();
    TestAbortRefusedResetsController();
    TestAdminTimeoutResets();
    TestDsmTimeoutDoesNotFreeRangePageWhileOwned();
    TestDsmTimeoutBusMasterClearedThenFrees();
    TestPanicWriterNoOverread512();
    TestPanicWriterNoOverread4096();
    TestDp11Ring3TimeoutWithAdminBusyKeepsDiskLive();
    TestDp11OrphanClearedByLateCompletion();
    TestDp11NewCommandNeverReusesOrphanCid();
    TestB21PanicWriterIsPerCpu();
    TestB21PanicWriteScopeOwnsWriterCpu();
    TestB21SuspendRefusesWhileAnyCpuWritesDump();
    return ::duetos_host_test::finish_main("storage_nvme_cid_timeout_deep");
}
