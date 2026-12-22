/*
 * DuetOS — NVMe storage driver: implementation.
 *
 * Companion to nvme.h / nvme_ns.h / nvme_quirks.h.
 *
 * WHAT
 *   Drives up to `kMaxNvmeControllers` (4) NVMe-over-PCIe controllers:
 *   decodes 64-bit BAR0, CAP, CMB (CMBLOC/CMBSZ), HMB (HMPRE/HMMIN),
 *   applies the real-hardware quirk table (Samsung 970/980/990, WD
 *   SN770/SN850X, Crucial, SK hynix P41, Phison E18/E26, Intel 670p),
 *   disables APST safely, issues Admin Set Features (Number of Queues
 *   FID 0x07), reads read-only SMART/Health Log (LID 0x02), enumerates
 *   active namespaces (CNS 0x02 + CNS 0x00), stands up I/O SQ/CQ with
 *   optional MSI-X completion, and registers `nvme<c>n<k>` block devices.
 *
 * FL-04 FIX
 *   Eliminates false `completion timed out (ms) 8000` under heavy QEMU
 *   TCG load via:
 *     - Explicit `__atomic_thread_fence(__ATOMIC_SEQ_CST)` barriers before
 *       SQ tail doorbell writes and before every CQ phase read.
 *     - One final lock-safe post-deadline CQ slot phase recheck via
 *       `NvmeCompletionCheckAfterDeadline` before declaring timeout.
 *     - Emulator-aware timeout scaling via `NvmeEvaluateTimeoutBudget`
 *       (bare metal honors `CAP.TO * 500 + 500 ms`; emulator raises floor
 *       to 30000 ms).
 *     - `cq_irq_lock` + `cq_irq_seq` + `WaitQueueWakeAll` ordering so no
 *       MSI-X completion wakeup is lost across SMP or TCG preemption.
 */

#include "drivers/storage/nvme.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/boot_safety_policy.h"
#include "core/init.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/fma/ereport.h"
#include "diag/kdbg.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme_shutdown.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "sync/spinlock.h"
#include "util/string.h"
#include "util/wrap_arith.h"

namespace duetos::drivers::storage
{

namespace
{

// --- NVMe controller register offsets (NVMe base spec 1.4, §3.1) -------------

constexpr u64 kRegCap = 0x00;    // Capabilities (u64)
constexpr u64 kRegVs = 0x08;     // Version (u32)
constexpr u64 kRegCc = 0x14;     // Controller Configuration (u32)
constexpr u64 kRegCsts = 0x1C;   // Controller Status (u32)
constexpr u64 kRegAqa = 0x24;    // Admin Queue Attributes (u32)
constexpr u64 kRegAsq = 0x28;    // Admin SQ Base Address (u64)
constexpr u64 kRegAcq = 0x30;    // Admin CQ Base Address (u64)
constexpr u64 kRegCmbloc = 0x38; // Controller Memory Buffer Location (u32, NVMe 1.2+)
constexpr u64 kRegCmbsz = 0x3C;  // Controller Memory Buffer Size (u32, NVMe 1.2+)
constexpr u64 kDoorbellBase = 0x1000;

// CC bits.
constexpr u32 kCcEnable = 1U << 0;
// CSTS bits.
constexpr u32 kCstsReady = 1U << 0;
constexpr u32 kCstsCfs = 1U << 1; // Controller Fatal Status

// Host page size (4 KiB for x86_64) expressed as CC.MPS encoding:
// MPS = log2(page_bytes) - 12. For 4 KiB pages, MPS = 0.
constexpr u32 kHostMpsEncoding = 0;

// PCI class/subclass/prog_if for NVMe.
constexpr u8 kPciClassMassStorage = 0x01;
constexpr u8 kPciSubclassNvm = 0x08;
constexpr u8 kPciProgIfNvme = 0x02;

// PCI command register (offset 0x04) bits we care about.
constexpr u16 kPciCmdMmio = 1U << 1;
constexpr u16 kPciCmdBusMaster = 1U << 2;

// Admin command opcodes.
constexpr u8 kAdminOpCreateSq = 0x01;
constexpr u8 kAdminOpGetLogPage = 0x02;
constexpr u8 kAdminOpCreateCq = 0x05;
constexpr u8 kAdminOpIdentify = 0x06;
constexpr u8 kAdminOpAbort = 0x08;
constexpr u8 kAdminOpSetFeatures = 0x09;

// NVM I/O opcodes.
constexpr u8 kIoOpFlush = 0x00;
constexpr u8 kIoOpWrite = 0x01;
constexpr u8 kIoOpRead = 0x02;

// Queue sizing caps. One 4 KiB page per SQ (64 x 64 B) and CQ (256 x 16 B).
constexpr u32 kAdminQueueEntriesCap = 8;
constexpr u32 kIoQueueEntriesCap = 64;

constexpr u32 kSqEntryBytes = 64;
constexpr u32 kCqEntryBytes = 16;

// I/O staging buffer geometry: 16 pages = 64 KiB contiguous DMA buffer.
constexpr u32 kIoBufPages = 16;
constexpr u32 kIoBufBytes = kIoBufPages * mm::kPageSize;

// PRP list page entry count — 4 KiB / 8 bytes per entry.
constexpr u32 kPrpListEntryCount = mm::kPageSize / sizeof(u64);
static_assert(kIoBufPages <= kPrpListEntryCount + 1, "staging buffer exceeds single-level PRP list reach");
// Most bytes one command moves straight from / to caller pages (NvmeDoIo). An
// unaligned buffer touches one page more than its size; PRP1 names the first.
constexpr u32 kDirectMaxBytes = 1024u * 1024u;
static_assert(kDirectMaxBytes / mm::kPageSize <= kPrpListEntryCount, "direct transfer exceeds one PRP list page");
// Poll interval while a controller that will not stop still owns caller pages.
constexpr u64 kDmaStopPollTicks = 10;

// Fallback pause budget when HPET is unavailable.
constexpr u64 kFallbackPauseBudget = 500ULL * 1000ULL * 1000ULL;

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
static_assert(sizeof(SqEntry) == kSqEntryBytes, "NVMe SQ entry must be 64 bytes");

struct alignas(16) CqEntry
{
    u32 cmd_specific;
    u32 rsvd;
    u32 sqhd_sqid;        // bits 0..15 SQHD, bits 16..31 SQID
    u32 cid_phase_status; // bits 0..15 CID, bit 16 P, bits 17..31 status
};
static_assert(sizeof(CqEntry) == kCqEntryBytes, "NVMe CQ entry must be 16 bytes");

struct Queue
{
    volatile SqEntry* sq;
    volatile CqEntry* cq;
    mm::PhysAddr sq_phys;
    mm::PhysAddr cq_phys;
    u32 entries;
    u32 sq_tail;
    u32 cq_head;
    u32 expected_phase; // 1 on first pass; flips on wrap
    u32 id;             // queue id (0 = admin, >=1 = I/O)
    // DP-11: a command that timed out here in a TryOnly panic write (ring-3
    // crash dump, IF=0) while admin.lock was busy, so it was neither aborted
    // nor quiesced. The controller may still complete it and read the staging
    // buffer / PRP list it names. Guarded by `lock`. Cleared when its CQE is
    // consumed (WaitForCqe), by NvmeReclaimOrphan, or when the queue is reset.
    bool orphan;
    u16 orphan_cid;
    sched::Mutex lock;
};

struct NvmeNsCookie
{
    u32 ctrl_idx;
    u32 slot_idx;
    u32 nsid;
};

constexpr const char* kNvmeNsNames[kMaxNvmeControllers][kNvmeMaxNamespaces] = {
    {"nvme0n1", "nvme0n2", "nvme0n3", "nvme0n4", "nvme0n5", "nvme0n6", "nvme0n7", "nvme0n8"},
    {"nvme1n1", "nvme1n2", "nvme1n3", "nvme1n4", "nvme1n5", "nvme1n6", "nvme1n7", "nvme1n8"},
    {"nvme2n1", "nvme2n2", "nvme2n3", "nvme2n4", "nvme2n5", "nvme2n6", "nvme2n7", "nvme2n8"},
    {"nvme3n1", "nvme3n2", "nvme3n3", "nvme3n4", "nvme3n5", "nvme3n6", "nvme3n7", "nvme3n8"},
};

struct Controller
{
    u32 index;
    volatile u8* mmio;
    u64 cap;
    u32 version;
    u32 doorbell_stride_bytes; // 4 << CAP.DSTRD
    u32 max_queue_entries;     // CAP.MQES + 1
    u64 cap_to_ms;             // CAP.TO * 500
    u32 admin_queue_entries;
    u32 io_queue_entries;
    u32 mps_min;
    u32 mps_max;
    u32 mdts_max_bytes; // 0 = unlimited
    Queue admin;
    Queue io;
    // Primary namespace (slot 0) mirrors for panic-write / self-test shortcuts.
    u64 ns_sector_count;
    u32 ns_sector_size;
    // Multi-namespace fixed-capacity tables (up to kNvmeMaxNamespaces).
    NvmeNamespaceDesc namespaces[kNvmeMaxNamespaces];
    NvmeNsCookie ns_cookies[kNvmeMaxNamespaces];
    u32 ns_block_handles[kNvmeMaxNamespaces] = {
        kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid,
        kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid,
    };
    u32 prev_ns_block_handles[kNvmeMaxNamespaces] = {
        kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid,
        kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid,
    };
    u32 ns_count;
    u32 next_cid;
    // Staging buffer + single-level PRP list. Allocated once at init.
    mm::PhysAddr io_buf_phys;
    u8* io_buf_virt;
    mm::PhysAddr prp_list_phys;
    u64* prp_list_virt;
    // DP-20: the function's DMA identity (mm::DmaDeviceAttach before bus
    // mastering). Every page above (queues, staging, PRP list) and every
    // per-command scratch page is registered in it through NvmeDmaAlloc and
    // unregistered through NvmeDmaFree. Non-owning; detached at teardown and
    // on a failed bring-up. Never null while the controller is bound.
    mm::DmaDevice* dma;
    u32 block_handle = kBlockHandleInvalid;
    bool online;
    bool has_pci_addr;
    pci::DeviceAddress pci_addr;
    u16 pci_vendor_id;
    u16 pci_device_id;
    bool bar0_is_64bit;
    // Lock order when nested: lifecycle_lock -> staging_lock -> io.lock -> admin.lock.
    // cq_irq_lock is a leaf spinlock (never held across blocking or KLOG calls).
    sched::Mutex lifecycle_lock;
    sched::Mutex staging_lock;
    sync::SpinLock cq_irq_lock;
    u64 cq_irq_seq;
    // Completions found by the wait's timeout with no interrupt taken since the
    // waiter went to sleep (relaxed atomic). 0 on a healthy interrupt path; every
    // completion counts when MSI-X had to stay masked (BSP APIC ID above 0xFF).
    u64 cq_backstop_hits;
    bool io_cq_ready_hint;
    u8 irq_vector;
    pci::MsixRoute msix_route;
    duetos::sched::WaitQueue cq_wait;
    bool suspended;
    bool suspended_online;
    bool detached;
    bool pending_detach;
    // Set by QuiesceController when a command timed out and could not be
    // reclaimed with Abort, or the controller reported a fatal status: the
    // controller was disabled so it no longer owns any DMA buffer, and every
    // SubmitAndWait is refused until ReattachController re-initialises the
    // queues. dma_quiesce_failed: neither CSTS.RDY=0 nor clearing PCI bus
    // mastering could be confirmed, so the controller may still own the
    // staging buffer, PRP list and queue pages; they are leaked, never freed.
    bool faulted;
    bool dma_quiesce_failed;
    // Requests in NvmeDoIo that keep their caller's buffer because this
    // controller will not stop its DMA. Raised under staging_lock, atomic
    // access. NvmeTeardown refuses while it is not 0: the requests still read
    // `mmio`, `pci_addr` and `faulted`.
    u32 held_buffers;
    // Wave 23 capabilities, quirks, CMB, and SMART telemetry snapshot.
    NvmeControllerCaps id_caps;
    NvmeCmbInfo cmb;
    NvmeQuirkMatch quirks;
    NvmeSmartLog last_smart;
    bool id_caps_valid;
};

struct CachedNvmeCtrl
{
    pci::DeviceAddress pci_addr;
    u64 bar0_phys;
    u64 bar0_size;
    bool bar0_is_64bit;
    volatile u8* mmio;
};

constinit Controller g_ctrls[kMaxNvmeControllers] = {};
constinit CachedNvmeCtrl g_cached_ctrls[kMaxNvmeControllers] = {};
constinit u32 g_ctrl_count = 0;
constinit bool g_nvme_init_done = false;
constinit bool g_nvme_no_disk_write = false;
constinit u32 g_nvme_in_flight = 0;
constinit u32 g_nvme_lifecycle_busy = 0;

struct NvmeLifecycleBusyScope
{
    NvmeLifecycleBusyScope() { __atomic_fetch_add(&g_nvme_lifecycle_busy, 1u, __ATOMIC_SEQ_CST); }
    ~NvmeLifecycleBusyScope() { __atomic_fetch_sub(&g_nvme_lifecycle_busy, 1u, __ATOMIC_ACQ_REL); }
    NvmeLifecycleBusyScope(const NvmeLifecycleBusyScope&) = delete;
    NvmeLifecycleBusyScope& operator=(const NvmeLifecycleBusyScope&) = delete;
};

struct NvmeIoFlightScope
{
    NvmeIoFlightScope() { __atomic_fetch_add(&g_nvme_in_flight, 1u, __ATOMIC_SEQ_CST); }
    ~NvmeIoFlightScope() { __atomic_fetch_sub(&g_nvme_in_flight, 1u, __ATOMIC_ACQ_REL); }
    NvmeIoFlightScope(const NvmeIoFlightScope&) = delete;
    NvmeIoFlightScope& operator=(const NvmeIoFlightScope&) = delete;
};

volatile u32* SqTailDoorbell(Controller& ctrl, u32 qid)
{
    const u64 off = kDoorbellBase + static_cast<u64>(2u * qid) * ctrl.doorbell_stride_bytes;
    return reinterpret_cast<volatile u32*>(ctrl.mmio + off);
}

volatile u32* CqHeadDoorbell(Controller& ctrl, u32 qid)
{
    const u64 off = kDoorbellBase + static_cast<u64>(2u * qid + 1u) * ctrl.doorbell_stride_bytes;
    return reinterpret_cast<volatile u32*>(ctrl.mmio + off);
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
    asm volatile("pause" ::: "memory");
}

constexpr u32 kMmioGone = 0xFFFFFFFFu;

bool NvmeCstsGone(u32 csts)
{
    return csts == kMmioGone || (csts & kCstsCfs) != 0;
}

void NvmeMarkGone(Controller& ctrl, u32 csts)
{
    if (!__atomic_exchange_n(&ctrl.online, false, __ATOMIC_SEQ_CST))
    {
        return;
    }
    __atomic_store_n(&ctrl.pending_detach, true, __ATOMIC_RELEASE);
    KLOG_WARN_2V("drivers/nvme", "controller vanished — marking offline (surprise-removal / fatal status)", "ctrl",
                 ctrl.index, "csts", csts);
    KBP_PROBE_V(::duetos::debug::ProbeId::kStorageDeviceGone, csts);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::StorageError,
                                     ::duetos::diag::fma::EreportSeverity::Critical, ctrl.index, csts, 0, "drv.nvme");
}

bool HpetOnline()
{
    return arch::HpetPeriodFemtoseconds() != 0;
}

u64 HpetDeadlineMs(u64 ms)
{
    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    const u64 ticks = (ms * 1'000'000'000'000ULL) / period_fs;
    return arch::HpetReadCounter() + ticks;
}

bool HpetDeadlinePassed(u64 deadline)
{
    return util::CounterReached(arch::HpetReadCounter(), deadline);
}

bool WaitReady(Controller& ctrl, u32 expected)
{
    const bool have_hpet = HpetOnline();
    const u64 budget_ms = NvmeEvaluateTimeoutBudget(ctrl.cap_to_ms, arch::IsEmulator());
    const u64 deadline = have_hpet ? HpetDeadlineMs(budget_ms) : 0;
    u64 pause_iters = 0;
    for (;;)
    {
        const u32 csts = Reg32(ctrl, kRegCsts);
        if (csts == kMmioGone)
        {
            core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "MMIO vanished during CSTS.RDY wait; ctrl",
                               ctrl.index);
            return false;
        }
        if ((csts & kCstsCfs) != 0u)
        {
            core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "CSTS.CFS set during wait", csts);
            arch::SerialWrite("[E] drivers/nvme : CSTS bits [");
            bool first = true;
            if ((csts & 0x01u) != 0u)
            {
                arch::SerialWrite("RDY");
                first = false;
            }
            if ((csts & 0x02u) != 0u)
            {
                if (!first)
                    arch::SerialWrite("|");
                arch::SerialWrite("CFS");
                first = false;
            }
            const u32 shst = (csts >> 2u) & 0x3u;
            if (shst != 0u)
            {
                if (!first)
                    arch::SerialWrite("|");
                arch::SerialWrite(shst == 1u ? "SHST=processing" : (shst == 2u ? "SHST=complete" : "SHST=rsvd"));
                first = false;
            }
            if ((csts & 0x10u) != 0u)
            {
                if (!first)
                    arch::SerialWrite("|");
                arch::SerialWrite("NSSRO");
                first = false;
            }
            if ((csts & 0x20u) != 0u)
            {
                if (!first)
                    arch::SerialWrite("|");
                arch::SerialWrite("PP");
            }
            arch::SerialWrite("]\n");
            return false;
        }
        if ((csts & kCstsReady) == expected)
        {
            return true;
        }
        if (have_hpet)
        {
            if (HpetDeadlinePassed(deadline))
            {
                // Final CSTS recheck after deadline for host-scheduling jitter.
                if ((Reg32(ctrl, kRegCsts) & kCstsReady) == expected)
                {
                    return true;
                }
                core::LogWith2Values(core::LogLevel::Error, "drivers/nvme", "CSTS.RDY wait timed out", "expected",
                                     expected, "budget_ms", budget_ms);
                return false;
            }
        }
        else if (++pause_iters >= kFallbackPauseBudget)
        {
            if ((Reg32(ctrl, kRegCsts) & kCstsReady) == expected)
            {
                return true;
            }
            core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "CSTS.RDY wait timed out (no HPET); expected",
                               expected);
            return false;
        }
        CpuPause();
    }
}

// NVMe normal shutdown (drivers/storage/nvme_shutdown.h): CC.SHN = 01b,
// then poll CSTS.SHST until "complete", bounded by an HPET deadline of
// `budget_ms` (pause-count fallback without HPET). The caller has closed
// I/O admission and drained in-flight commands. Polls MMIO only: no lock,
// no sleep. Returns true once the controller reports shutdown complete,
// or when there is nothing to shut down (CC.EN clear: a disabled
// controller holds no dirty cache). `*out_csts` receives the last CSTS.
// Afterwards the controller accepts no I/O until CC.EN is cycled
// (ResumeController clears EN, waits RDY=0, and writes a fresh CC).
bool NvmeNormalShutdown(Controller& ctrl, u64 budget_ms, u32* out_csts)
{
    *out_csts = kMmioGone;
    if (ctrl.mmio == nullptr)
    {
        return false;
    }
    const u32 cc = Reg32(ctrl, kRegCc);
    u32 csts = Reg32(ctrl, kRegCsts);
    *out_csts = csts;
    if (cc == kMmioGone || NvmeCstsGone(csts))
    {
        return false;
    }
    if ((cc & kCcEnable) == 0u)
    {
        return true;
    }
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    Reg32(ctrl, kRegCc) = NvmeCcWithNormalShutdown(cc);

    const bool have_hpet = HpetOnline();
    const u64 deadline = have_hpet ? HpetDeadlineMs(budget_ms) : 0;
    u64 pause_iters = 0;
    for (;;)
    {
        csts = Reg32(ctrl, kRegCsts);
        *out_csts = csts;
        if (NvmeCstsShutdownDone(csts))
        {
            return true;
        }
        if (NvmeCstsGone(csts))
        {
            return false;
        }
        const bool expired = have_hpet ? HpetDeadlinePassed(deadline) : (++pause_iters >= kFallbackPauseBudget);
        if (expired)
        {
            csts = Reg32(ctrl, kRegCsts);
            *out_csts = csts;
            return NvmeCstsShutdownDone(csts);
        }
        CpuPause();
    }
}

// One raw-serial sentinel per controller, built in a stack buffer and
// written with ONE call (the shutdown smoke greps `shst=2`; SHST is
// printed as a single decimal digit, never hex).
void NvmeShutdownSentinel(const char* what, u32 ctrl_idx, u32 csts)
{
    char line[64];
    constexpr u32 kTextCap = sizeof(line) - 1u; // one byte kept for '\n'
    u32 len = 0;
    auto put = [&](const char* s)
    {
        for (u32 i = 0; s[i] != '\0' && len + 1u < kTextCap; ++i)
            line[len++] = s[i];
    };
    put("[nvme] ");
    put(what);
    put(" ctrl=");
    line[len++] = static_cast<char>('0' + (ctrl_idx % 10u));
    put(" shst=");
    line[len++] = (csts == kMmioGone) ? '?' : static_cast<char>('0' + NvmeCstsShutdownState(csts));
    line[len++] = '\n';
    line[len] = '\0';
    arch::SerialWrite(line);
}

void ZeroFrame(mm::PhysAddr phys)
{
    auto* bytes = static_cast<u8*>(mm::PhysToVirt(phys));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        bytes[i] = 0;
}

mm::PhysAddr AllocZeroedPage()
{
    auto p_r = mm::AllocateFrame();
    if (!p_r)
    {
        return 0;
    }
    const mm::PhysAddr p = p_r.value();
    ZeroFrame(p);
    return p;
}

// DP-20: allocate `pages` zeroed, physically contiguous frames and register
// them read/write in the controller's DMA domain before the address can reach
// a register, a queue entry or a PRP. Returns 0 on OOM or a refused map. A
// refused map may still have written PTEs (the flush failed): the frames go
// back only when the registry says nothing of the range is left (NotFound
// after DmaMapRange's rollback); otherwise they are leaked. Process context.
mm::PhysAddr NvmeDmaAlloc(Controller& ctrl, u64 pages)
{
    mm::PhysAddr phys = 0;
    if (pages == 1u)
    {
        phys = AllocZeroedPage();
    }
    else if (pages > 1u)
    {
        auto run_r = mm::AllocateContiguousFrames(pages);
        if (run_r)
        {
            phys = run_r.value();
            for (u64 i = 0; i < pages; ++i)
                ZeroFrame(phys + i * mm::kPageSize);
        }
    }
    if (phys == 0)
    {
        return 0;
    }
    if (ctrl.dma != nullptr && !mm::DmaMapRange(*ctrl.dma, phys, pages * mm::kPageSize, /*write=*/true).has_value())
    {
        KLOG_WARN_V("drivers/nvme", "DMA domain map refused; buffer not handed to the controller, phys", phys);
        auto u = mm::DmaUnmapRange(*ctrl.dma, phys, pages * mm::kPageSize);
        if (!u.has_value() && u.error() != core::ErrorCode::NotFound)
        {
            KLOG_WARN_V("drivers/nvme", "DMA map rollback unproven; frames leaked, phys", phys);
            return 0;
        }
        if (pages == 1u)
            mm::FreeFrame(phys);
        else
            mm::FreeContiguousFrames(phys, pages);
        return 0;
    }
    return phys;
}

// Unregister a run from NvmeDmaAlloc (waiting for the IOTLB flush), then free
// it. A failed unmap leaks the frames: the controller may still reach them, so
// they must never be recycled. NotFound (the domain was already torn down by
// mm::DmaDeviceDetach) is safe to free. `phys == 0` is a no-op.
void NvmeDmaFree(Controller& ctrl, mm::PhysAddr phys, u64 pages)
{
    if (phys == 0 || pages == 0u)
    {
        return;
    }
    if (ctrl.dma != nullptr)
    {
        auto r = mm::DmaUnmapRange(*ctrl.dma, phys, pages * mm::kPageSize);
        if (!r.has_value() && r.error() != core::ErrorCode::NotFound)
        {
            KLOG_WARN_V("drivers/nvme", "DMA unmap failed; frames leaked so the controller cannot reach reused memory",
                        phys);
            return;
        }
    }
    if (pages == 1u)
        mm::FreeFrame(phys);
    else
        mm::FreeContiguousFrames(phys, pages);
}

// Release a one-page admin-command buffer. A failed command whose quiesce
// could not be confirmed may still be writing the page: leak it instead.
void NvmeDmaReleaseCmdPage(Controller& ctrl, mm::PhysAddr phys, bool cmd_ok)
{
    if (!cmd_ok && __atomic_load_n(&ctrl.dma_quiesce_failed, __ATOMIC_ACQUIRE))
    {
        KLOG_ERROR("drivers/nvme", "admin command page leaked: controller DMA not quiesced");
        return;
    }
    NvmeDmaFree(ctrl, phys, 1u);
}

bool QueueInit(Controller& ctrl, Queue& q, u32 entries, u32 id)
{
    if (entries * kSqEntryBytes > mm::kPageSize || entries * kCqEntryBytes > mm::kPageSize)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "queue entries exceed one page");
        return false;
    }
    const mm::PhysAddr sq_phys = NvmeDmaAlloc(ctrl, 1u);
    if (sq_phys == 0)
    {
        KLOG_ERROR("drivers/nvme", "submission queue page allocation failed");
        return false;
    }
    const mm::PhysAddr cq_phys = NvmeDmaAlloc(ctrl, 1u);
    if (cq_phys == 0)
    {
        KLOG_ERROR("drivers/nvme", "completion queue page allocation failed");
        NvmeDmaFree(ctrl, sq_phys, 1u);
        return false;
    }
    q.sq = static_cast<volatile SqEntry*>(mm::PhysToVirt(sq_phys));
    q.cq = static_cast<volatile CqEntry*>(mm::PhysToVirt(cq_phys));
    q.sq_phys = sq_phys;
    q.cq_phys = cq_phys;
    q.entries = entries;
    q.sq_tail = 0;
    q.cq_head = 0;
    q.expected_phase = 1;
    q.id = id;
    q.orphan = false;
    q.orphan_cid = 0;
    return true;
}

// Set by ResumeController while it re-creates the I/O queues on S3 resume.
// On a real S3 resume that runs with IF=0 and every other task frozen (one may
// be frozen holding a queue lock); on a suspend rollback IRQs are on and the
// caller is only pinned to the BSP. Either way its admin commands are polled
// and take no queue mutex. Kept
// apart from g_panic_write_apic: the resume bypass must not depend on
// arch::PanicInProgress().
//
// The bypass belongs to the resuming CPU only (DP-10): a suspend rolled back
// with the APs live (a later participant refused, or the APs would not park)
// runs the same resume while other CPUs keep working, and a global bypass
// would let their lock takers race the queue re-creation. The owner is the
// resuming CPU's LAPIC id; kNoResumeCpu means no resume is running.
// GAP: the owner is a CPU, not a task. During a rollback the resuming CPU
// bypasses locks another CPU may hold, and a task preempted onto the same CPU
// (the resumer may be preempted there) bypasses them too, so such takers are
// not serialised with the resumer. It is safe only because `online` stays
// false until the bypass has ended (ResumeController publishes it after
// ResumePolledScope is gone), so no new I/O is admitted, and because every
// entry point (NvmeReadSmartLog included) enters NvmeIoFlightScope before it
// checks `online`, so g_nvme_in_flight was 0 when suspend prepared; revisit if
// a suspend participant can keep NVMe I/O running after prepare.
constexpr u32 kNoResumeCpu = 0xFFFFFFFFu;
constinit u32 g_resume_polled_apic = kNoResumeCpu;

u32 NvmeCurrentApicId()
{
    return arch::LapicCurrentId();
}

// The CPU running the panic writer (PanicWriteScope), or kNoPanicWriteCpu
// (B21). Only that CPU polls for completions and, inside a real kernel panic,
// bypasses the queue locks: a ring-3 crash dump runs the writer while every
// other CPU keeps doing normal (MSI-X sleeping, lock-taking) I/O. The callers
// serialise the writers (minidump emit claim / real panic), and a writer never
// migrates (trap context with IF=0, or the panic CPU).
constexpr u32 kNoPanicWriteCpu = 0xFFFFFFFFu;
constinit u32 g_panic_write_apic = kNoPanicWriteCpu;

bool NvmePanicWriteOnThisCpu()
{
    const u32 owner = __atomic_load_n(&g_panic_write_apic, __ATOMIC_ACQUIRE);
    return owner != kNoPanicWriteCpu && owner == NvmeCurrentApicId();
}

// Set when a NvmeLockWait::TryOnly acquire in the panic writer's I/O path
// found its staging or queue lock held. Written only by the panic writers,
// whose callers serialise them (minidump emit flag / real panic).
constinit bool g_panic_write_lock_busy = false;

// PanicWriteScope's two halves, kept as functions so the host test compiles
// the production owner-word updates (B21) instead of a copy.
void NvmePanicWriteBegin()
{
    __atomic_store_n(&g_panic_write_apic, NvmeCurrentApicId(), __ATOMIC_RELEASE);
}

void NvmePanicWriteEnd()
{
    __atomic_store_n(&g_panic_write_apic, kNoPanicWriteCpu, __ATOMIC_RELEASE);
}

// NvmeSuspendPrepare's in-flight test. A crash-dump write on any CPU is
// in-flight I/O too; between its chunks g_nvme_in_flight is 0, so the
// writer's owner word is checked as well (B21: suspend still refuses while
// any CPU writes a dump).
bool NvmeIoOrDumpWriteInFlight()
{
    return __atomic_load_n(&g_nvme_in_flight, __ATOMIC_ACQUIRE) != 0u ||
           __atomic_load_n(&g_panic_write_apic, __ATOMIC_ACQUIRE) != kNoPanicWriteCpu;
}

struct PanicWriteScope
{
    PanicWriteScope() { NvmePanicWriteBegin(); }
    ~PanicWriteScope() { NvmePanicWriteEnd(); }
    PanicWriteScope(const PanicWriteScope&) = delete;
    PanicWriteScope& operator=(const PanicWriteScope&) = delete;
};

struct ResumePolledScope
{
    ResumePolledScope() { __atomic_store_n(&g_resume_polled_apic, NvmeCurrentApicId(), __ATOMIC_RELEASE); }
    ~ResumePolledScope() { __atomic_store_n(&g_resume_polled_apic, kNoResumeCpu, __ATOMIC_RELEASE); }
    ResumePolledScope(const ResumePolledScope&) = delete;
    ResumePolledScope& operator=(const ResumePolledScope&) = delete;
};

// Queue/staging locks are bypassed in two cases only:
//   * the panic writer's own CPU (g_panic_write_apic) inside a real kernel
//     panic (arch::PanicInProgress(): the panic CPU NMI-halts the others, which
//     may have died holding a lock);
//   * S3 resume re-creating the queues, on the resuming CPU only
//     (g_resume_polled_apic).
// A ring-3 crash minidump runs the panic writers on a live system: every
// other CPU keeps taking the locks like normal I/O, and the writer itself
// only try-locks them (NvmeLockWait::TryOnly) because it runs in trap context
// with IF=0 and must never sleep.
bool NvmePanicBypassLocks()
{
    if (NvmePanicWriteOnThisCpu() && arch::PanicInProgress())
        return true;
    const u32 resume_owner = __atomic_load_n(&g_resume_polled_apic, __ATOMIC_ACQUIRE);
    return resume_owner != kNoResumeCpu && resume_owner == NvmeCurrentApicId();
}

// Keeps Controller::suspended set until ResumeController has finished on
// every exit path (DP-10). Clearing it first let NvmeHotplugPoll see an
// offline controller with registered block handles mid-resume and detach it.
struct ResumeSuspendedScope
{
    Controller& ctrl;
    explicit ResumeSuspendedScope(Controller& c) : ctrl(c) {}
    ~ResumeSuspendedScope() { __atomic_store_n(&ctrl.suspended, false, __ATOMIC_RELEASE); }
    ResumeSuspendedScope(const ResumeSuspendedScope&) = delete;
    ResumeSuspendedScope& operator=(const ResumeSuspendedScope&) = delete;
};

// How a command path waits for a contended queue/staging lock.
enum class NvmeLockWait : u8
{
    Block,   // normal I/O, task context: sleep on the mutex
    TryOnly, // panic writer outside a real panic (ring-3 crash dump, IF=0): never sleep
};

enum class NvmeLockTake : u8
{
    Bypassed, // NvmePanicBypassLocks(): proceed without the lock
    Held,     // caller owns the mutex and must unlock it
    Busy,     // TryOnly and the mutex is held elsewhere: do not touch the queue
};

NvmeLockTake NvmeTakeQueueLock(sched::Mutex* m, NvmeLockWait wait)
{
    if (NvmePanicBypassLocks())
    {
        return NvmeLockTake::Bypassed;
    }
    if (wait == NvmeLockWait::TryOnly)
    {
        return sched::MutexTryLock(m) ? NvmeLockTake::Held : NvmeLockTake::Busy;
    }
    sched::MutexLock(m);
    return NvmeLockTake::Held;
}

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
    // False only for a TryOnly acquire that found the lock held.
    bool Acquired() const { return take != NvmeLockTake::Busy; }
    QueueSubmitScope(const QueueSubmitScope&) = delete;
    QueueSubmitScope& operator=(const QueueSubmitScope&) = delete;
};

// Hand the CQE at `head` back to the controller: advance cq_head, flip the
// expected phase on wrap, and ring the CQ head doorbell. The caller holds
// q.lock (or runs in panic mode) and has already read every CQE field it needs.
void ConsumeCqSlot(Controller& ctrl, Queue& q, u32 head)
{
    const u32 new_head = (head + 1u) % q.entries;
    __atomic_store_n(&q.cq_head, new_head, __ATOMIC_RELEASE);
    if (new_head == 0u)
    {
        __atomic_store_n(&q.expected_phase, q.expected_phase ^ 1u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&ctrl.io_cq_ready_hint, false, __ATOMIC_RELEASE);
    // Ensure CQE fields are fully read before returning the slot to the controller.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    *CqHeadDoorbell(ctrl, q.id) = new_head;
}

// Decode the status field (DW3 bits 31:17) of a matched CQE. Logs and returns
// false for any non-zero status.
bool CqeStatusOk(const Queue& q, u32 dw3, const SqEntry& entry)
{
    const u32 status_full = (dw3 >> 17u) & 0x7FFFu;
    if (status_full == 0u)
    {
        return true;
    }
    const u32 sc = status_full & 0xFFu;
    const u32 sct = (status_full >> 8u) & 0x7u;
    const u8 op = static_cast<u8>(entry.cdw0 & 0xFFu);
    const bool is_admin = (q.id == 0u);
    core::LogWith2Values(core::LogLevel::Error, "drivers/nvme", "command failed", "sct", static_cast<u64>(sct), "sc",
                         static_cast<u64>(sc));
    core::LogWithString(core::LogLevel::Error, "drivers/nvme", "  status", "name",
                        NvmeStatusName(static_cast<u8>(sct), static_cast<u8>(sc)));
    core::LogWithString(core::LogLevel::Error, "drivers/nvme", "  opcode", "name",
                        NvmeOpcodeName(is_admin ? 0 : 1, op));
    return false;
}

enum class CqeWait : u8
{
    Matched,  // the CQE for the command was consumed; the out values are valid
    Gone,     // CSTS read all-ones or CFS; the controller was marked gone
    TimedOut, // no CQE for the command within the budget
};

// Wait on `q` for the completion of the command whose identifier is `cid`.
// NVMe base spec 2.0 sec 4.6: a CQE names its command by CID (DW3 bits 15:0)
// and submission queue (DW2 bits 31:16); its position in the CQ means
// nothing. A phase-valid CQE for any other command (the late completion of a
// command that already timed out, or a device bug) is consumed so the queue
// keeps moving, logged, and never reported as this command's result. A
// controller that posts more than q.entries such CQEs in one wait is treated
// as timed out. Caller holds q.lock (or runs in panic mode).
CqeWait WaitForCqe(Controller& ctrl, Queue& q, u16 cid, u64 budget_ms, u32* out_dw3, u32* out_cmd_specific)
{
    const bool have_hpet = HpetOnline();
    const u64 deadline = have_hpet ? HpetDeadlineMs(budget_ms) : 0u;
    u64 pause_iters = 0u;
    u32 stale = 0u;

    for (;;)
    {
        // FL-04(a): full memory barrier BEFORE reading CQ phase dword.
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        const u32 head = q.cq_head;
        const u32 dw3 = q.cq[head].cid_phase_status;
        if (((dw3 >> 16u) & 0x1u) == q.expected_phase)
        {
            const u32 dw2 = q.cq[head].sqhd_sqid;
            const u32 cmd_specific = q.cq[head].cmd_specific;
            ConsumeCqSlot(ctrl, q, head);
            if ((dw3 & 0xFFFFu) == cid && (dw2 >> 16u) == q.id)
            {
                *out_dw3 = dw3;
                *out_cmd_specific = cmd_specific;
                return CqeWait::Matched;
            }
            if (q.orphan && (dw3 & 0xFFFFu) == q.orphan_cid && (dw2 >> 16u) == q.id)
            {
                // DP-11: the late completion of an orphaned panic-write command;
                // the staging buffer it named is free again.
                q.orphan = false;
                core::LogWithValue(core::LogLevel::Warn, "drivers/nvme", "orphaned command completed late; cid",
                                   static_cast<u64>(q.orphan_cid));
                continue;
            }
            core::LogWith2Values(core::LogLevel::Warn, "drivers/nvme", "stale CQE discarded (CID/SQID mismatch)",
                                 "cqe_cid", static_cast<u64>(dw3 & 0xFFFFu), "want_cid", static_cast<u64>(cid));
            if (++stale > q.entries)
            {
                core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "stale CQE flood; treating as timeout",
                                   static_cast<u64>(stale));
                return CqeWait::TimedOut;
            }
            continue;
        }

        const u32 csts = Reg32(ctrl, kRegCsts);
        if (NvmeCstsGone(csts))
        {
            NvmeMarkGone(ctrl, csts);
            return CqeWait::Gone;
        }

        bool budget_expired = false;
        if (have_hpet)
        {
            budget_expired = HpetDeadlinePassed(deadline);
        }
        else if (++pause_iters >= kFallbackPauseBudget)
        {
            budget_expired = true;
        }

        if (budget_expired)
        {
            // FL-04(b): ONE final fenced CQ phase recheck after deadline expiry
            // before failing, so a host scheduling stall right after the DMA
            // completion landed is not reported as a timeout. A phase-valid CQE
            // goes back through the CID match at the top of the loop.
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            const u32 final_dw3 = q.cq[q.cq_head].cid_phase_status;
            if (NvmeCompletionCheckAfterDeadline(/*deadline_passed=*/true, final_dw3, q.expected_phase) ==
                NvmeDeadlineOutcome::CompletedOnRecheck)
            {
                continue;
            }
            if (have_hpet)
            {
                core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "completion timed out (ms)", budget_ms);
            }
            else
            {
                core::Log(core::LogLevel::Error, "drivers/nvme", "completion timed out (no HPET)");
            }
            return CqeWait::TimedOut;
        }

        // FL-04(c): MSI-X interrupt-driven wait. The handler bumps cq_irq_seq
        // before it wakes cq_wait, and the sequence is sampled here before the
        // last look at the CQ, so a completion interrupt taken on another CPU
        // at any later point either changes the sequence (no sleep) or wakes
        // this task. The 1-tick timeout is only a backstop for a missed
        // interrupt and for the CSTS / deadline checks above.
        // Never hold cq_irq_lock across the block or KLOG.
        if (ctrl.irq_vector != 0u && q.id != 0u && !NvmePanicWriteOnThisCpu())
        {
            u64 observed_seq = 0u;
            bool ready_now = false;
            {
                sync::SpinLockGuard irq_guard(ctrl.cq_irq_lock);
                observed_seq = __atomic_load_n(&ctrl.cq_irq_seq, __ATOMIC_ACQUIRE);
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                const u32 dw3_locked = q.cq[q.cq_head].cid_phase_status;
                if (((dw3_locked >> 16u) & 0x1u) == q.expected_phase)
                {
                    ready_now = true;
                }
            }
            if (ready_now)
            {
                continue;
            }
            if (duetos::sched::WaitQueueBlockIfSequenceUnchangedTimeout(&ctrl.cq_wait, &ctrl.cq_irq_seq, observed_seq,
                                                                        /*ticks=*/1) ==
                    duetos::sched::WaitQueueBlockResult::TimedOut &&
                __atomic_load_n(&ctrl.cq_irq_seq, __ATOMIC_ACQUIRE) == observed_seq)
            {
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
                const u32 dw3_after = q.cq[q.cq_head].cid_phase_status;
                if (((dw3_after >> 16u) & 0x1u) == q.expected_phase)
                {
                    // Completed, but no interrupt was taken for it.
                    __atomic_fetch_add(&ctrl.cq_backstop_hits, 1u, __ATOMIC_RELAXED);
                }
            }
        }
        else
        {
            CpuPause();
        }
    }
}

// Copy `entry` into the next SQ slot under a fresh command identifier and ring
// the SQ tail doorbell. Returns the CID. CID FFFFh is skipped: the Error
// Information log uses it to mean "no command". The CID of this queue's DP-11
// orphan is skipped too: the counter wraps every 65536 commands, and flush/DSM
// submit without reclaiming the orphan, so a new command carrying the orphan's
// CID would take the orphan's late CQE as its own (WaitForCqe matches the CID
// before it checks for the orphan). At most two values are excluded, so the
// loop ends within three draws of its own (the admin queue shares the counter,
// but every draw advances it). Caller holds q.lock (or runs in panic mode),
// which guards q.orphan / q.orphan_cid.
u16 PostSqe(Controller& ctrl, Queue& q, SqEntry& entry)
{
    u16 cid = 0u;
    do
    {
        cid = static_cast<u16>(__atomic_fetch_add(&ctrl.next_cid, 1u, __ATOMIC_RELAXED) & 0xFFFFu);
    } while (cid == 0xFFFFu || (q.orphan && cid == q.orphan_cid));
    entry.cdw0 = (entry.cdw0 & 0x0000FFFFu) | (static_cast<u32>(cid) << 16u);

    const u32 tail = q.sq_tail;
    volatile SqEntry& sq_slot = q.sq[tail];
    sq_slot.cdw0 = entry.cdw0;
    sq_slot.nsid = entry.nsid;
    sq_slot.rsvd = entry.rsvd;
    sq_slot.mptr = entry.mptr;
    sq_slot.prp1 = entry.prp1;
    sq_slot.prp2 = entry.prp2;
    sq_slot.cdw10 = entry.cdw10;
    sq_slot.cdw11 = entry.cdw11;
    sq_slot.cdw12 = entry.cdw12;
    sq_slot.cdw13 = entry.cdw13;
    sq_slot.cdw14 = entry.cdw14;
    sq_slot.cdw15 = entry.cdw15;
    const u32 new_tail = (tail + 1u) % q.entries;
    q.sq_tail = new_tail;

    // FL-04(a): full memory barrier + store fence BEFORE ringing SQ tail doorbell
    // so every SQE dword is globally visible to both real PCIe silicon and TCG.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    asm volatile("sfence" ::: "memory");
    *SqTailDoorbell(ctrl, q.id) = new_tail;
    return cid;
}

// Poll CSTS for RDY=0 after CC.EN was cleared. Unlike WaitReady this does not
// give up on CSTS.CFS: a controller in fatal status still has to drop RDY
// before it is guaranteed to have stopped touching host memory. Returns true
// once RDY=0 or CSTS reads all-ones (the function no longer decodes MMIO),
// false if the CAP.TO budget expires with RDY still set.
bool WaitControllerNotReady(Controller& ctrl)
{
    const bool have_hpet = HpetOnline();
    const u64 budget_ms = NvmeEvaluateTimeoutBudget(ctrl.cap_to_ms, arch::IsEmulator());
    const u64 deadline = have_hpet ? HpetDeadlineMs(budget_ms) : 0u;
    u64 pause_iters = 0u;
    for (;;)
    {
        const u32 csts = Reg32(ctrl, kRegCsts);
        if (csts == kMmioGone || (csts & kCstsReady) == 0u)
        {
            return true;
        }
        const bool expired = have_hpet ? HpetDeadlinePassed(deadline) : (++pause_iters >= kFallbackPauseBudget);
        if (expired)
        {
            const u32 final_csts = Reg32(ctrl, kRegCsts);
            return final_csts == kMmioGone || (final_csts & kCstsReady) == 0u;
        }
        CpuPause();
    }
}

// Reclaim every command the controller still owns by disabling it (CC.EN 1->0;
// NVMe base spec 2.0 sec 3.7.2: a controller reset aborts all outstanding
// commands and deletes the I/O queues) and waiting for CSTS.RDY=0. If RDY does
// not drop, PCI Command.BME is cleared so the function cannot master memory
// any more. Only if neither can be confirmed is dma_quiesce_failed set; the
// DMA pages are then leaked rather than freed or reused. Marks the controller
// faulted and offline: SubmitAndWait refuses everything until the hotplug /
// health poll has detached it and ReattachController re-initialised it.
// Idempotent. Caller holds the lock of the queue that faulted (or runs in panic
// mode); touches only registers, PCI config space and atomics.
void QuiesceController(Controller& ctrl, const char* why)
{
    if (__atomic_exchange_n(&ctrl.faulted, true, __ATOMIC_SEQ_CST))
    {
        return;
    }
    if (__atomic_exchange_n(&ctrl.online, false, __ATOMIC_SEQ_CST))
    {
        __atomic_store_n(&ctrl.pending_detach, true, __ATOMIC_RELEASE);
    }
    u32 csts = kMmioGone;
    bool quiesced = true;
    if (ctrl.mmio != nullptr)
    {
        csts = Reg32(ctrl, kRegCsts);
        if (csts != kMmioGone)
        {
            Reg32(ctrl, kRegCc) = Reg32(ctrl, kRegCc) & ~kCcEnable;
            quiesced = WaitControllerNotReady(ctrl);
        }
    }
    if (!quiesced && ctrl.has_pci_addr && !NvmePanicBypassLocks())
    {
        const u32 cmd_status = pci::PciConfigRead32(ctrl.pci_addr, 0x04);
        if (cmd_status != 0xFFFFFFFFu)
        {
            const u16 cmd = static_cast<u16>((cmd_status & 0xFFFFu) & ~static_cast<u32>(kPciCmdBusMaster));
            pci::PciConfigWrite32(ctrl.pci_addr, 0x04, static_cast<u32>(cmd));
            const u32 rb = pci::PciConfigRead32(ctrl.pci_addr, 0x04);
            if (rb != 0xFFFFFFFFu && (rb & kPciCmdBusMaster) == 0u)
                quiesced = true;
        }
    }
    if (!quiesced)
    {
        __atomic_store_n(&ctrl.dma_quiesce_failed, true, __ATOMIC_RELEASE);
        core::LogWithString(core::LogLevel::Error, "drivers/nvme",
                            "controller did not quiesce; its DMA pages are leaked, never reused", "why", why);
    }
    core::LogWithString(core::LogLevel::Warn, "drivers/nvme", "controller disabled after a command fault; offline",
                        "why", why);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::StorageError,
                                     ::duetos::diag::fma::EreportSeverity::Critical, ctrl.index, csts, 0, "drv.nvme");
}

// A command on `q` timed out. It still owns its SQ slot and every buffer its
// PRPs (or a DSM range list) describe, and the controller may complete it, and
// DMA, at any later time. Reclaim it before SubmitAndWait reports failure:
//   1. I/O queue, outside a real kernel panic: Abort (admin opcode 08h, CDW10 = SQID |
//      CID << 16; NVMe base spec 2.0 sec 5.1). If the Abort succeeds with
//      DW0 bit 0 clear, the target command owes a CQE ("Command Abort
//      Requested" or its normal status); wait for it and consume it. The queue
//      is then consistent and the buffers are free again.
//   2. Anything else (admin queue, real kernel panic, Abort failed, refused or timed
//      out, or the aborted command never completed): QuiesceController.
// Caller holds q.lock; the Abort takes admin.lock, which follows io.lock in
// the driver's lock order (it is never issued for an admin-queue timeout).
// With NvmeLockWait::TryOnly a held admin.lock is neither an Abort nor a reason
// to quiesce a disk the rest of the system is using (DP-11): the command is
// left outstanding as q's orphan, and NvmeReclaimOrphan recovers it in task
// context before its staging buffer is reused.
void RecoverTimedOutCommand(Controller& ctrl, Queue& q, u16 cid, u64 budget_ms, NvmeLockWait wait)
{
    if (q.id != 0u && !NvmePanicBypassLocks())
    {
        bool aborted = false;
        {
            QueueSubmitScope admin_guard(ctrl.admin.lock, wait);
            if (!admin_guard.Acquired())
            {
                q.orphan = true;
                q.orphan_cid = cid;
                __atomic_store_n(&g_panic_write_lock_busy, true, __ATOMIC_RELEASE);
                core::LogWithValue(core::LogLevel::Warn, "drivers/nvme",
                                   "timed-out panic write left for task-context recovery (admin busy); cid",
                                   static_cast<u64>(cid));
                return;
            }
            if (!__atomic_load_n(&ctrl.faulted, __ATOMIC_ACQUIRE) && ctrl.admin.sq != nullptr &&
                ctrl.admin.cq != nullptr && ctrl.admin.entries != 0u)
            {
                SqEntry abort_cmd{};
                abort_cmd.cdw0 = kAdminOpAbort;
                abort_cmd.cdw10 = (q.id & 0xFFFFu) | (static_cast<u32>(cid) << 16u);
                const u16 abort_cid = PostSqe(ctrl, ctrl.admin, abort_cmd);
                u32 abort_dw3 = 0u;
                u32 abort_dw0 = 0u;
                if (WaitForCqe(ctrl, ctrl.admin, abort_cid, budget_ms, &abort_dw3, &abort_dw0) == CqeWait::Matched)
                {
                    aborted = CqeStatusOk(ctrl.admin, abort_dw3, abort_cmd) && (abort_dw0 & 0x1u) == 0u;
                    core::LogWith2Values(core::LogLevel::Warn, "drivers/nvme", "Abort for timed-out command", "cid",
                                         static_cast<u64>(cid), "dw0", static_cast<u64>(abort_dw0));
                }
            }
        }
        if (aborted)
        {
            u32 dw3 = 0u;
            u32 cmd_specific = 0u;
            if (WaitForCqe(ctrl, q, cid, budget_ms, &dw3, &cmd_specific) == CqeWait::Matched)
            {
                core::LogWith2Values(core::LogLevel::Warn, "drivers/nvme", "timed-out command reclaimed after Abort",
                                     "cid", static_cast<u64>(cid), "status", static_cast<u64>((dw3 >> 17u) & 0x7FFFu));
                return;
            }
        }
    }
    QuiesceController(ctrl, (q.id == 0u) ? "admin-command-timeout" : "io-command-timeout");
}

// Submit one command on `q` and wait for its own completion. Returns true iff
// the controller completed that command (matched by CID) with status 0. On
// false the command no longer owns any buffer: it completed with an error, was
// reclaimed with Abort, or the controller was quiesced (ctrl.faulted). The one
// exception is ctrl.dma_quiesce_failed, which callers that free a per-command
// DMA page must check (see SubmitDsmTrimInternal). With NvmeLockWait::TryOnly
// a held q.lock returns false before anything is posted.
bool SubmitAndWait(Controller& ctrl, Queue& q, SqEntry entry, u32* out_cmd_specific = nullptr,
                   NvmeLockWait wait = NvmeLockWait::Block)
{
    QueueSubmitScope guard(q.lock, wait);
    if (!guard.Acquired())
    {
        __atomic_store_n(&g_panic_write_lock_busy, true, __ATOMIC_RELEASE);
        return false;
    }

    if (q.sq == nullptr || q.cq == nullptr || q.entries == 0u || ctrl.mmio == nullptr ||
        __atomic_load_n(&ctrl.faulted, __ATOMIC_ACQUIRE) ||
        (q.id != 0u && !__atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE)))
    {
        return false;
    }

    const u16 cid = PostSqe(ctrl, q, entry);

    // FL-04(c): honor silicon CAP.TO on bare metal; scale safely under TCG.
    const u64 budget_ms = NvmeEvaluateTimeoutBudget(ctrl.cap_to_ms, arch::IsEmulator());
    u32 dw3 = 0u;
    u32 cmd_specific = 0u;
    const CqeWait r = WaitForCqe(ctrl, q, cid, budget_ms, &dw3, &cmd_specific);
    if (r == CqeWait::Matched)
    {
        if (out_cmd_specific != nullptr)
        {
            *out_cmd_specific = cmd_specific;
        }
        return CqeStatusOk(q, dw3, entry);
    }
    if (r == CqeWait::Gone)
    {
        // All-ones CSTS (surprise removal) or CFS: disable the controller so
        // a fatal-status controller stops any DMA the command still owes.
        QuiesceController(ctrl, "fatal-status");
        return false;
    }
    RecoverTimedOutCommand(ctrl, q, cid, budget_ms, wait);
    return false;
}

// --- PCI discovery + controller enable --------------------------------------

// BAR0 decode only. Bus mastering waits for a confirmed reset (CSTS.RDY=0): it
// may be off because a hung command still names a buffer that was handed back.
void EnablePciDecode(pci::DeviceAddress addr)
{
    pci::PciConfigWrite32(addr, 0x04, pci::PciConfigRead32(addr, 0x04) | kPciCmdMmio);
}

void EnablePciBusMaster(pci::DeviceAddress addr)
{
    pci::PciConfigWrite32(addr, 0x04, pci::PciConfigRead32(addr, 0x04) | kPciCmdMmio | kPciCmdBusMaster);
}

// DP-20: claim the controller's DMA identity. Must run before bus mastering is
// enabled: with a Strict IOMMU it creates the isolated domain the controller's
// buffers are mapped into. A failure (domain pool exhausted, IOMMU flush
// failure, quarantined BDF) means the driver must not bind. Process context.
bool NvmeDmaAttach(Controller& ctrl, pci::DeviceAddress addr)
{
    auto r = mm::DmaDeviceAttach(0, addr.bus, addr.device, addr.function, "nvme");
    if (!r.has_value())
    {
        KLOG_WARN_V("drivers/nvme", "DMA domain attach failed; controller not bound, error",
                    static_cast<u64>(r.error()));
        ctrl.dma = nullptr;
        return false;
    }
    ctrl.dma = r.value();
    return true;
}

// Release the DMA identity once every buffer was freed (or deliberately
// leaked). mm::DmaDeviceDetach unmaps whatever is still registered and
// destroys the domain fail-closed, so the function can reach nothing after.
void NvmeDmaDetach(Controller& ctrl)
{
    if (ctrl.dma == nullptr)
    {
        return;
    }
    mm::DmaDeviceDetach(ctrl.dma);
    ctrl.dma = nullptr;
}

void RestoreCachedBar0(Controller& ctrl, const CachedNvmeCtrl& cached)
{
    if (cached.bar0_phys == 0u)
    {
        return;
    }
    const u32 cur_lo = pci::PciConfigRead32(ctrl.pci_addr, 0x10);
    if (cur_lo == 0xFFFFFFFFu)
    {
        return;
    }
    const bool is_64 = cached.bar0_is_64bit || ((cur_lo & 0x6u) == 0x4u);
    const u32 cur_hi = is_64 ? pci::PciConfigRead32(ctrl.pci_addr, 0x14) : 0u;
    const u64 cur_addr = is_64 ? ((static_cast<u64>(cur_hi) << 32u) | static_cast<u64>(cur_lo & 0xFFFFFFF0u))
                               : static_cast<u64>(cur_lo & 0xFFFFFFF0u);
    if (cur_addr == 0u)
    {
        const u32 lo = static_cast<u32>(cached.bar0_phys & 0xFFFFFFF0ULL) | (cur_lo & 0xFu);
        pci::PciConfigWrite32(ctrl.pci_addr, 0x10, lo);
        if (is_64)
        {
            pci::PciConfigWrite32(ctrl.pci_addr, 0x14, static_cast<u32>(cached.bar0_phys >> 32u));
        }
    }
}

bool ResetAndEnable(Controller& ctrl)
{
    const u32 cc_pre = Reg32(ctrl, kRegCc);
    Reg32(ctrl, kRegCc) = cc_pre & ~kCcEnable;
    if (!WaitReady(ctrl, 0u))
    {
        return false;
    }
    EnablePciBusMaster(ctrl.pci_addr);

    if (ctrl.admin_queue_entries < 2u)
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "admin queue floor (2 entries) exceeds CAP.MQES+1",
                           ctrl.admin_queue_entries);
        return false;
    }
    if (!QueueInit(ctrl, ctrl.admin, ctrl.admin_queue_entries, 0u))
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "admin queue allocation failed");
        return false;
    }

    const u32 aqs0 = (ctrl.admin_queue_entries - 1u) & 0xFFFu;
    const u32 aqa = aqs0 | (aqs0 << 16u);
    Reg32(ctrl, kRegAqa) = aqa;
    Reg64(ctrl, kRegAsq) = ctrl.admin.sq_phys;
    Reg64(ctrl, kRegAcq) = ctrl.admin.cq_phys;

    u32 cc = 0u;
    cc |= (kHostMpsEncoding & 0xFu) << 7u;
    cc |= (6U << 16u); // IOSQES = 64 B
    cc |= (4U << 20u); // IOCQES = 16 B
    cc |= kCcEnable;
    Reg32(ctrl, kRegCc) = cc;

    if (!WaitReady(ctrl, kCstsReady))
    {
        return false;
    }

    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "controller enabled; ctrl", ctrl.index);
    return true;
}

// --- Identify, Quirks, APST, Set Features (FID 0x07), SMART Log --------------

bool IdentifyController(Controller& ctrl)
{
    const mm::PhysAddr buf = NvmeDmaAlloc(ctrl, 1u);
    if (buf == 0)
    {
        KLOG_ERROR("drivers/nvme", "IDENTIFY buffer page allocation failed");
        return false;
    }
    SqEntry e{};
    e.cdw0 = kAdminOpIdentify;
    e.nsid = 0u;
    e.prp1 = buf;
    e.cdw10 = kNvmeCnsIdentifyCtrl; // CNS = Identify Controller
    const bool ok = SubmitAndWait(ctrl, ctrl.admin, e);
    if (ok)
    {
        const u8* bytes = static_cast<const u8*>(mm::PhysToVirt(buf));
        NvmeControllerCaps parsed{};
        if (NvmeParseIdentifyControllerCaps(bytes, &parsed, static_cast<u32>(mm::kPageSize)))
        {
            ctrl.id_caps = parsed;
            ctrl.id_caps_valid = true;
            ctrl.mdts_max_bytes = parsed.mdts_max_bytes;

            core::LogWithString(core::LogLevel::Info, "drivers/nvme", "identify controller", "model",
                                ctrl.id_caps.model);
            core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "MDTS max bytes (0=unlimited)",
                               ctrl.mdts_max_bytes);
            if (ctrl.id_caps.hmb_supported)
            {
                core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "HMB capability", "hmpre_pages",
                                     ctrl.id_caps.hmb_preferred_pages, "hmmin_pages", ctrl.id_caps.hmb_min_pages);
            }
            if (ctrl.id_caps.apst_supported)
            {
                core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "APST supported; power states",
                                   static_cast<u64>(ctrl.id_caps.npss) + 1u);
            }

            // Look up real-hardware NVMe quirks by PCI VID/DID + model string.
            ctrl.quirks = NvmeLookupQuirk(ctrl.pci_vendor_id, ctrl.pci_device_id, ctrl.id_caps.model);
            if (ctrl.quirks.matched)
            {
                core::LogWithString(core::LogLevel::Info, "drivers/nvme", "quirk profile matched", "drive",
                                    ctrl.quirks.name);
                core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "  quirk flags", "flags", ctrl.quirks.flags,
                                     "max_qd", ctrl.quirks.max_queue_depth);
                ctrl.io_queue_entries =
                    NvmeApplyQueueDepthQuirk(kIoQueueEntriesCap, ctrl.max_queue_entries, ctrl.quirks);
            }
            if (ctrl.id_caps.hmb_supported)
            {
                const u64 rec_hmb = NvmeHmbRecommendedBytes(ctrl.id_caps, ctrl.quirks);
                core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "  HMB recommended bytes (0=disabled)",
                                   rec_hmb);
            }
        }
    }
    NvmeDmaReleaseCmdPage(ctrl, buf, ok);
    return ok;
}

void ConfigurePowerAndQueues(Controller& ctrl)
{
    // Safe APST disable (FID 0x0C, APSTE=0): prevents consumer M.2 SSDs from
    // entering non-operational deep sleep states (PS3/PS4) and dropping off
    // PCIe under idle polling. Non-fatal if controller declines.
    const bool want_disable_apst =
        (ctrl.id_caps_valid && ctrl.id_caps.apst_supported) || ((ctrl.quirks.flags & kNvmeQuirkDisableApst) != 0u);
    if (want_disable_apst)
    {
        SqEntry apst{};
        apst.cdw0 = kAdminOpSetFeatures;
        apst.cdw10 = kNvmeFeatApst; // FID = 0x0C, SV = 0
        apst.cdw11 = 0u;            // APSTE = 0 (disable autonomous transitions)
        if (SubmitAndWait(ctrl, ctrl.admin, apst))
        {
            core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "APST disabled safely; ctrl", ctrl.index);
        }
        else
        {
            core::LogWithValue(core::LogLevel::Warn, "drivers/nvme", "APST disable Set Features rejected; ctrl",
                               ctrl.index);
        }
    }

    // Power Management active state (FID 0x02, PS=0) for latency-sensitive quirks.
    if ((ctrl.quirks.flags & kNvmeQuirkForcePmActive) != 0u)
    {
        SqEntry pm{};
        pm.cdw0 = kAdminOpSetFeatures;
        pm.cdw10 = kNvmeFeatPowerMgmt; // FID = 0x02
        pm.cdw11 = 0u;                 // PS = 0 (full operational power state)
        (void)SubmitAndWait(ctrl, ctrl.admin, pm);
    }

    // Admin Set Features: Number of Queues (FID 0x07). Real silicon requires
    // requesting I/O SQ/CQ allocation before Create I/O CQ/SQ (NSQR=0, NCQR=0
    // requests 1 I/O SQ and 1 I/O CQ, 0-based).
    SqEntry numq{};
    numq.cdw0 = kAdminOpSetFeatures;
    numq.cdw10 = kNvmeFeatNumberOfQueues; // FID = 0x07
    numq.cdw11 = 0u;                      // NCQR=0 (1 CQ), NSQR=0 (1 SQ)
    u32 alloc_dw0 = 0u;
    if (SubmitAndWait(ctrl, ctrl.admin, numq, &alloc_dw0))
    {
        const u32 nsqa = (alloc_dw0 & 0xFFFFu) + 1u;
        const u32 ncqa = ((alloc_dw0 >> 16u) & 0xFFFFu) + 1u;
        core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "Set Features Number of Queues", "sq_alloc", nsqa,
                             "cq_alloc", ncqa);
    }
    else
    {
        core::LogWithValue(core::LogLevel::Warn, "drivers/nvme",
                           "Set Features (Number of Queues) rejected — continuing; ctrl", ctrl.index);
    }
}

bool ReadSmartLogInternal(Controller& ctrl, NvmeSmartLog* out)
{
    if (out != nullptr)
    {
        *out = NvmeSmartLog{};
    }
    if (out == nullptr || ctrl.mmio == nullptr || ctrl.admin.sq == nullptr)
    {
        return false;
    }

    const mm::PhysAddr buf = NvmeDmaAlloc(ctrl, 1u);
    if (buf == 0)
    {
        return false;
    }

    // NVMe Base Spec §5.14.1.2: LID=0x02, NSID=0xFFFFFFFF, 512 bytes = 128 dwords
    // (NUMD = 127, 0-based; fits in both NVMe 1.0 12-bit and 1.2+ 16-bit NUMDL).
    SqEntry e{};
    e.cdw0 = kAdminOpGetLogPage;
    e.nsid = kNvmeBroadcastNsid;
    e.prp1 = buf;
    e.cdw10 = static_cast<u32>(kNvmeLogIdSmartHealth) | (127u << 16u);
    const bool cmd_ok = SubmitAndWait(ctrl, ctrl.admin, e);
    bool parsed = false;
    if (cmd_ok)
    {
        const u8* bytes = static_cast<const u8*>(mm::PhysToVirt(buf));
        parsed = NvmeParseSmartHealthLog(bytes, out);
        if (parsed)
        {
            ctrl.last_smart = *out;
        }
    }
    NvmeDmaReleaseCmdPage(ctrl, buf, cmd_ok);
    return parsed;
}

u32 IdentifyActiveNamespaceList(Controller& ctrl, u32* out_nsids, u32 cap)
{
    const mm::PhysAddr buf = NvmeDmaAlloc(ctrl, 1u);
    if (buf == 0)
    {
        return 0u;
    }
    SqEntry e{};
    e.cdw0 = kAdminOpIdentify;
    e.nsid = 0u;
    e.prp1 = buf;
    e.cdw10 = kNvmeCnsActiveNsList;
    u32 found = 0u;
    const bool cmd_ok = SubmitAndWait(ctrl, ctrl.admin, e);
    if (cmd_ok)
    {
        const u8* bytes = static_cast<const u8*>(mm::PhysToVirt(buf));
        found = NvmeParseActiveNsList(bytes, static_cast<usize>(mm::kPageSize), out_nsids, cap);
    }
    NvmeDmaReleaseCmdPage(ctrl, buf, cmd_ok);
    return found;
}

bool IdentifyNamespace(Controller& ctrl, u32 nsid, NvmeNamespaceDesc* out)
{
    if (nsid == 0u || out == nullptr)
    {
        return false;
    }
    const mm::PhysAddr buf = NvmeDmaAlloc(ctrl, 1u);
    if (buf == 0)
    {
        return false;
    }
    SqEntry e{};
    e.cdw0 = kAdminOpIdentify;
    e.nsid = nsid;
    e.prp1 = buf;
    e.cdw10 = kNvmeCnsIdentifyNs;
    const bool cmd_ok = SubmitAndWait(ctrl, ctrl.admin, e);
    bool parsed = false;
    if (cmd_ok)
    {
        const u8* bytes = static_cast<const u8*>(mm::PhysToVirt(buf));
        parsed = NvmeParseIdentifyNamespace(nsid, bytes, out);
    }
    NvmeDmaReleaseCmdPage(ctrl, buf, cmd_ok);
    return parsed;
}

bool EnumerateNamespaces(Controller& ctrl)
{
    ctrl.ns_count = 0u;
    ctrl.ns_sector_count = 0u;
    ctrl.ns_sector_size = 0u;
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        ctrl.namespaces[i] = NvmeNamespaceDesc{};
        ctrl.ns_cookies[i] = NvmeNsCookie{ctrl.index, i, 0u};
        ctrl.ns_block_handles[i] = kBlockHandleInvalid;
    }

    u32 candidate_nsids[kNvmeMaxNamespaces] = {};
    u32 candidate_count = IdentifyActiveNamespaceList(ctrl, candidate_nsids, kNvmeMaxNamespaces);
    bool used_fallback = false;
    if (candidate_count == 0u)
    {
        candidate_nsids[0] = 1u;
        candidate_count = 1u;
        used_fallback = true;
    }

    for (u32 i = 0u; i < candidate_count && ctrl.ns_count < kNvmeMaxNamespaces; ++i)
    {
        NvmeNamespaceDesc desc{};
        if (!IdentifyNamespace(ctrl, candidate_nsids[i], &desc))
        {
            continue;
        }
        const u32 slot = ctrl.ns_count;
        ctrl.namespaces[slot] = desc;
        ctrl.ns_cookies[slot] = NvmeNsCookie{ctrl.index, slot, desc.nsid};
        ctrl.ns_block_handles[slot] = kBlockHandleInvalid;
        ++ctrl.ns_count;
        core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "namespace geometry", "nsid", desc.nsid, "sectors",
                             desc.sector_count);
        core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "  format", "bytes/sec", desc.sector_size,
                             "meta_bytes", desc.metadata_bytes);
    }

    if (ctrl.ns_count == 0u && !used_fallback)
    {
        NvmeNamespaceDesc desc{};
        if (IdentifyNamespace(ctrl, 1u, &desc))
        {
            ctrl.namespaces[0] = desc;
            ctrl.ns_cookies[0] = NvmeNsCookie{ctrl.index, 0u, desc.nsid};
            ctrl.ns_block_handles[0] = kBlockHandleInvalid;
            ctrl.ns_count = 1u;
            core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "fallback namespace 1 geometry", "sectors",
                                 desc.sector_count, "bytes/sec", desc.sector_size);
        }
    }

    if (ctrl.ns_count == 0u)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "no active namespaces discovered");
        return false;
    }

    ctrl.ns_sector_count = ctrl.namespaces[0].sector_count;
    ctrl.ns_sector_size = ctrl.namespaces[0].sector_size;
    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "active namespaces enumerated", ctrl.ns_count);
    return true;
}

// Per-controller MSI-X IRQ handler. Acquires leaf `cq_irq_lock` (interrupts
// disabled) to fence + inspect CQ phase and bump `cq_irq_seq`, releases
// `cq_irq_lock`, then calls `WaitQueueWakeAll(&ctrl.cq_wait)` so no wake is
// lost and no lock-order inversion or KLOG-under-spinlock can occur.
void NvmeIrqHandlerFor(u32 ctrl_idx)
{
    if (ctrl_idx >= kMaxNvmeControllers)
    {
        return;
    }
    Controller& ctrl = g_ctrls[ctrl_idx];
    {
        sync::SpinLockGuard irq_guard(ctrl.cq_irq_lock);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (ctrl.io.cq != nullptr && ctrl.io.entries != 0u)
        {
            const u32 head = __atomic_load_n(&ctrl.io.cq_head, __ATOMIC_ACQUIRE);
            const u32 exp_phase = __atomic_load_n(&ctrl.io.expected_phase, __ATOMIC_ACQUIRE);
            if (head < ctrl.io.entries)
            {
                const u32 dw3 = ctrl.io.cq[head].cid_phase_status;
                if (((dw3 >> 16u) & 0x1u) == exp_phase)
                {
                    __atomic_store_n(&ctrl.io_cq_ready_hint, true, __ATOMIC_RELEASE);
                }
            }
        }
        __atomic_fetch_add(&ctrl.cq_irq_seq, 1u, __ATOMIC_SEQ_CST);
    }
    duetos::sched::WaitQueueWakeAll(&ctrl.cq_wait);
}

void NvmeIrqHandler0()
{
    NvmeIrqHandlerFor(0u);
}

void NvmeIrqHandler1()
{
    NvmeIrqHandlerFor(1u);
}

void NvmeIrqHandler2()
{
    NvmeIrqHandlerFor(2u);
}

void NvmeIrqHandler3()
{
    NvmeIrqHandlerFor(3u);
}

constexpr arch::IrqHandler kNvmeIrqHandlers[kMaxNvmeControllers] = {
    &NvmeIrqHandler0,
    &NvmeIrqHandler1,
    &NvmeIrqHandler2,
    &NvmeIrqHandler3,
};

bool CreateIoQueues(Controller& ctrl)
{
    if (ctrl.io_queue_entries < 2u)
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "I/O queue floor (2 entries) exceeds CAP.MQES+1",
                           ctrl.io_queue_entries);
        return false;
    }
    if (!QueueInit(ctrl, ctrl.io, ctrl.io_queue_entries, 1u))
    {
        return false;
    }

    const u32 qs0 = (ctrl.io_queue_entries - 1u) & 0xFFFFu;

    SqEntry cq_cmd{};
    cq_cmd.cdw0 = kAdminOpCreateCq;
    cq_cmd.prp1 = ctrl.io.cq_phys;
    cq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    cq_cmd.cdw11 = 0x1u;
    if (ctrl.irq_vector != 0u)
    {
        cq_cmd.cdw11 |= (1u << 1u); // IEN
    }
    if (!SubmitAndWait(ctrl, ctrl.admin, cq_cmd))
    {
        return false;
    }

    SqEntry sq_cmd{};
    sq_cmd.cdw0 = kAdminOpCreateSq;
    sq_cmd.prp1 = ctrl.io.sq_phys;
    sq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    sq_cmd.cdw11 = 0x1u | (1U << 16u); // PC=1, CQID=1
    if (!SubmitAndWait(ctrl, ctrl.admin, sq_cmd))
    {
        return false;
    }

    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "I/O queue pair online (qid=1)", "ctrl", ctrl.index,
                         "entries", ctrl.io_queue_entries);
    return true;
}

// --- BlockDevice vtable -----------------------------------------------------

// Describe the physically contiguous range [base, base + byte_count) to the
// controller (NVMe base spec 2.0 sec 4.1.1). PRP1 may start inside a page
// (dword aligned); every later entry is a whole page: none, one (PRP2 itself)
// or ctrl's single PRP list page. Caller holds ctrl.staging_lock, which guards
// that page, and keeps the range within kDirectMaxBytes.
void BuildPrp(Controller& ctrl, u64 base, u32 byte_count, u64* prp1_out, u64* prp2_out)
{
    const u64 in_first_page = mm::kPageSize - (base & (mm::kPageSize - 1u));
    *prp1_out = base;
    *prp2_out = 0;
    if (byte_count <= in_first_page)
    {
        return;
    }
    const u64 second_page = base + in_first_page;
    const u64 rest = byte_count - in_first_page;
    if (rest <= mm::kPageSize)
    {
        *prp2_out = second_page;
        return;
    }
    const u64 entries = (rest + mm::kPageSize - 1u) / mm::kPageSize;
    for (u64 i = 0u; i < entries; ++i)
    {
        ctrl.prp_list_virt[i] = second_page + i * mm::kPageSize;
    }
    *prp2_out = ctrl.prp_list_phys;
}

SqEntry MakeRwEntry(const NvmeNamespaceDesc& ns, bool write, u64 lba, u32 count, u64 prp1, u64 prp2)
{
    SqEntry e{};
    e.cdw0 = write ? kIoOpWrite : kIoOpRead;
    e.nsid = ns.nsid;
    e.prp1 = prp1;
    e.prp2 = prp2;
    e.cdw10 = static_cast<u32>(lba & 0xFFFFFFFFu);
    e.cdw11 = static_cast<u32>((lba >> 32u) & 0xFFFFFFFFu);
    e.cdw12 = (count - 1u) & 0xFFFFu;
    return e;
}

bool ResolveNsCookie(void* cookie, Controller** out_ctrl, NvmeNamespaceDesc* out_ns)
{
    if (cookie == nullptr || out_ctrl == nullptr || out_ns == nullptr)
    {
        return false;
    }
    const auto* ns_cookie = static_cast<const NvmeNsCookie*>(cookie);
    if (ns_cookie->ctrl_idx >= kMaxNvmeControllers)
    {
        return false;
    }
    Controller& ctrl = g_ctrls[ns_cookie->ctrl_idx];
    const u32 slot = ns_cookie->slot_idx;
    if (slot >= ctrl.ns_count || slot >= kNvmeMaxNamespaces)
    {
        return false;
    }
    const NvmeNamespaceDesc& ns = ctrl.namespaces[slot];
    if (!ns.active || ns.nsid == 0u || ns.nsid != ns_cookie->nsid || ns.sector_size == 0u || ns.sector_count == 0u)
    {
        return false;
    }
    *out_ctrl = &ctrl;
    *out_ns = ns;
    return true;
}

// DP-11: before the staging buffer and PRP list are reused, make sure no
// orphaned timed-out command on `q` (see Queue::orphan) can still read them.
// Caller holds ctrl.staging_lock (or runs in panic mode). In task context
// (Block) this is the recovery the TryOnly writer could not run: wait for the
// orphan's CQE, then Abort, then quiesce. A TryOnly caller (a panic writer)
// never waits: it returns false and reports the device busy. Returns false
// when the orphan is still outstanding or the controller was quiesced.
// That includes the writer of a later real kernel panic (locks bypassed, but
// still TryOnly): a ring-3 dump's orphan that no task-context I/O reclaimed
// before the panic makes the kernel-panic dump "SKIPPED (NVMe busy)" too.
// Deliberate: the device may still read the staging buffer, and reusing it
// could put a mix of two dumps on disk; the debugcon copy is still emitted.
bool NvmeReclaimOrphan(Controller& ctrl, Queue& q, NvmeLockWait wait)
{
    QueueSubmitScope guard(q.lock, wait);
    if (!guard.Acquired())
    {
        __atomic_store_n(&g_panic_write_lock_busy, true, __ATOMIC_RELEASE);
        return false;
    }
    if (!q.orphan)
    {
        return true;
    }
    if (wait == NvmeLockWait::TryOnly)
    {
        __atomic_store_n(&g_panic_write_lock_busy, true, __ATOMIC_RELEASE);
        return false;
    }
    const u16 cid = q.orphan_cid;
    q.orphan = false;
    if (q.sq == nullptr || q.cq == nullptr || q.entries == 0u || ctrl.mmio == nullptr ||
        __atomic_load_n(&ctrl.faulted, __ATOMIC_ACQUIRE))
    {
        // Already quiesced (or never brought up): nothing left to reclaim.
        return false;
    }
    const u64 budget_ms = NvmeEvaluateTimeoutBudget(ctrl.cap_to_ms, arch::IsEmulator());
    u32 dw3 = 0u;
    u32 cmd_specific = 0u;
    const CqeWait r = WaitForCqe(ctrl, q, cid, budget_ms, &dw3, &cmd_specific);
    if (r == CqeWait::Matched)
    {
        core::LogWithValue(core::LogLevel::Warn, "drivers/nvme", "orphaned command reclaimed; cid",
                           static_cast<u64>(cid));
        return true;
    }
    if (r == CqeWait::Gone)
    {
        QuiesceController(ctrl, "fatal-status");
        return false;
    }
    RecoverTimedOutCommand(ctrl, q, cid, budget_ms, NvmeLockWait::Block);
    return !__atomic_load_n(&ctrl.faulted, __ATOMIC_ACQUIRE);
}

// Transfer `count` sectors through the controller's staging buffer. Only
// `user_bytes` bytes of `user_buf` are touched (1 <= user_bytes <= count * ss):
// a write copies them and zero-fills the rest of the last sector, a read copies
// out only that many. The panic writers pass a payload whose tail is not
// sector-sized and must never read past it.
i32 NvmeDoIoBounded(Controller& ctrl, const NvmeNamespaceDesc& ns, bool write, u64 lba, u32 count, void* user_buf,
                    u64 user_bytes, NvmeLockWait wait = NvmeLockWait::Block)
{
    if (write && !NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return -1;
    }
    NvmeIoFlightScope flight;
    if (count == 0u || user_bytes == 0u)
    {
        return -1;
    }
    if (!__atomic_load_n(&ctrl.online, __ATOMIC_SEQ_CST))
    {
        return -1;
    }
    if (user_buf == nullptr)
    {
        return -1;
    }
    const u32 ss = ns.sector_size;
    if (ss == 0u || ns.nsid == 0u)
    {
        return -1;
    }
    const u64 last_lba = lba + (count - 1u);
    if (last_lba < lba || last_lba >= ns.sector_count)
    {
        return -1;
    }
    u32 per_cmd_bytes = kIoBufBytes;
    if (ctrl.mdts_max_bytes != 0u && ctrl.mdts_max_bytes < per_cmd_bytes)
    {
        per_cmd_bytes = ctrl.mdts_max_bytes;
    }
    const u32 per_cmd_max_sectors = per_cmd_bytes / ss;
    if (per_cmd_max_sectors == 0u || count > per_cmd_max_sectors)
    {
        return -1;
    }

    auto* bytes = static_cast<u8*>(user_buf);
    const u64 total_bytes = static_cast<u64>(count) * ss;
    if (user_bytes > total_bytes)
    {
        return -1;
    }

    QueueSubmitScope staging_guard(ctrl.staging_lock, wait);
    if (!staging_guard.Acquired())
    {
        __atomic_store_n(&g_panic_write_lock_busy, true, __ATOMIC_RELEASE);
        return -1;
    }
    if (!__atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE) || ctrl.io_buf_virt == nullptr ||
        ctrl.prp_list_virt == nullptr)
    {
        return -1;
    }
    if (!NvmeReclaimOrphan(ctrl, ctrl.io, wait))
    {
        return -1;
    }

    if (write)
    {
        memcpy(ctrl.io_buf_virt, bytes, user_bytes);
        memset(ctrl.io_buf_virt + user_bytes, 0, total_bytes - user_bytes);
    }

    u64 prp1 = 0;
    u64 prp2 = 0;
    BuildPrp(ctrl, ctrl.io_buf_phys, static_cast<u32>(total_bytes), &prp1, &prp2);
    if (!SubmitAndWait(ctrl, ctrl.io, MakeRwEntry(ns, write, lba, count, prp1, prp2), nullptr, wait))
    {
        return -1;
    }

    if (!write)
    {
        memcpy(bytes, ctrl.io_buf_virt, user_bytes);
    }
    return 0;
}

// May this controller DMA straight from / to `buf`? Only if the whole range is
// physically contiguous direct-map memory, dword aligned (PRP1), inside the
// controller's IOMMU domain, and the function's PCI address is known, so bus
// mastering can be cut if a command hangs. The block layer's caller owns the
// buffer until the request returns, so the pages stay put meanwhile; anything
// that does not qualify goes through the staging buffer.
bool NvmeDirectPhys(Controller& ctrl, const void* buf, u64 bytes, mm::PhysAddr* out_phys)
{
    const uptr virt = reinterpret_cast<uptr>(buf);
    return ctrl.has_pci_addr && ctrl.dma != nullptr && (virt & 3u) == 0u && BlockBufferIsDmaDirect(buf, bytes) &&
           mm::TryVirtToPhys(virt, out_phys) && mm::DmaRangeIsMapped(*ctrl.dma, *out_phys, bytes);
}

// After a failed command: can the controller still move data for it? Not when
// the controller never faulted, or was re-initialised since (the command
// completed, was aborted and its CQE consumed, or ended with a confirmed
// reset), when CSTS.RDY reads 0 (reset done), or when the function is gone or
// no longer a bus master. `ctrl.faulted` alone proves nothing: another
// thread's QuiesceController sets it before the reset has taken effect.
// Registers and atomics only; any task context, no lock needed.
bool NvmeDmaSeenStopped(Controller& ctrl)
{
    if (!__atomic_load_n(&ctrl.faulted, __ATOMIC_ACQUIRE))
    {
        return true;
    }
    const u32 csts = (ctrl.mmio != nullptr) ? Reg32(ctrl, kRegCsts) : kMmioGone;
    if (csts != kMmioGone && (csts & kCstsReady) == 0u)
    {
        return true;
    }
    // The config read also flushes writes the function posted before it.
    const u32 cmd_status = pci::PciConfigRead32(ctrl.pci_addr, 0x04);
    return cmd_status == 0xFFFFFFFFu || (cmd_status & kPciCmdBusMaster) == 0u;
}

enum class NvmeDirectResult : u8
{
    Done,
    Failed,       // the caller's pages are its own again
    DmaMayFollow, // failed, not stopped yet; ctrl.held_buffers was raised
};

// One command straight from / to caller memory at `phys` (NvmeDirectPhys).
// Takes ctrl.staging_lock like the staged path: it guards the PRP list page.
NvmeDirectResult NvmeDoIoDirect(Controller& ctrl, const NvmeNamespaceDesc& ns, bool write, u64 lba, u32 count,
                                mm::PhysAddr phys)
{
    QueueSubmitScope staging_guard(ctrl.staging_lock);
    if (!__atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE) || ctrl.prp_list_virt == nullptr ||
        !NvmeReclaimOrphan(ctrl, ctrl.io, NvmeLockWait::Block))
    {
        return NvmeDirectResult::Failed;
    }
    u64 prp1 = 0;
    u64 prp2 = 0;
    BuildPrp(ctrl, phys, count * ns.sector_size, &prp1, &prp2);
    if (SubmitAndWait(ctrl, ctrl.io, MakeRwEntry(ns, write, lba, count, prp1, prp2)))
    {
        return NvmeDirectResult::Done;
    }
    if (NvmeDmaSeenStopped(ctrl))
    {
        return NvmeDirectResult::Failed;
    }
    // Reset not confirmed: cut bus mastering. Whatever turns it back on
    // (ReattachController, ResetAndEnable) first sees CSTS.RDY=0.
    const u32 cmd_status = pci::PciConfigRead32(ctrl.pci_addr, 0x04);
    if (cmd_status != 0xFFFFFFFFu)
    {
        const u16 cmd = static_cast<u16>((cmd_status & 0xFFFFu) & ~static_cast<u32>(kPciCmdBusMaster));
        pci::PciConfigWrite32(ctrl.pci_addr, 0x04, static_cast<u32>(cmd));
    }
    if (NvmeDmaSeenStopped(ctrl))
    {
        return NvmeDirectResult::Failed;
    }
    __atomic_fetch_add(&ctrl.held_buffers, 1u, __ATOMIC_SEQ_CST);
    return NvmeDirectResult::DmaMayFollow;
}

// Transfer `count` sectors in as many commands as the limits need: up to 1 MiB
// each straight from / to `user_buf` when the controller may reach it, else
// 64 KiB each through the staging buffer; never above MDTS. Stops at the first
// failed command; a failed write may have written the earlier ones. Never
// returns while the controller could still access `user_buf`. Task context.
i32 NvmeDoIo(Controller& ctrl, const NvmeNamespaceDesc& ns, bool write, u64 lba, u32 count, void* user_buf)
{
    // Held to the end, so suspend also waits for a buffer that is still owned.
    NvmeIoFlightScope flight;
    if (write && !NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return -1;
    }
    const u32 ss = ns.sector_size;
    if (count == 0u || user_buf == nullptr || ss == 0u || ns.nsid == 0u || lba >= ns.sector_count ||
        count > ns.sector_count - lba)
    {
        return -1;
    }
    auto* bytes = static_cast<u8*>(user_buf);
    mm::PhysAddr phys = 0;
    const bool direct = NvmeDirectPhys(ctrl, user_buf, static_cast<u64>(count) * ss, &phys);
    u32 per_cmd_bytes = direct ? kDirectMaxBytes : kIoBufBytes;
    if (ctrl.mdts_max_bytes != 0u && ctrl.mdts_max_bytes < per_cmd_bytes)
    {
        per_cmd_bytes = ctrl.mdts_max_bytes;
    }
    const u32 per_cmd_sectors = per_cmd_bytes / ss;
    if (per_cmd_sectors == 0u)
    {
        return -1;
    }
    for (u32 done = 0u; done < count;)
    {
        const u32 chunk = (count - done < per_cmd_sectors) ? (count - done) : per_cmd_sectors;
        const u64 offset = static_cast<u64>(done) * ss;
        if (!direct)
        {
            if (NvmeDoIoBounded(ctrl, ns, write, lba + done, chunk, bytes + offset, static_cast<u64>(chunk) * ss) != 0)
            {
                return -1;
            }
        }
        else
        {
            const NvmeDirectResult r = NvmeDoIoDirect(ctrl, ns, write, lba + done, chunk, phys + offset);
            if (r == NvmeDirectResult::DmaMayFollow)
            {
                // Returning would let the caller reuse memory the device can
                // still write to. Hold on to the buffer, without any lock, until
                // the reset completes, bus mastering reads back 0, or the
                // function is gone. The controller is already offline, so new
                // requests fail at once.
                core::LogWithValue(core::LogLevel::Error, "drivers/nvme",
                                   "controller will not stop DMA; holding the caller's buffer, lba", lba + done);
                while (!NvmeDmaSeenStopped(ctrl))
                {
                    duetos::sched::SchedSleepTicks(kDmaStopPollTicks);
                }
                __atomic_fetch_sub(&ctrl.held_buffers, 1u, __ATOMIC_SEQ_CST);
            }
            if (r != NvmeDirectResult::Done)
            {
                return -1;
            }
        }
        done += chunk;
    }
    return 0;
}

i32 NvmeBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    KDBG_2V(Storage, "drivers/nvme", "NvmeBlockRead", "lba", lba, "count", count);
    Controller* ctrl = nullptr;
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ctrl, &ns))
    {
        return -1;
    }
    return NvmeDoIo(*ctrl, ns, /*write=*/false, lba, count, buf);
}

i32 NvmeBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    KDBG_2V(Storage, "drivers/nvme", "NvmeBlockWrite", "lba", lba, "count", count);
    if (!NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return -1;
    }
    Controller* ctrl = nullptr;
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ctrl, &ns))
    {
        return -1;
    }
    return NvmeDoIo(*ctrl, ns, /*write=*/true, lba, count, const_cast<void*>(buf));
}

i32 NvmeBlockFlush(void* cookie)
{
    KDBG(Storage, "drivers/nvme", "NvmeBlockFlush");
    if (!NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return 0;
    }
    NvmeIoFlightScope flight;
    Controller* ctrl = nullptr;
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ctrl, &ns))
    {
        return -1;
    }
    if (!__atomic_load_n(&ctrl->online, __ATOMIC_SEQ_CST))
    {
        return -1;
    }

    SqEntry e{};
    e.cdw0 = kIoOpFlush;
    e.nsid = ns.nsid;
    if (!SubmitAndWait(*ctrl, ctrl->io, e))
    {
        return -1;
    }
    return 0;
}

bool SubmitDsmTrimInternal(Controller& ctrl, const NvmeNamespaceDesc& ns, const NvmeDsmRange* ranges, u32 range_count)
{
    const bool no_disk_write = NvmeNoDiskWriteEnabled();
    if (!NvmeWriteMutationAllowed(no_disk_write))
    {
        return false;
    }
    if (!__atomic_load_n(&ctrl.online, __ATOMIC_SEQ_CST))
    {
        return false;
    }
    if (!NvmeValidateDsmRanges(ranges, range_count, ns.sector_count))
    {
        return false;
    }

    const mm::PhysAddr range_phys = NvmeDmaAlloc(ctrl, 1u);
    if (range_phys == 0)
    {
        KLOG_ERROR("drivers/nvme", "DSM range page allocation failed");
        return false;
    }

    auto* range_buf = static_cast<u8*>(mm::PhysToVirt(range_phys));
    usize wire_bytes = 0u;
    NvmeDsmCommand dsm_cmd{};
    if (!NvmeFormatDsmRanges(ranges, range_count, ns.sector_count, no_disk_write, /*read_only=*/false, range_buf,
                             static_cast<usize>(mm::kPageSize), &wire_bytes) ||
        wire_bytes != static_cast<usize>(range_count) * static_cast<usize>(kNvmeDsmRangeWireBytes) ||
        !NvmeBuildDsmTrimCommand(ns.nsid, ns.sector_count, ranges, range_count, range_phys, no_disk_write,
                                 /*read_only=*/false, &dsm_cmd))
    {
        NvmeDmaFree(ctrl, range_phys, 1u);
        return false;
    }

    SqEntry e{};
    e.cdw0 = dsm_cmd.cdw0;
    e.nsid = dsm_cmd.nsid;
    e.prp1 = dsm_cmd.prp1;
    e.prp2 = dsm_cmd.prp2;
    e.cdw10 = dsm_cmd.cdw10;
    e.cdw11 = dsm_cmd.cdw11;

    const bool ok = SubmitAndWait(ctrl, ctrl.io, e);
    // A failed command has been reclaimed (completed, aborted or controller
    // quiesced) unless the quiesce could not be confirmed; then the controller
    // may still read the range list, so the page is leaked, never recycled.
    if (!ok && __atomic_load_n(&ctrl.dma_quiesce_failed, __ATOMIC_ACQUIRE))
    {
        KLOG_ERROR("drivers/nvme", "DSM range page leaked: controller DMA not quiesced");
        return false;
    }
    NvmeDmaFree(ctrl, range_phys, 1u);
    return ok;
}

i32 NvmeBlockDiscard(void* cookie, u64 lba, u32 count)
{
    KDBG_2V(Storage, "drivers/nvme", "NvmeBlockDiscard", "lba", lba, "count", count);
    if (!NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return -1;
    }
    NvmeIoFlightScope flight;
    if (count == 0u)
    {
        return -1;
    }
    Controller* ctrl = nullptr;
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ctrl, &ns))
    {
        return -1;
    }
    const NvmeDsmRange range{0u, count, lba};
    return SubmitDsmTrimInternal(*ctrl, ns, &range, 1u) ? 0 : -1;
}

constinit bool g_panic_last_ok = false;
constinit u64 g_panic_last_bytes = 0;

constinit const BlockOps kNvmeBlockOps = {
    &NvmeBlockRead,
    &NvmeBlockWrite,
    &NvmeBlockFlush,
    &NvmeBlockDiscard,
};

bool RegisterAsBlockDevice(Controller& ctrl)
{
    const mm::PhysAddr stage_phys = NvmeDmaAlloc(ctrl, kIoBufPages); // zeroed
    if (stage_phys == 0)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "contiguous staging buffer allocation failed");
        return false;
    }
    ctrl.io_buf_phys = stage_phys;
    ctrl.io_buf_virt = static_cast<u8*>(mm::PhysToVirt(stage_phys));

    const mm::PhysAddr list_phys = NvmeDmaAlloc(ctrl, 1u);
    if (list_phys == 0)
    {
        NvmeDmaFree(ctrl, stage_phys, kIoBufPages);
        ctrl.io_buf_phys = 0;
        ctrl.io_buf_virt = nullptr;
        core::Log(core::LogLevel::Error, "drivers/nvme", "PRP list page allocation failed");
        return false;
    }
    ctrl.prp_list_phys = list_phys;
    ctrl.prp_list_virt = static_cast<u64*>(mm::PhysToVirt(list_phys));

    u32 registered = 0u;
    for (u32 slot = 0u; slot < ctrl.ns_count && slot < kNvmeMaxNamespaces; ++slot)
    {
        BlockDesc desc{};
        desc.name = kNvmeNsNames[ctrl.index][slot];
        desc.ops = &kNvmeBlockOps;
        desc.cookie = &ctrl.ns_cookies[slot];
        desc.sector_size = ctrl.namespaces[slot].sector_size;
        desc.sector_count = ctrl.namespaces[slot].sector_count;
        const u32 h = BlockDeviceRegister(desc);
        if (h == kBlockHandleInvalid)
        {
            if (slot == 0u)
            {
                NvmeDmaFree(ctrl, stage_phys, kIoBufPages);
                NvmeDmaFree(ctrl, list_phys, 1u);
                ctrl.io_buf_phys = 0;
                ctrl.io_buf_virt = nullptr;
                ctrl.prp_list_phys = 0;
                ctrl.prp_list_virt = nullptr;
                return false;
            }
            core::LogWithValue(core::LogLevel::Warn, "drivers/nvme",
                               "block registry full; truncating additional NVMe namespaces at slot", slot);
            for (u32 rem = slot; rem < kNvmeMaxNamespaces; ++rem)
            {
                ctrl.namespaces[rem].active = false;
                ctrl.ns_block_handles[rem] = kBlockHandleInvalid;
            }
            break;
        }
        ctrl.ns_block_handles[slot] = h;
        ++registered;
    }
    ctrl.ns_count = registered;
    ctrl.block_handle = ctrl.ns_block_handles[0];
    return registered > 0u;
}

void FreeControllerDmaResources(Controller& ctrl)
{
    // A controller whose quiesce could not be confirmed may still DMA into
    // these pages: forget them (leak) instead of returning them to the allocator.
    if (__atomic_load_n(&ctrl.dma_quiesce_failed, __ATOMIC_ACQUIRE))
    {
        KLOG_ERROR("drivers/nvme", "controller DMA not quiesced: queue/staging pages leaked");
    }
    else
    {
        // Each free unregisters the run from the DMA domain first.
        NvmeDmaFree(ctrl, ctrl.admin.sq_phys, 1u);
        NvmeDmaFree(ctrl, ctrl.admin.cq_phys, 1u);
        NvmeDmaFree(ctrl, ctrl.io.sq_phys, 1u);
        NvmeDmaFree(ctrl, ctrl.io.cq_phys, 1u);
        if (ctrl.io_buf_virt != nullptr)
        {
            NvmeDmaFree(ctrl, mm::VirtToPhys(ctrl.io_buf_virt), kIoBufPages);
        }
        NvmeDmaFree(ctrl, ctrl.prp_list_phys, 1u);
    }

    auto reset_queue_fields = [](Queue& q)
    {
        q.sq = nullptr;
        q.cq = nullptr;
        q.sq_phys = 0;
        q.cq_phys = 0;
        q.entries = 0;
        q.sq_tail = 0;
        q.cq_head = 0;
        q.expected_phase = 0;
        q.id = 0;
        q.orphan = false;
        q.orphan_cid = 0;
    };
    reset_queue_fields(ctrl.admin);
    reset_queue_fields(ctrl.io);
    ctrl.io_buf_phys = 0;
    ctrl.io_buf_virt = nullptr;
    ctrl.prp_list_phys = 0;
    ctrl.prp_list_virt = nullptr;
}

// Stop the controller mastering host memory so FreeControllerDmaResources may
// return its pages: CC.EN 1->0 and wait for CSTS.RDY=0 (NVMe base spec 2.0
// sec 3.7.2: the reset aborts every outstanding command and deletes the I/O
// queues), mask MSI-X, return the pool vector (IrqFreeVector clears the
// handler and drains a CPU still inside it, so no handler reads io.cq after
// it is freed), then clear PCI Command.BME. If neither RDY=0 nor the BME
// write is confirmed, dma_quiesce_failed is set and the pages are leaked
// instead of freed. Used by TeardownController and AbortBringUp; the caller
// owns the controller exclusively (lifecycle lock held, or `online` never
// published) and holds no lock the IRQ handler takes (cq_irq_lock).
void StopControllerDma(Controller& ctrl)
{
    bool disabled = false;
    if (ctrl.mmio == nullptr)
    {
        disabled = true; // BAR0 never mapped: no queue was ever handed to it
    }
    else if (Reg32(ctrl, kRegCsts) == kMmioGone)
    {
        disabled = true; // the function no longer decodes MMIO
    }
    else
    {
        const u32 cc = Reg32(ctrl, kRegCc);
        if ((cc & kCcEnable) != 0u)
        {
            Reg32(ctrl, kRegCc) = cc & ~kCcEnable;
        }
        disabled = WaitControllerNotReady(ctrl);
    }

    bool bus_master_off = false;
    if (ctrl.has_pci_addr)
    {
        if (ctrl.irq_vector != 0u)
        {
            pci::PciMsixFunctionMask(ctrl.pci_addr);
        }
        const u32 cmd_status = pci::PciConfigRead32(ctrl.pci_addr, 0x04);
        if (cmd_status != 0xFFFFFFFFu)
        {
            const u16 cmd = static_cast<u16>(cmd_status & 0xFFFFu);
            if ((cmd & kPciCmdBusMaster) != 0u)
            {
                pci::PciConfigWrite32(ctrl.pci_addr, 0x04, static_cast<u32>(static_cast<u16>(cmd & ~kPciCmdBusMaster)));
            }
            const u32 rb = pci::PciConfigRead32(ctrl.pci_addr, 0x04);
            bus_master_off = (rb != 0xFFFFFFFFu) && ((rb & kPciCmdBusMaster) == 0u);
        }
    }
    if (ctrl.irq_vector != 0u)
    {
        arch::IrqFreeVector(ctrl.irq_vector);
        ctrl.irq_vector = 0u;
        ctrl.msix_route = {};
    }
    if (!disabled && !bus_master_off)
    {
        __atomic_store_n(&ctrl.dma_quiesce_failed, true, __ATOMIC_RELEASE);
        KLOG_ERROR("drivers/nvme", "controller did not stop DMA (RDY stuck, BME unwritable); its pages are leaked");
    }
}

// Undo a bring-up that failed after BringUpControllerBound enabled bus
// mastering. The controller may be enabled (CC.EN=1) with the admin / I/O
// queues and the IDENTIFY / staging pages programmed into it, so it is
// stopped before any page goes back to the allocator (C-U2): freeing first
// let a still-enabled controller DMA completions into recycled frames.
void AbortBringUp(Controller& ctrl)
{
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        if (ctrl.ns_block_handles[i] != kBlockHandleInvalid)
        {
            (void)BlockDeviceUnregister(ctrl.ns_block_handles[i]);
            ctrl.ns_block_handles[i] = kBlockHandleInvalid;
        }
    }
    ctrl.block_handle = kBlockHandleInvalid;
    StopControllerDma(ctrl);
    FreeControllerDmaResources(ctrl);
}

// Bring-up body; runs with ctrl.dma attached (BringUpController below).
bool BringUpControllerBound(const pci::Device& dev, u32 ctrl_idx)
{
    if (ctrl_idx >= kMaxNvmeControllers)
    {
        return false;
    }
    Controller& ctrl = g_ctrls[ctrl_idx];
    CachedNvmeCtrl& cached = g_cached_ctrls[ctrl_idx];
    // Reset non-lock fields so a prior failed probe on this slot leaves no stale state.
    ctrl.index = ctrl_idx;
    ctrl.mmio = nullptr;
    ctrl.cap = 0;
    ctrl.version = 0;
    ctrl.doorbell_stride_bytes = 0;
    ctrl.max_queue_entries = 0;
    ctrl.cap_to_ms = 0;
    ctrl.admin_queue_entries = 0;
    ctrl.io_queue_entries = 0;
    ctrl.mps_min = 0;
    ctrl.mps_max = 0;
    ctrl.mdts_max_bytes = 0;
    ctrl.ns_sector_count = 0;
    ctrl.ns_sector_size = 0;
    ctrl.ns_count = 0u;
    __atomic_store_n(&ctrl.faulted, false, __ATOMIC_RELEASE);
    __atomic_store_n(&ctrl.dma_quiesce_failed, false, __ATOMIC_RELEASE);
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        ctrl.namespaces[i] = NvmeNamespaceDesc{};
        ctrl.ns_cookies[i] = NvmeNsCookie{ctrl_idx, i, 0u};
        ctrl.ns_block_handles[i] = kBlockHandleInvalid;
        ctrl.prev_ns_block_handles[i] = kBlockHandleInvalid;
    }
    ctrl.block_handle = kBlockHandleInvalid;
    ctrl.online = false;
    ctrl.has_pci_addr = false;
    ctrl.irq_vector = 0u;
    ctrl.msix_route = {};
    ctrl.cq_irq_seq = 0u;
    ctrl.io_cq_ready_hint = false;
    ctrl.suspended = false;
    ctrl.suspended_online = false;
    ctrl.detached = false;
    ctrl.pending_detach = false;
    ctrl.id_caps = NvmeControllerCaps{};
    ctrl.cmb = NvmeCmbInfo{};
    ctrl.quirks = NvmeQuirkMatch{};
    ctrl.last_smart = NvmeSmartLog{};
    ctrl.id_caps_valid = false;

    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "controller found", "ctrl", ctrl_idx, "pci_bus",
                         dev.addr.bus);

    EnablePciDecode(dev.addr);
    ctrl.pci_addr = dev.addr;
    ctrl.has_pci_addr = true;
    ctrl.pci_vendor_id = dev.vendor_id;
    ctrl.pci_device_id = dev.device_id;

    const pci::Bar bar0 = pci::PciReadBar(dev.addr, 0);
    if (bar0.size == 0 || bar0.is_io || !NvmeBar0InitialSizeValid(bar0.size))
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "BAR0 missing, I/O, or undersized; bytes", bar0.size);
        AbortBringUp(ctrl);
        return false;
    }
    ctrl.bar0_is_64bit = bar0.is_64bit;
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "BAR0 decoded", "phys", bar0.address, "is_64bit",
                         bar0.is_64bit ? 1u : 0u);

    volatile u8* mmio = nullptr;
    if (cached.mmio != nullptr && cached.pci_addr.bus == dev.addr.bus && cached.pci_addr.device == dev.addr.device &&
        cached.pci_addr.function == dev.addr.function && cached.bar0_phys == bar0.address &&
        cached.bar0_size == bar0.size)
    {
        mmio = cached.mmio;
    }
    else
    {
        // Shared arena window: a re-bind whose cached slot no longer matches
        // (controller order changed by a rescan) costs no new arena.
        void* mapped = mm::MapMmioShared(bar0.address, bar0.size);
        if (mapped == nullptr)
        {
            core::DebugPanicOrWarn("drivers/nvme", "MapMmio failed for BAR0");
            AbortBringUp(ctrl);
            return false;
        }
        mmio = static_cast<volatile u8*>(mapped);
        cached.pci_addr = dev.addr;
        cached.bar0_phys = bar0.address;
        cached.bar0_size = bar0.size;
        cached.bar0_is_64bit = bar0.is_64bit;
        cached.mmio = mmio;
    }
    ctrl.mmio = mmio;

    ctrl.cap = Reg64(ctrl, kRegCap);
    ctrl.version = Reg32(ctrl, kRegVs);
    if (ctrl.cap == ~0ULL || ctrl.version == kMmioGone)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "BAR0 reads all-ones (CAP/VS absent)");
        AbortBringUp(ctrl);
        return false;
    }
    ctrl.max_queue_entries = static_cast<u32>((ctrl.cap & 0xFFFFu) + 1u);
    const u32 dstrd = static_cast<u32>((ctrl.cap >> 32u) & 0xFu);
    if (!NvmeBar0DoorbellSizeValid(bar0.size, dstrd, /*max_qid=*/1u))
    {
        core::LogWith2Values(core::LogLevel::Error, "drivers/nvme", "BAR0 too small for CAP.DSTRD doorbells",
                             "bar0_size", bar0.size, "dstrd", dstrd);
        AbortBringUp(ctrl);
        return false;
    }
    ctrl.doorbell_stride_bytes = 4U << dstrd;
    ctrl.cap_to_ms = ((ctrl.cap >> 24u) & 0xFFu) * 500u;
    ctrl.mps_min = static_cast<u32>((ctrl.cap >> 48u) & 0xFu);
    ctrl.mps_max = static_cast<u32>((ctrl.cap >> 52u) & 0xFu);
    ctrl.next_cid = 1u;

    // Decode CMB (Controller Memory Buffer) on NVMe 1.2+ controllers when BAR0 covers 0x38..0x3F.
    ctrl.cmb = NvmeCmbInfo{};
    if (ctrl.version >= 0x00010200u && bar0.size >= 0x40u)
    {
        const u32 cmbloc = Reg32(ctrl, kRegCmbloc);
        const u32 cmbsz = Reg32(ctrl, kRegCmbsz);
        if (NvmeDecodeCmb(cmbloc, cmbsz, &ctrl.cmb))
        {
            core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "CMB detected", "bar", ctrl.cmb.bar_index,
                                 "size_bytes", ctrl.cmb.size_bytes);
        }
    }

    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "version", ctrl.version);
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "capabilities", "max_queue_entries",
                         ctrl.max_queue_entries, "doorbell_stride", ctrl.doorbell_stride_bytes);
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "page-size support", "mps_min", ctrl.mps_min, "mps_max",
                         ctrl.mps_max);
    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "timeout (ms)", ctrl.cap_to_ms);

    if (ctrl.mps_min > kHostMpsEncoding || ctrl.mps_max < kHostMpsEncoding)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "controller cannot operate at 4 KiB host page size");
        AbortBringUp(ctrl);
        return false;
    }

    ctrl.admin_queue_entries = kAdminQueueEntriesCap;
    if (ctrl.admin_queue_entries > ctrl.max_queue_entries)
    {
        ctrl.admin_queue_entries = ctrl.max_queue_entries;
    }
    ctrl.io_queue_entries = kIoQueueEntriesCap;
    if (ctrl.io_queue_entries > ctrl.max_queue_entries)
    {
        ctrl.io_queue_entries = ctrl.max_queue_entries;
    }

    if (!ResetAndEnable(ctrl))
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "reset / enable sequence failed");
        AbortBringUp(ctrl);
        return false;
    }

    if (!IdentifyController(ctrl))
    {
        AbortBringUp(ctrl);
        return false;
    }

    // Apply APST disable / power-management latency tolerance + Number of Queues (FID 0x07).
    ConfigurePowerAndQueues(ctrl);

    // Best-effort read-only SMART / Health Information Log snapshot (LID 0x02).
    NvmeSmartLog smart{};
    if (ReadSmartLogInternal(ctrl, &smart))
    {
        core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "SMART health", "temp_k", smart.temperature_kelvin,
                             "avail_spare_pct", smart.available_spare);
        if (NvmeSmartIsCritical(smart))
        {
            core::LogWith2Values(core::LogLevel::Warn, "drivers/nvme", "SMART critical warning", "crit_warn",
                                 smart.critical_warning, "media_errors", smart.media_errors_lo);
        }
    }

    if (!EnumerateNamespaces(ctrl))
    {
        AbortBringUp(ctrl);
        return false;
    }
    if (ctrl.ns_sector_count == 0u || ctrl.ns_sector_size == 0u)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "namespace reports zero geometry");
        AbortBringUp(ctrl);
        return false;
    }

    // MSI-X bind BEFORE CreateIoQueues so IEN=1 is armed from the outset.
    {
        auto r = pci::PciMsixBindSimple(dev.addr, /*entry_index=*/0, kNvmeIrqHandlers[ctrl_idx], &ctrl.msix_route);
        if (r.has_value())
        {
            ctrl.irq_vector = r.value();
            core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "MSI-X bound vector", ctrl.irq_vector);
        }
        else
        {
            ctrl.irq_vector = 0u;
            core::Log(core::LogLevel::Info, "drivers/nvme", "MSI-X unavailable — polling I/O completion");
        }
    }

    if (!CreateIoQueues(ctrl))
    {
        AbortBringUp(ctrl);
        return false;
    }

    if (!RegisterAsBlockDevice(ctrl))
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "block-layer registration failed");
        AbortBringUp(ctrl);
        return false;
    }

    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
        ctrl.prev_ns_block_handles[i] = ctrl.ns_block_handles[i];
    ctrl.detached = false;
    __atomic_store_n(&ctrl.pending_detach, false, __ATOMIC_RELEASE);
    __atomic_store_n(&ctrl.online, true, __ATOMIC_RELEASE);
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "online", "ctrl", ctrl_idx, "namespaces", ctrl.ns_count);
    return true;
}

// DP-20 bind: attach the DMA identity before BringUpControllerBound enables bus
// mastering, refuse to bind when the attach fails, and detach on every failed
// bring-up (whatever buffers are still registered are unmapped and the domain
// is destroyed fail-closed, so a half-initialised controller reaches nothing).
bool BringUpController(const pci::Device& dev, u32 ctrl_idx)
{
    if (ctrl_idx >= kMaxNvmeControllers)
    {
        return false;
    }
    Controller& ctrl = g_ctrls[ctrl_idx];
    if (!NvmeDmaAttach(ctrl, dev.addr))
    {
        return false;
    }
    if (BringUpControllerBound(dev, ctrl_idx))
    {
        return true;
    }
    NvmeDmaDetach(ctrl);
    return false;
}

u64 PanicWriteChunked(u64 base_lba, const u8* bytes, u64 len)
{
    PanicWriteScope panic_scope;
    g_panic_last_ok = false;
    g_panic_last_bytes = 0;
    __atomic_store_n(&g_panic_write_lock_busy, false, __ATOMIC_RELEASE);
    if (!NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return 0;
    }
    Controller& ctrl = g_ctrls[0];
    if (!ctrl.online || ctrl.ns_count == 0u || !ctrl.namespaces[0].active || bytes == nullptr || len == 0)
    {
        return 0;
    }
    const u32 ss = ctrl.ns_sector_size;
    if (ss == 0u)
    {
        return 0;
    }
    u32 per_cmd_bytes = kIoBufBytes;
    if (ctrl.mdts_max_bytes != 0u && ctrl.mdts_max_bytes < per_cmd_bytes)
    {
        per_cmd_bytes = ctrl.mdts_max_bytes;
    }
    const u32 per_cmd_max_sectors = per_cmd_bytes / ss;
    if (per_cmd_max_sectors == 0u)
    {
        return 0;
    }

    u64 written = 0;
    u64 cur_lba = base_lba;
    const u64 reserved_first = NvmeDumpReservedLba();
    if (reserved_first == 0)
    {
        return 0;
    }
    u64 reserved_count = kNvmeDumpReservedSectors;
    {
        u64 gpt_first = 0;
        u64 gpt_count = 0;
        if (fs::gpt::GptFindCrashDumpRegion(ctrl.block_handle, &gpt_first, &gpt_count) && gpt_first == reserved_first)
        {
            reserved_count = gpt_count;
        }
    }
    const u64 reserved_last = reserved_first + reserved_count;
    if (cur_lba < reserved_first || cur_lba >= reserved_last)
    {
        return 0;
    }

    // Whole sectors per command, so the zero-filled tail of a short final
    // chunk always fits in the staging buffer.
    const u32 max_chunk_bytes = per_cmd_max_sectors * ss;
    while (written < len)
    {
        const u64 chunk_bytes_raw = len - written;
        const u32 chunk_bytes = chunk_bytes_raw > max_chunk_bytes ? max_chunk_bytes : static_cast<u32>(chunk_bytes_raw);
        const u32 sectors = (chunk_bytes + ss - 1u) / ss;
        if (sectors == 0u)
        {
            break;
        }
        if (cur_lba + sectors > reserved_last)
        {
            break;
        }
        // Copies exactly chunk_bytes from the payload into the staging buffer
        // and zero-fills the rest of the last sector: nothing past `len` is
        // read or written to the media. TryOnly: outside a real panic (ring-3
        // crash dump in trap context, IF=0) a held staging/queue lock skips
        // the persist instead of sleeping; in a real panic the locks are
        // bypassed anyway.
        const i32 rc = NvmeDoIoBounded(ctrl, ctrl.namespaces[0], /*write=*/true, cur_lba, sectors,
                                       const_cast<u8*>(bytes + written), chunk_bytes, NvmeLockWait::TryOnly);
        if (rc != 0)
        {
            if (__atomic_load_n(&g_panic_write_lock_busy, __ATOMIC_ACQUIRE))
            {
                core::LogWithValue(core::LogLevel::Warn, "drivers/nvme", "dump persist skipped: device busy; bytes",
                                   written);
            }
            g_panic_last_bytes = written;
            return written;
        }
        written += chunk_bytes;
        cur_lba += sectors;
    }

    g_panic_last_ok = (written == len);
    g_panic_last_bytes = written;
    return written;
}

bool HandleDetachController(Controller& ctrl)
{
    QueueSubmitScope lifecycle_guard(ctrl.lifecycle_lock);
    NvmeLifecycleBusyScope busy_scope;
    // A suspended controller is offline by design and ResumeController is (or
    // is about to be) re-creating its queues; detaching it now would unregister
    // handles the resume then brings back (DP-10). Nothing is consumed here:
    // pending_detach is left as it was (the NvmeHotplugPoll trigger is a local
    // and sets none), and the first poll after the resume recomputes the real
    // state.
    if (__atomic_load_n(&ctrl.suspended, __ATOMIC_SEQ_CST))
    {
        return false;
    }

    const bool was_online = __atomic_exchange_n(&ctrl.online, false, __ATOMIC_SEQ_CST);
    const bool was_pending = __atomic_exchange_n(&ctrl.pending_detach, false, __ATOMIC_SEQ_CST);

    QueueSubmitScope staging_guard(ctrl.staging_lock);
    QueueSubmitScope io_guard(ctrl.io.lock);
    QueueSubmitScope admin_guard(ctrl.admin.lock);

    bool any_handle = false;
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        if (ctrl.ns_block_handles[i] != kBlockHandleInvalid)
        {
            any_handle = true;
            break;
        }
    }
    if (!was_online && !was_pending && !any_handle && ctrl.detached)
    {
        return false;
    }

    if (ctrl.mmio != nullptr && Reg32(ctrl, kRegCsts) != kMmioGone)
    {
        const u32 cc = Reg32(ctrl, kRegCc);
        if ((cc & kCcEnable) != 0u)
        {
            Reg32(ctrl, kRegCc) = cc & ~kCcEnable;
            (void)WaitReady(ctrl, 0u);
        }
    }
    if (ctrl.has_pci_addr && ctrl.irq_vector != 0u)
    {
        pci::PciMsixFunctionMask(ctrl.pci_addr);
    }

    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        if (ctrl.ns_block_handles[i] != kBlockHandleInvalid)
        {
            ctrl.prev_ns_block_handles[i] = ctrl.ns_block_handles[i];
            (void)BlockDeviceUnregister(ctrl.ns_block_handles[i]);
            ctrl.ns_block_handles[i] = kBlockHandleInvalid;
        }
        ctrl.namespaces[i].active = false;
    }
    ctrl.ns_count = 0u;
    ctrl.ns_sector_count = 0u;
    ctrl.ns_sector_size = 0u;
    ctrl.block_handle = kBlockHandleInvalid;
    ctrl.detached = true;

    KLOG_WARN_V("drivers/nvme", "controller detached — queues quiesced and namespace handles unregistered", ctrl.index);
    return true;
}

bool ReattachController(Controller& ctrl)
{
    QueueSubmitScope lifecycle_guard(ctrl.lifecycle_lock);
    NvmeLifecycleBusyScope busy_scope;
    if (__atomic_load_n(&ctrl.suspended, __ATOMIC_SEQ_CST))
    {
        return false;
    }
    if (__atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE))
    {
        return true;
    }

    const CachedNvmeCtrl& cached = g_cached_ctrls[ctrl.index];
    if (ctrl.mmio == nullptr && cached.mmio != nullptr)
    {
        ctrl.mmio = cached.mmio;
    }
    if (!ctrl.has_pci_addr || ctrl.mmio == nullptr)
    {
        return false;
    }

    {
        QueueSubmitScope staging_guard(ctrl.staging_lock);
        QueueSubmitScope io_guard(ctrl.io.lock);
        QueueSubmitScope admin_guard(ctrl.admin.lock);

        RestoreCachedBar0(ctrl, cached);
        EnablePciDecode(ctrl.pci_addr);

        const u32 csts_pre = Reg32(ctrl, kRegCsts);
        if (csts_pre == kMmioGone)
        {
            return false;
        }

        ctrl.cap = Reg64(ctrl, kRegCap);
        ctrl.max_queue_entries = static_cast<u32>((ctrl.cap & 0xFFFFu) + 1u);
        const u32 dstrd = static_cast<u32>((ctrl.cap >> 32u) & 0xFu);
        ctrl.doorbell_stride_bytes = 4u << dstrd;
        ctrl.cap_to_ms = ((ctrl.cap >> 24u) & 0xFFu) * 500u;
        ctrl.mps_min = static_cast<u32>((ctrl.cap >> 48u) & 0xFu);
        ctrl.mps_max = static_cast<u32>((ctrl.cap >> 52u) & 0xFu);
        if (ctrl.mps_min > kHostMpsEncoding || ctrl.mps_max < kHostMpsEncoding)
        {
            return false;
        }

        ctrl.admin_queue_entries =
            (kAdminQueueEntriesCap < ctrl.max_queue_entries) ? kAdminQueueEntriesCap : ctrl.max_queue_entries;
        ctrl.io_queue_entries =
            (kIoQueueEntriesCap < ctrl.max_queue_entries) ? kIoQueueEntriesCap : ctrl.max_queue_entries;
        if (ctrl.admin_queue_entries < 2u || ctrl.io_queue_entries < 2u)
        {
            return false;
        }

        const u32 cc_pre = Reg32(ctrl, kRegCc);
        if ((cc_pre & kCcEnable) != 0u)
        {
            Reg32(ctrl, kRegCc) = cc_pre & ~kCcEnable;
            if (!WaitReady(ctrl, 0u))
            {
                return false;
            }
        }
        // A controller quiesced after a command fault already has CC.EN=0 but
        // may still report RDY=1; the queues below are only zeroed and reused
        // once it has confirmed the reset (CSTS.RDY=0). That also ends the
        // fault: commands are admitted again for the re-initialisation.
        if ((Reg32(ctrl, kRegCsts) & kCstsReady) != 0u && !WaitControllerNotReady(ctrl))
        {
            return false;
        }
        EnablePciBusMaster(ctrl.pci_addr);
        __atomic_store_n(&ctrl.dma_quiesce_failed, false, __ATOMIC_RELEASE);
        __atomic_store_n(&ctrl.faulted, false, __ATOMIC_RELEASE);

        if (ctrl.admin.sq_phys == 0 || ctrl.admin.cq_phys == 0)
        {
            if (!QueueInit(ctrl, ctrl.admin, ctrl.admin_queue_entries, 0u))
                return false;
        }
        else
        {
            ZeroFrame(ctrl.admin.sq_phys);
            ZeroFrame(ctrl.admin.cq_phys);
            ctrl.admin.entries = ctrl.admin_queue_entries;
            ctrl.admin.sq_tail = 0u;
            ctrl.admin.cq_head = 0u;
            ctrl.admin.expected_phase = 1u;
            ctrl.admin.id = 0u;
        }

        if (ctrl.io.sq_phys == 0 || ctrl.io.cq_phys == 0)
        {
            if (!QueueInit(ctrl, ctrl.io, ctrl.io_queue_entries, 1u))
                return false;
        }
        else
        {
            ZeroFrame(ctrl.io.sq_phys);
            ZeroFrame(ctrl.io.cq_phys);
            ctrl.io.entries = ctrl.io_queue_entries;
            ctrl.io.sq_tail = 0u;
            ctrl.io.cq_head = 0u;
            ctrl.io.expected_phase = 1u;
            ctrl.io.id = 1u;
            ctrl.io.orphan = false;
        }

        const u32 aqs0 = (ctrl.admin_queue_entries - 1u) & 0xFFFu;
        Reg32(ctrl, kRegAqa) = aqs0 | (aqs0 << 16u);
        Reg64(ctrl, kRegAsq) = ctrl.admin.sq_phys;
        Reg64(ctrl, kRegAcq) = ctrl.admin.cq_phys;

        u32 cc = 0u;
        cc |= (kHostMpsEncoding & 0xFu) << 7u;
        cc |= (6u << 16u);
        cc |= (4u << 20u);
        cc |= kCcEnable;
        Reg32(ctrl, kRegCc) = cc;
        if (!WaitReady(ctrl, kCstsReady))
        {
            return false;
        }

        if (ctrl.irq_vector != 0u && ctrl.msix_route.table_base != nullptr)
        {
            // xAPIC-format MSI-X carries an 8-bit destination; LapicCurrentId()
            // is x2APIC-aware and an ID above 0xFF leaves MSI-X masked: WaitForCqe
            // then finds each completion when its 1-tick block times out (and
            // counts it in cq_backstop_hits), while ctrl.irq_vector keeps IDT
            // vector ownership for TeardownController.
            u8 bsp_id = 0;
            if (arch::ApicIdToDestination8(arch::LapicCurrentId(), &bsp_id))
            {
                pci::PciMsixSetEntry(ctrl.msix_route.table_base, ctrl.msix_route.table_size,
                                     ctrl.msix_route.entry_index, bsp_id, ctrl.irq_vector);
                pci::PciMsixUnmaskEntry(ctrl.msix_route.table_base, ctrl.msix_route.table_size,
                                        ctrl.msix_route.entry_index);
                pci::PciMsixEnable(ctrl.pci_addr);
                pci::PciMsixFunctionUnmask(ctrl.pci_addr);
            }
            else
            {
                KLOG_WARN_V("drivers/nvme", "BSP APIC ID does not fit an MSI-X destination; MSI-X left masked",
                            arch::LapicCurrentId());
            }
        }
    }

    if (!IdentifyController(ctrl))
    {
        return false;
    }
    // Sync I/O queue entry count in case IdentifyController matched a quirk cap.
    ctrl.io.entries = ctrl.io_queue_entries;
    ConfigurePowerAndQueues(ctrl);
    if (!EnumerateNamespaces(ctrl))
    {
        return false;
    }

    const u32 qs0 = (ctrl.io_queue_entries - 1u) & 0xFFFFu;
    SqEntry cq_cmd{};
    cq_cmd.cdw0 = kAdminOpCreateCq;
    cq_cmd.prp1 = ctrl.io.cq_phys;
    cq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    cq_cmd.cdw11 = 0x1u | ((ctrl.irq_vector != 0u) ? (1u << 1u) : 0u);
    if (!SubmitAndWait(ctrl, ctrl.admin, cq_cmd))
    {
        return false;
    }

    SqEntry sq_cmd{};
    sq_cmd.cdw0 = kAdminOpCreateSq;
    sq_cmd.prp1 = ctrl.io.sq_phys;
    sq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    sq_cmd.cdw11 = 0x1u | (1u << 16u);
    if (!SubmitAndWait(ctrl, ctrl.admin, sq_cmd))
    {
        return false;
    }

    if (ctrl.io_buf_virt == nullptr || ctrl.io_buf_phys == 0)
    {
        const mm::PhysAddr stage_phys = NvmeDmaAlloc(ctrl, kIoBufPages); // zeroed
        if (stage_phys == 0)
            return false;
        ctrl.io_buf_phys = stage_phys;
        ctrl.io_buf_virt = static_cast<u8*>(mm::PhysToVirt(ctrl.io_buf_phys));
    }
    if (ctrl.prp_list_virt == nullptr || ctrl.prp_list_phys == 0)
    {
        const mm::PhysAddr list_phys = NvmeDmaAlloc(ctrl, 1u);
        if (list_phys == 0)
            return false;
        ctrl.prp_list_phys = list_phys;
        ctrl.prp_list_virt = static_cast<u64*>(mm::PhysToVirt(list_phys));
    }

    u32 registered = 0u;
    for (u32 slot = 0u; slot < ctrl.ns_count && slot < kNvmeMaxNamespaces; ++slot)
    {
        BlockDesc desc{};
        desc.name = kNvmeNsNames[ctrl.index][slot];
        desc.ops = &kNvmeBlockOps;
        desc.cookie = &ctrl.ns_cookies[slot];
        desc.sector_size = ctrl.namespaces[slot].sector_size;
        desc.sector_count = ctrl.namespaces[slot].sector_count;
        const u32 h = BlockDeviceReattach(ctrl.prev_ns_block_handles[slot], desc);
        if (h == kBlockHandleInvalid)
        {
            if (slot == 0u)
                return false;
            for (u32 rem = slot; rem < kNvmeMaxNamespaces; ++rem)
            {
                ctrl.namespaces[rem].active = false;
                ctrl.ns_block_handles[rem] = kBlockHandleInvalid;
            }
            break;
        }
        ctrl.ns_block_handles[slot] = h;
        ctrl.prev_ns_block_handles[slot] = h;
        ++registered;
    }
    if (registered == 0u)
    {
        return false;
    }

    ctrl.ns_count = registered;
    ctrl.block_handle = ctrl.ns_block_handles[0];
    ctrl.detached = false;
    __atomic_store_n(&ctrl.pending_detach, false, __ATOMIC_RELEASE);
    __atomic_store_n(&ctrl.online, true, __ATOMIC_RELEASE);
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "re-attached online", "ctrl", ctrl.index, "namespaces",
                         ctrl.ns_count);
    return true;
}

// NvmeTeardown has checked that no request holds on to its buffer.
void TeardownController(Controller& ctrl)
{
    QueueSubmitScope lifecycle_guard(ctrl.lifecycle_lock);
    NvmeLifecycleBusyScope busy_scope;

    __atomic_store_n(&ctrl.online, false, __ATOMIC_RELEASE);
    __atomic_store_n(&ctrl.pending_detach, false, __ATOMIC_RELEASE);

    QueueSubmitScope staging_guard(ctrl.staging_lock);
    QueueSubmitScope io_guard(ctrl.io.lock);
    QueueSubmitScope admin_guard(ctrl.admin.lock);

    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        if (ctrl.ns_block_handles[i] != kBlockHandleInvalid)
        {
            (void)BlockDeviceUnregister(ctrl.ns_block_handles[i]);
            ctrl.ns_block_handles[i] = kBlockHandleInvalid;
        }
        ctrl.prev_ns_block_handles[i] = kBlockHandleInvalid;
    }

    StopControllerDma(ctrl);
    FreeControllerDmaResources(ctrl);
    NvmeDmaDetach(ctrl);

    ctrl.mmio = nullptr;
    ctrl.cap = 0;
    ctrl.version = 0;
    ctrl.doorbell_stride_bytes = 0;
    ctrl.max_queue_entries = 0;
    ctrl.cap_to_ms = 0;
    ctrl.admin_queue_entries = 0;
    ctrl.io_queue_entries = 0;
    ctrl.mps_min = 0;
    ctrl.mps_max = 0;
    ctrl.mdts_max_bytes = 0;
    ctrl.ns_sector_count = 0;
    ctrl.ns_sector_size = 0;
    ctrl.ns_count = 0u;
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        ctrl.namespaces[i] = NvmeNamespaceDesc{};
        ctrl.ns_cookies[i] = NvmeNsCookie{ctrl.index, i, 0u};
        ctrl.ns_block_handles[i] = kBlockHandleInvalid;
    }
    ctrl.next_cid = 0;
    ctrl.block_handle = kBlockHandleInvalid;
    ctrl.online = false;
    ctrl.has_pci_addr = false;
    ctrl.pci_addr = {};
    ctrl.pci_vendor_id = 0;
    ctrl.pci_device_id = 0;
    ctrl.bar0_is_64bit = false;
    ctrl.irq_vector = 0;
    ctrl.msix_route = {};
    ctrl.cq_wait = {};
    ctrl.cq_irq_seq = 0;
    ctrl.io_cq_ready_hint = false;
    __atomic_store_n(&ctrl.suspended, false, __ATOMIC_RELEASE);
    ctrl.suspended_online = false;
    ctrl.detached = false;
    __atomic_store_n(&ctrl.pending_detach, false, __ATOMIC_RELEASE);
    ctrl.id_caps = NvmeControllerCaps{};
    ctrl.cmb = NvmeCmbInfo{};
    ctrl.quirks = NvmeQuirkMatch{};
    ctrl.last_smart = NvmeSmartLog{};
    ctrl.id_caps_valid = false;
}

void ResumeController(Controller& ctrl)
{
    // Suspend and resume are one serial flow (BSP-pinned PowerSuspendToRam),
    // so a plain load is the claim; `suspended` stays set until the scope
    // below clears it, so health/hotplug polls and detach skip this
    // controller for the whole resume.
    // GAP: nothing enforces a single caller. NvmeSuspendResume is the only one
    // today; a second caller needs the atomic exchange claim back.
    if (!__atomic_load_n(&ctrl.suspended, __ATOMIC_ACQUIRE))
    {
        return;
    }
    ResumeSuspendedScope suspended_scope(ctrl);
    if (!ctrl.suspended_online)
    {
        return;
    }
    ctrl.suspended_online = false;

    if (!ctrl.has_pci_addr || ctrl.mmio == nullptr || ctrl.admin.sq_phys == 0 || ctrl.admin.cq_phys == 0 ||
        ctrl.io.sq_phys == 0 || ctrl.io.cq_phys == 0)
    {
        return;
    }

    RestoreCachedBar0(ctrl, g_cached_ctrls[ctrl.index]);
    EnablePciBusMaster(ctrl.pci_addr);
    if (Reg32(ctrl, kRegCsts) == kMmioGone)
    {
        return;
    }

    ZeroFrame(ctrl.admin.sq_phys);
    ZeroFrame(ctrl.admin.cq_phys);
    ZeroFrame(ctrl.io.sq_phys);
    ZeroFrame(ctrl.io.cq_phys);
    ctrl.admin.sq_tail = 0;
    ctrl.admin.cq_head = 0;
    ctrl.admin.expected_phase = 1;
    ctrl.io.sq_tail = 0;
    ctrl.io.cq_head = 0;
    ctrl.io.expected_phase = 1;
    // The disable at suspend aborted any orphaned panic-write command (DP-11).
    ctrl.io.orphan = false;

    const u32 cc_pre = Reg32(ctrl, kRegCc);
    if ((cc_pre & kCcEnable) != 0u)
    {
        Reg32(ctrl, kRegCc) = cc_pre & ~kCcEnable;
        if (!WaitReady(ctrl, 0u))
            return;
    }

    const u32 aqs0 = (ctrl.admin_queue_entries - 1u) & 0xFFFu;
    Reg32(ctrl, kRegAqa) = aqs0 | (aqs0 << 16u);
    Reg64(ctrl, kRegAsq) = ctrl.admin.sq_phys;
    Reg64(ctrl, kRegAcq) = ctrl.admin.cq_phys;

    u32 cc = 0u;
    cc |= (kHostMpsEncoding & 0xFu) << 7u;
    cc |= (6u << 16u);
    cc |= (4u << 20u);
    cc |= kCcEnable;
    Reg32(ctrl, kRegCc) = cc;
    if (!WaitReady(ctrl, kCstsReady))
    {
        return;
    }

    if (ctrl.irq_vector != 0u && ctrl.msix_route.table_base != nullptr)
    {
        // xAPIC-format MSI-X carries an 8-bit destination; see resume path above
        // for the 1-tick polling fallback when MSI-X stays masked.
        u8 bsp_id = 0;
        if (arch::ApicIdToDestination8(arch::LapicCurrentId(), &bsp_id))
        {
            pci::PciMsixSetEntry(ctrl.msix_route.table_base, ctrl.msix_route.table_size, ctrl.msix_route.entry_index,
                                 bsp_id, ctrl.irq_vector);
            pci::PciMsixUnmaskEntry(ctrl.msix_route.table_base, ctrl.msix_route.table_size,
                                    ctrl.msix_route.entry_index);
            pci::PciMsixEnable(ctrl.pci_addr);
            pci::PciMsixFunctionUnmask(ctrl.pci_addr);
        }
        else
        {
            KLOG_WARN_V("drivers/nvme", "BSP APIC ID does not fit an MSI-X destination; MSI-X left masked",
                        arch::LapicCurrentId());
        }
    }

    bool io_queues_created = false;
    {
        // On S3 resume interrupts are off and every other task is frozen; on a
        // suspend rollback neither holds (see g_resume_polled_apic GAP).
        // ResumePolledScope makes the admin commands below bypass the queue
        // mutexes (NvmePanicBypassLocks) instead of sleeping on one a frozen
        // task may hold. Admin completions are always polled (WaitForCqe).
        ResumePolledScope polled_scope;
        ConfigurePowerAndQueues(ctrl);

        const u32 qs0 = (ctrl.io_queue_entries - 1u) & 0xFFFFu;

        SqEntry cq_cmd{};
        cq_cmd.cdw0 = kAdminOpCreateCq;
        cq_cmd.prp1 = ctrl.io.cq_phys;
        cq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
        cq_cmd.cdw11 = 0x1u | ((ctrl.irq_vector != 0u) ? (1u << 1u) : 0u);

        SqEntry sq_cmd{};
        sq_cmd.cdw0 = kAdminOpCreateSq;
        sq_cmd.prp1 = ctrl.io.sq_phys;
        sq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
        sq_cmd.cdw11 = 0x1u | (1u << 16u);

        io_queues_created = SubmitAndWait(ctrl, ctrl.admin, cq_cmd) && SubmitAndWait(ctrl, ctrl.admin, sq_cmd);
    }

    // The bypass must be over before `online` is published (DP-10): once it
    // is true, SubmitAndWait admits I/O, and a task preempted onto this CPU
    // during a rollback would otherwise post to the I/O queue without q.lock
    // while another CPU holds it.
    if (io_queues_created)
    {
        __atomic_store_n(&ctrl.online, true, __ATOMIC_RELEASE);
    }
}

} // namespace

void NvmeSetNoDiskWrite(bool enable)
{
    __atomic_store_n(&g_nvme_no_disk_write, enable, __ATOMIC_SEQ_CST);
    if (enable)
    {
        KLOG_WARN("drivers/nvme", "no-disk-write=1 active — all NVMe writes/discards/panic-dumps refused fail-closed");
    }
}

bool NvmeNoDiskWriteEnabled()
{
    return __atomic_load_n(&g_nvme_no_disk_write, __ATOMIC_ACQUIRE) || ::duetos::core::BootNoDiskWrite();
}

bool NvmeAvailable()
{
    const Controller& ctrl = g_ctrls[0];
    return ctrl.online && ctrl.ns_count > 0u && ctrl.ns_sector_size != 0u && ctrl.ns_sector_count != 0u;
}

u32 NvmeBlockHandle()
{
    return NvmeBlockHandleAt(0u);
}

u32 NvmeNamespaceSectorSize()
{
    const Controller& ctrl = g_ctrls[0];
    return (ctrl.online && ctrl.ns_count > 0u) ? ctrl.namespaces[0].sector_size : 0u;
}

u64 NvmeNamespaceSectorCount()
{
    const Controller& ctrl = g_ctrls[0];
    return (ctrl.online && ctrl.ns_count > 0u) ? ctrl.namespaces[0].sector_count : 0u;
}

u32 NvmeNamespaceCount()
{
    return g_ctrls[0].online ? g_ctrls[0].ns_count : 0u;
}

const NvmeNamespaceDesc* NvmeNamespaceInfo(u32 idx)
{
    return NvmeControllerNamespaceInfo(0u, idx);
}

u32 NvmeBlockHandleAt(u32 idx)
{
    return NvmeControllerBlockHandleAt(0u, idx);
}

u64 NvmeMissedIrqCompletions()
{
    u64 total = 0;
    for (Controller& ctrl : g_ctrls)
    {
        total += __atomic_load_n(&ctrl.cq_backstop_hits, __ATOMIC_RELAXED);
    }
    return total;
}

u32 NvmeControllerCount()
{
    return g_ctrl_count;
}

bool NvmeControllerOnline(u32 ctrl_idx)
{
    if (ctrl_idx >= g_ctrl_count || ctrl_idx >= kMaxNvmeControllers)
    {
        return false;
    }
    return __atomic_load_n(&g_ctrls[ctrl_idx].online, __ATOMIC_ACQUIRE);
}

u32 NvmeControllerNamespaceCount(u32 ctrl_idx)
{
    if (!NvmeControllerOnline(ctrl_idx))
    {
        return 0u;
    }
    return g_ctrls[ctrl_idx].ns_count;
}

const NvmeNamespaceDesc* NvmeControllerNamespaceInfo(u32 ctrl_idx, u32 ns_idx)
{
    if (!NvmeControllerOnline(ctrl_idx) || ns_idx >= g_ctrls[ctrl_idx].ns_count || ns_idx >= kNvmeMaxNamespaces)
    {
        return nullptr;
    }
    return &g_ctrls[ctrl_idx].namespaces[ns_idx];
}

u32 NvmeControllerBlockHandleAt(u32 ctrl_idx, u32 ns_idx)
{
    if (!NvmeControllerOnline(ctrl_idx) || ns_idx >= g_ctrls[ctrl_idx].ns_count || ns_idx >= kNvmeMaxNamespaces)
    {
        return kBlockHandleInvalid;
    }
    return g_ctrls[ctrl_idx].ns_block_handles[ns_idx];
}

const NvmeControllerCaps* NvmeControllerCapsInfo(u32 ctrl_idx)
{
    if (ctrl_idx >= g_ctrl_count || ctrl_idx >= kMaxNvmeControllers || !g_ctrls[ctrl_idx].id_caps_valid)
    {
        return nullptr;
    }
    return &g_ctrls[ctrl_idx].id_caps;
}

const NvmeCmbInfo* NvmeControllerCmbInfo(u32 ctrl_idx)
{
    if (ctrl_idx >= g_ctrl_count || ctrl_idx >= kMaxNvmeControllers || !g_ctrls[ctrl_idx].id_caps_valid)
    {
        return nullptr;
    }
    return &g_ctrls[ctrl_idx].cmb;
}

bool NvmeReadSmartLog(u32 ctrl_idx, NvmeSmartLog* out)
{
    if (out != nullptr)
    {
        *out = NvmeSmartLog{};
    }
    if (out == nullptr)
    {
        return false;
    }
    // In-flight scope first, then the `online` check (the order the I/O
    // entry points use): SubmitAndWait gates only I/O queues on `online`, so
    // a check made outside the scope could let this admin command run after
    // NvmeSuspendPrepare saw g_nvme_in_flight == 0, while ResumeController
    // bypasses the admin queue lock.
    NvmeIoFlightScope flight;
    if (!NvmeControllerOnline(ctrl_idx))
    {
        return false;
    }
    return ReadSmartLogInternal(g_ctrls[ctrl_idx], out);
}

bool NvmeSubmitDsmTrim(u32 ctrl_idx, u32 ns_idx, const NvmeDsmRange* ranges, u32 range_count)
{
    if (!NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return false;
    }
    if (ctrl_idx >= kMaxNvmeControllers || ns_idx >= kNvmeMaxNamespaces || ranges == nullptr || range_count == 0u)
    {
        return false;
    }
    // Enter the in-flight scope BEFORE sampling controller/namespace state.
    // NvmeSuspendPrepare clears `online` and then re-reads g_nvme_in_flight
    // (both SEQ_CST, as is the scope's increment), so a check made inside the
    // scope cannot be invalidated by a suspend that started after it.
    NvmeIoFlightScope flight;
    if (!NvmeControllerOnline(ctrl_idx) || ns_idx >= g_ctrls[ctrl_idx].ns_count)
    {
        return false;
    }
    Controller& ctrl = g_ctrls[ctrl_idx];
    const NvmeNamespaceDesc ns = ctrl.namespaces[ns_idx];
    const u32 handle = ctrl.ns_block_handles[ns_idx];
    if (!ns.active || ns.nsid == 0u || ns.sector_count == 0u || handle == kBlockHandleInvalid)
    {
        return false;
    }
    if (!NvmeValidateDsmRanges(ranges, range_count, ns.sector_count))
    {
        return false;
    }

    // This entry point bypasses BlockDeviceDiscard, so apply the same
    // mutation gates writes get there, for every range, before any command is
    // issued (all-or-nothing: a refused batch deallocates nothing).
    //  - Crash-dump / fix-journal reservation (GPT crash-dump partition on
    //    this namespace): never deallocated by a TRIM hint.
    //  - Owned-region chokepoint in Deny mode: every range must be fully
    //    inside a DuetOS-owned region of this handle.
    //  - Sensitive-LBA write guard in Deny mode: its per-rule matcher is
    //    private to block.cpp, so the direct multi-range path refuses outright
    //    (fail closed); BlockDeviceDiscard still evaluates it per rule.
    if (BlockWriteGuardMode() == WriteGuardMode::Deny)
    {
        KLOG_WARN("drivers/nvme", "DSM trim refused: block write-guard is in Deny mode");
        return false;
    }
    u64 dump_first = 0;
    u64 dump_count = 0;
    const bool have_dump_region = fs::gpt::GptFindCrashDumpRegion(handle, &dump_first, &dump_count) && dump_count != 0;
    const bool owned_deny = (BlockOwnedWriteMode() == WriteGuardMode::Deny);
    for (u32 i = 0u; i < range_count; ++i)
    {
        const NvmeDsmRange& r = ranges[i];
        if (have_dump_region && BlockRangesOverlap(r.starting_lba, r.length_in_lbs, dump_first, dump_count))
        {
            KLOG_WARN_V("drivers/nvme", "DSM trim refused: range overlaps crash-dump reservation, lba", r.starting_lba);
            return false;
        }
        if (owned_deny && !DiskRegionIsOwned(handle, r.starting_lba, r.length_in_lbs))
        {
            KLOG_WARN_V("drivers/nvme", "DSM trim refused: range outside owned region, lba", r.starting_lba);
            return false;
        }
    }
    return SubmitDsmTrimInternal(ctrl, ns, ranges, range_count);
}

u64 NvmeDumpReservedLba()
{
    if (!NvmeAvailable())
    {
        return 0;
    }
    const Controller& ctrl = g_ctrls[0];
    u64 gpt_first = 0;
    u64 gpt_count = 0;
    if (!fs::gpt::GptFindCrashDumpRegion(ctrl.block_handle, &gpt_first, &gpt_count))
    {
        return 0;
    }
    if (!fs::gpt::GptCrashDumpRegionSane(gpt_first, gpt_count, ctrl.ns_sector_count, kNvmeDumpReservedSectors))
    {
        return 0;
    }
    return gpt_first;
}

bool NvmePanicWriteDump(const u8* bytes, u64 len)
{
    __atomic_store_n(&g_panic_write_lock_busy, false, __ATOMIC_RELEASE);
    if (!NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        g_panic_last_ok = false;
        g_panic_last_bytes = 0;
        return false;
    }
    if (!NvmeAvailable())
    {
        g_panic_last_ok = false;
        g_panic_last_bytes = 0;
        return false;
    }
    const u64 lba = NvmeDumpReservedLba();
    if (lba == 0)
    {
        g_panic_last_ok = false;
        g_panic_last_bytes = 0;
        return false;
    }
    const u64 reserved_bytes = u64(kNvmeDumpReservedSectors / 2u) * g_ctrls[0].ns_sector_size;
    const u64 capped_len = (len > reserved_bytes) ? reserved_bytes : len;
    const u64 written = PanicWriteChunked(lba, bytes, capped_len);
    return written == capped_len;
}

u64 NvmeFixJournalReservedLba()
{
    const u64 base = NvmeDumpReservedLba();
    if (base == 0)
    {
        return 0;
    }
    return base + (kNvmeDumpReservedSectors / 2u);
}

bool NvmePanicWriteFixJournal(const u8* bytes, u64 len)
{
    if (!NvmeWriteMutationAllowed(NvmeNoDiskWriteEnabled()))
    {
        return false;
    }
    if (!NvmeAvailable())
    {
        return false;
    }
    const u64 lba = NvmeFixJournalReservedLba();
    if (lba == 0)
    {
        return false;
    }
    const u64 reserved_bytes = u64(kNvmeDumpReservedSectors / 2u) * g_ctrls[0].ns_sector_size;
    const u64 capped_len = (len > reserved_bytes) ? reserved_bytes : len;
    const bool prev_ok = g_panic_last_ok;
    const u64 prev_bytes = g_panic_last_bytes;
    const bool prev_busy = __atomic_load_n(&g_panic_write_lock_busy, __ATOMIC_ACQUIRE);
    const u64 written = PanicWriteChunked(lba, bytes, capped_len);
    g_panic_last_ok = prev_ok;
    g_panic_last_bytes = prev_bytes;
    __atomic_store_n(&g_panic_write_lock_busy, prev_busy, __ATOMIC_RELEASE);
    return written == capped_len;
}

bool NvmePanicWriteSucceededLast()
{
    return g_panic_last_ok;
}

u64 NvmePanicLastWriteBytes()
{
    return g_panic_last_bytes;
}

bool NvmePanicLastWriteDeviceBusy()
{
    return __atomic_load_n(&g_panic_write_lock_busy, __ATOMIC_ACQUIRE);
}

void NvmeInit()
{
    KLOG_TRACE_SCOPE("drivers/nvme", "NvmeInit");
    if (g_nvme_init_done)
    {
        return;
    }
    g_nvme_init_done = true;
    g_ctrl_count = 0u;

    u32 discovered = 0u;
    for (u64 i = 0; i < pci::PciDeviceCount() && g_ctrl_count < kMaxNvmeControllers; ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.class_code != kPciClassMassStorage || d.subclass != kPciSubclassNvm || d.prog_if != kPciProgIfNvme)
        {
            continue;
        }
        ++discovered;
        if (BringUpController(d, g_ctrl_count))
        {
            ++g_ctrl_count;
        }
    }

    if (discovered == 0u)
    {
        core::Log(core::LogLevel::Info, "drivers/nvme", "no NVMe controller on PCI bus");
        return;
    }
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "init summary", "discovered", discovered, "online",
                         g_ctrl_count);
}

void NvmeTeardown()
{
    KLOG_TRACE_SCOPE("drivers/nvme", "NvmeTeardown");
    const u32 count = (g_ctrl_count <= kMaxNvmeControllers) ? g_ctrl_count : kMaxNvmeControllers;
    for (u32 c = 0u; c < count; ++c)
    {
        // Wait out a command that is still being recovered: it holds the
        // staging lock until it has either stopped the DMA or raised the count.
        QueueSubmitScope staging_guard(g_ctrls[c].staging_lock);
        if (__atomic_load_n(&g_ctrls[c].held_buffers, __ATOMIC_SEQ_CST) != 0u)
        {
            // Nothing is torn down, so the other controllers keep working and
            // the hotplug poll goes on trying to reset this one.
            // GAP: a command that starts between this loop and the next one and
            // then cannot be stopped is not seen -- revisit with a restart that
            // closes admission first.
            KLOG_ERROR_V("drivers/nvme", "restart refused: controller will not stop DMA to a held buffer; ctrl", c);
            return;
        }
    }
    for (u32 c = 0u; c < count; ++c)
    {
        TeardownController(g_ctrls[c]);
    }
    g_ctrl_count = 0u;
    g_nvme_init_done = false;
}

::duetos::power::SuspendVerdict NvmeSuspendPrepare()
{
    if (__atomic_load_n(&g_nvme_lifecycle_busy, __ATOMIC_ACQUIRE) != 0u)
    {
        return ::duetos::power::SuspendVerdict::Refuse;
    }
    if (g_ctrl_count == 0u)
    {
        return ::duetos::power::SuspendVerdict::Ready;
    }
    if (NvmeIoOrDumpWriteInFlight())
    {
        return ::duetos::power::SuspendVerdict::Refuse;
    }

    bool any_online = false;
    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        Controller& ctrl = g_ctrls[c];
        ctrl.suspended_online = __atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE);
        if (ctrl.suspended_online)
        {
            any_online = true;
        }
        __atomic_store_n(&ctrl.suspended, true, __ATOMIC_SEQ_CST);
        __atomic_store_n(&ctrl.online, false, __ATOMIC_SEQ_CST);
    }
    if (!any_online)
    {
        for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
        {
            __atomic_store_n(&g_ctrls[c].suspended, false, __ATOMIC_RELEASE);
        }
        return ::duetos::power::SuspendVerdict::Ready;
    }

    if (__atomic_load_n(&g_nvme_in_flight, __ATOMIC_SEQ_CST) != 0u ||
        __atomic_load_n(&g_nvme_lifecycle_busy, __ATOMIC_SEQ_CST) != 0u)
    {
        for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
        {
            Controller& ctrl = g_ctrls[c];
            if (ctrl.suspended_online)
            {
                __atomic_store_n(&ctrl.online, true, __ATOMIC_RELEASE);
            }
            ctrl.suspended_online = false;
            __atomic_store_n(&ctrl.suspended, false, __ATOMIC_RELEASE);
        }
        return ::duetos::power::SuspendVerdict::Refuse;
    }

    // Admission is closed and nothing is in flight: send every live
    // controller the normal shutdown notification so it commits its
    // volatile write cache before power goes away. A controller that does
    // not complete it refuses the suspend; the ones already notified are
    // re-initialised through the normal resume path (ResumeController
    // cycles CC.EN, which clears the shutdown state).
    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        Controller& ctrl = g_ctrls[c];
        if (!ctrl.suspended_online)
        {
            continue;
        }
        u32 csts = kMmioGone;
        if (!NvmeNormalShutdown(ctrl, NvmeShutdownBudgetMs(0u), &csts))
        {
            NvmeShutdownSentinel("suspend-notify", c, csts);
            KLOG_WARN_2V("drivers/nvme", "suspend refused: normal shutdown did not complete", "ctrl", c, "csts", csts);
            NvmeSuspendResume();
            return ::duetos::power::SuspendVerdict::Refuse;
        }
        NvmeShutdownSentinel("suspend-notify", c, csts);
    }

    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        Controller& ctrl = g_ctrls[c];
        if (!ctrl.suspended_online)
        {
            continue;
        }
        if (ctrl.mmio != nullptr && Reg32(ctrl, kRegCsts) != kMmioGone)
        {
            const u32 cc = Reg32(ctrl, kRegCc);
            if ((cc & kCcEnable) != 0u)
            {
                Reg32(ctrl, kRegCc) = cc & ~kCcEnable;
                (void)WaitReady(ctrl, 0u);
            }
        }
        if (ctrl.has_pci_addr)
        {
            if (ctrl.irq_vector != 0u)
            {
                pci::PciMsixFunctionMask(ctrl.pci_addr);
            }
            const u32 cmd_status = pci::PciConfigRead32(ctrl.pci_addr, 0x04);
            if (cmd_status != 0xFFFFFFFFu)
            {
                const u16 cmd = static_cast<u16>(cmd_status & 0xFFFFu);
                if ((cmd & kPciCmdBusMaster) != 0u)
                {
                    const u16 new_cmd = static_cast<u16>(cmd & ~kPciCmdBusMaster);
                    pci::PciConfigWrite32(ctrl.pci_addr, 0x04, static_cast<u32>(new_cmd));
                }
            }
        }
    }
    return ::duetos::power::SuspendVerdict::Ready;
}

void NvmeSuspendResume()
{
    bool any_resumed = false;
    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        const bool was_susp = __atomic_load_n(&g_ctrls[c].suspended, __ATOMIC_ACQUIRE);
        ResumeController(g_ctrls[c]);
        if (was_susp && __atomic_load_n(&g_ctrls[c].online, __ATOMIC_ACQUIRE))
        {
            any_resumed = true;
        }
    }
    if (any_resumed)
    {
        KLOG_INFO("drivers/nvme", "S3 resume complete (existing MMIO + DMA rings restored)");
    }
}

void NvmeShutdownPrepare(::duetos::power::ShutdownKind /*kind*/)
{
    // NVMe gets the normal shutdown notification on reboot AND power-off
    // (Linux nvme_dev_disable parity): it is what makes the controller
    // persist its volatile write cache and close the unsafe-shutdown count.
    if (!g_nvme_init_done || g_ctrl_count == 0u)
    {
        return;
    }

    // 1. Close admission exactly as NvmeSuspendPrepare does: `online`
    //    false makes every new Read / Write / Flush / admin entry refuse,
    //    and `suspended` keeps the health / hotplug polls away for good.
    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        Controller& ctrl = g_ctrls[c];
        ctrl.suspended_online = __atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE);
        __atomic_store_n(&ctrl.suspended, true, __ATOMIC_SEQ_CST);
        __atomic_store_n(&ctrl.online, false, __ATOMIC_SEQ_CST);
    }

    // 2. Drain commands already admitted (bounded). Yield rather than spin:
    //    the in-flight task may need this CPU to reap its completion.
    const bool have_hpet = HpetOnline();
    const u64 drain_deadline = have_hpet ? HpetDeadlineMs(2000) : 0;
    u64 drain_iters = 0;
    while (__atomic_load_n(&g_nvme_in_flight, __ATOMIC_SEQ_CST) != 0u ||
           __atomic_load_n(&g_nvme_lifecycle_busy, __ATOMIC_SEQ_CST) != 0u)
    {
        if (have_hpet ? HpetDeadlinePassed(drain_deadline) : (++drain_iters >= 200'000ULL))
        {
            KLOG_WARN_V("drivers/nvme", "shutdown: in-flight commands did not drain; notifying anyway",
                        __atomic_load_n(&g_nvme_in_flight, __ATOMIC_ACQUIRE));
            break;
        }
        sched::SchedYield();
    }

    // 3. CC.SHN = 01b, poll CSTS.SHST == 10b, per controller that was live.
    // RTD3E is not cached at Identify time, so the budget is the 5 s floor.
    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        Controller& ctrl = g_ctrls[c];
        if (!ctrl.suspended_online)
        {
            continue;
        }
        u32 csts = kMmioGone;
        const bool done = NvmeNormalShutdown(ctrl, NvmeShutdownBudgetMs(0u), &csts);
        NvmeShutdownSentinel("shutdown-notify", c, csts);
        if (done)
        {
            KLOG_INFO_V("drivers/nvme", "shutdown complete (CSTS.SHST=2); ctrl", c);
        }
        else
        {
            KLOG_WARN_2V("drivers/nvme", "shutdown notification did not complete", "ctrl", c, "csts", csts);
        }
    }
}

void NvmeSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/nvme", "NvmeSelfTest");
    using arch::SerialWrite;

    // Surprise-removal predicate check — runs unconditionally on every boot.
    {
        const bool ok = !NvmeCstsGone(kCstsReady) && NvmeCstsGone(kMmioGone) && NvmeCstsGone(kCstsReady | kCstsCfs);
        if (!ok)
        {
            SerialWrite("[nvme] self-test FAILED: surprise-removal predicate misclassified\n");
            KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x47E1u);
        }
        else
        {
            SerialWrite("[nvme-selftest] PASS (surprise-removal predicate)\n");
        }
    }

    Controller& ctrl = g_ctrls[0];
    if (!ctrl.online)
    {
        SerialWrite("[nvme] self-test skipped (no controller online)\n");
        return;
    }

    const u32 ss = ctrl.ns_sector_size;
    static u8 scratch[4096];
    if (ss == 0u || ss > sizeof(scratch))
    {
        SerialWrite("[nvme] self-test FAILED: sector size exceeds scratch\n");
        return;
    }
    for (u32 i = 0u; i < ss; ++i)
        scratch[i] = 0;

    const i32 rc = BlockDeviceRead(ctrl.block_handle, 0, 1, scratch);
    if (rc != 0)
    {
        SerialWrite("[nvme] self-test FAILED: LBA 0 read returned error\n");
        return;
    }
    if (scratch[510] != 0x55 || scratch[511] != 0xAA)
    {
        SerialWrite("[nvme] self-test FAILED: LBA 0 missing 0x55AA boot signature\n");
        return;
    }
    SerialWrite("[nvme] self-test OK (LBA 0 read + 0x55AA signature present)\n");
}

void NvmeHealthPoll()
{
    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        Controller& ctrl = g_ctrls[c];
        if (__atomic_load_n(&ctrl.suspended, __ATOMIC_ACQUIRE))
            continue;
        if (__atomic_load_n(&ctrl.pending_detach, __ATOMIC_ACQUIRE))
        {
            (void)HandleDetachController(ctrl);
            continue;
        }
        if (!__atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE))
            continue;
        if (ctrl.mmio == nullptr)
            continue;
        const u32 csts = Reg32(ctrl, kRegCsts);
        if (NvmeCstsGone(csts))
        {
            NvmeMarkGone(ctrl, csts);
            (void)HandleDetachController(ctrl);
        }
    }
}

bool NvmeHandleDetach()
{
    if (g_ctrl_count == 0u)
    {
        return false;
    }
    return HandleDetachController(g_ctrls[0]);
}

bool NvmeReattach()
{
    if (g_ctrl_count == 0u)
    {
        return false;
    }
    return ReattachController(g_ctrls[0]);
}

void NvmeHotplugPoll()
{
    for (u32 c = 0u; c < g_ctrl_count && c < kMaxNvmeControllers; ++c)
    {
        Controller& ctrl = g_ctrls[c];
        if (__atomic_load_n(&ctrl.suspended, __ATOMIC_ACQUIRE))
            continue;
        volatile u8* mmio = (ctrl.mmio != nullptr) ? ctrl.mmio : g_cached_ctrls[c].mmio;
        if (mmio == nullptr)
            continue;
        const bool was_online = __atomic_load_n(&ctrl.online, __ATOMIC_ACQUIRE);
        const bool was_detached = ctrl.detached;
        bool pending = __atomic_load_n(&ctrl.pending_detach, __ATOMIC_ACQUIRE);
        if (!was_online && !was_detached && ctrl.block_handle != kBlockHandleInvalid)
            pending = true;
        const u32 csts = *reinterpret_cast<volatile u32*>(mmio + kRegCsts);
        const NvmeHotplugAction action = NvmeEvaluateHotplugTransition(was_online, was_detached, csts, pending);
        if (action == NvmeHotplugAction::Detach)
        {
            if (was_online)
                NvmeMarkGone(ctrl, csts);
            (void)HandleDetachController(ctrl);
        }
        else if (action == NvmeHotplugAction::Reattach)
        {
            (void)ReattachController(ctrl);
        }
    }
}

const char* NvmeStatusName(u8 sct, u8 sc)
{
    if (sct == 0)
    {
        switch (sc)
        {
        case 0x00:
            return "Successful Completion";
        case 0x01:
            return "Invalid Command Opcode";
        case 0x02:
            return "Invalid Field in Command";
        case 0x03:
            return "Command ID Conflict";
        case 0x04:
            return "Data Transfer Error";
        case 0x05:
            return "Aborted - Power Loss";
        case 0x06:
            return "Internal Error";
        case 0x07:
            return "Command Abort Requested";
        case 0x08:
            return "Aborted - SQ Deletion";
        case 0x0B:
            return "Aborted - Failed Fused";
        case 0x0E:
            return "Invalid SGL Segment Descriptor";
        case 0x0F:
            return "Invalid Number of SGL Descriptors";
        case 0x80:
            return "LBA Out of Range";
        case 0x81:
            return "Capacity Exceeded";
        case 0x82:
            return "Namespace Not Ready";
        default:
            return "Generic Status (unknown)";
        }
    }
    if (sct == 1)
    {
        switch (sc)
        {
        case 0x00:
            return "Completion Queue Invalid";
        case 0x01:
            return "Invalid Queue Identifier";
        case 0x02:
            return "Invalid Queue Size";
        case 0x05:
            return "Asynchronous Event Request Limit Exceeded";
        case 0x0C:
            return "Invalid Interrupt Vector";
        default:
            return "Command-Specific Status (unknown)";
        }
    }
    if (sct == 2)
    {
        switch (sc)
        {
        case 0x80:
            return "Write Fault";
        case 0x81:
            return "Unrecovered Read Error";
        case 0x82:
            return "End-to-end Guard Check Error";
        case 0x83:
            return "End-to-end Application Tag Check Error";
        case 0x84:
            return "End-to-end Reference Tag Check Error";
        case 0x85:
            return "Compare Failure";
        case 0x86:
            return "Access Denied";
        default:
            return "Media/Integrity (unknown)";
        }
    }
    if (sct == 7)
    {
        return "Vendor Specific";
    }
    return "Reserved Status Code Type";
}

const char* NvmeOpcodeName(u8 set, u8 opcode)
{
    if (set == 0)
    {
        switch (opcode)
        {
        case 0x00:
            return "Delete I/O Submission Queue";
        case 0x01:
            return "Create I/O Submission Queue";
        case 0x02:
            return "Get Log Page";
        case 0x04:
            return "Delete I/O Completion Queue";
        case 0x05:
            return "Create I/O Completion Queue";
        case 0x06:
            return "Identify";
        case 0x08:
            return "Abort";
        case 0x09:
            return "Set Features";
        case 0x0A:
            return "Get Features";
        case 0x0C:
            return "Asynchronous Event Request";
        case 0x10:
            return "Firmware Commit";
        case 0x11:
            return "Firmware Image Download";
        case 0x80:
            return "Format NVM";
        case 0x81:
            return "Security Send";
        case 0x82:
            return "Security Receive";
        default:
            return "admin (unknown)";
        }
    }
    switch (opcode)
    {
    case 0x00:
        return "Flush";
    case 0x01:
        return "Write";
    case 0x02:
        return "Read";
    case 0x04:
        return "Write Uncorrectable";
    case 0x05:
        return "Compare";
    case 0x08:
        return "Write Zeroes";
    case 0x09:
        return "Dataset Management";
    case 0x0D:
        return "Reservation Register";
    default:
        return "I/O (unknown)";
    }
}

namespace
{

::duetos::core::Result<void> RegisterNvmeModule()
{
    ::duetos::security::RegisterDriverDomain(
        "nvme",
        []() -> ::duetos::core::Result<void>
        {
            ::duetos::drivers::storage::NvmeInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            ::duetos::drivers::storage::NvmeTeardown();
            return {};
        });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "nvme.module", RegisterNvmeModule)

} // namespace duetos::drivers::storage
