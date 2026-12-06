/*
 * DuetOS — NVMe storage driver: implementation.
 *
 * Companion to nvme.h — see there for the device-record shape,
 * block-layer integration, and v0 polling-IO contract.
 *
 * WHAT
 *   Drives NVMe-over-PCIe controllers: discovers the doorbell
 *   stride, posts the admin SQ/CQ, identifies the controller
 *   and namespace 1, then stands up an I/O SQ/CQ for read/write.
 *   Hooks the block layer so /dev/nvme0n1 appears with a working
 *   ReadBlock / WriteBlock path.
 *
 * HOW
 *   Polling at v0 — no MSI-X, no interrupt thread. Each
 *   submission rings the doorbell; the caller spins on the CQ
 *   head. Acceptable because v0 has only one outstanding I/O
 *   at a time. MSI-X lands when the block layer grows
 *   queue-depth > 1.
 *
 *   Self-test (`NvmeMarkerSelfTest`) writes + reads a sentinel
 *   block at boot; failure quarantines the device instead of
 *   letting later writes corrupt user data.
 */

#include "drivers/storage/nvme.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/fma/ereport.h"
#include "diag/kdbg.h"
#include "drivers/pci/pci.h"
#include "drivers/storage/block.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "security/driver_domain.h"

namespace duetos::drivers::storage
{

namespace
{

// --- NVMe controller register offsets (NVMe base spec 1.4, §3.1) -------------

constexpr u64 kRegCap = 0x00;  // Capabilities (u64)
constexpr u64 kRegVs = 0x08;   // Version (u32)
constexpr u64 kRegCc = 0x14;   // Controller Configuration (u32)
constexpr u64 kRegCsts = 0x1C; // Controller Status (u32)
constexpr u64 kRegAqa = 0x24;  // Admin Queue Attributes (u32)
constexpr u64 kRegAsq = 0x28;  // Admin SQ Base Address (u64)
constexpr u64 kRegAcq = 0x30;  // Admin CQ Base Address (u64)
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

// Admin command opcodes. Delete SQ/CQ (0x00/0x04) will land with
// teardown; v0 bring-up only creates.
constexpr u8 kAdminOpCreateSq = 0x01;
constexpr u8 kAdminOpCreateCq = 0x05;
constexpr u8 kAdminOpIdentify = 0x06;

// NVM I/O opcodes.
constexpr u8 kIoOpFlush = 0x00; // NVM Flush — commits the volatile write cache.
constexpr u8 kIoOpWrite = 0x01;
constexpr u8 kIoOpRead = 0x02;
constexpr u8 kIoOpDatasetManagement = 0x09; // DSM — used with AD=1 for Deallocate (TRIM).

// DSM range descriptor: 16 bytes per range, little-endian. NVMe
// Base Spec §5.5.1. Up to 256 ranges per command (full 4 KiB
// payload). v0 issues one range per BlockDeviceDiscard — coalescing
// is a roadmap item but uncommon for a v0 workload anyway because
// the FAT cluster allocator frees in small clumps.
struct DsmRange
{
    u32 context_attrs; // Access freq / latency hints — leave 0.
    u32 length_in_lbs; // Range length in logical blocks.
    u64 starting_lba;  // 64-bit LBA.
};
static_assert(sizeof(DsmRange) == 16, "NVMe DSM range descriptor must be 16 bytes");

// DSM Attribute bits in CDW11. AD = Attribute - Deallocate (the TRIM hint).
constexpr u32 kDsmAttrDeallocate = 1U << 2;

// Queue sizing. One 4 KiB page per SQ (64-byte entries -> 64 entries
// fit) and one page per CQ (16-byte entries -> 256 entries fit). Cap
// both at 64 so the SQ is the binding constraint and the CQ has
// headroom that outpaces the SQ's in-flight limit. Controllers that
// report CAP.MQES below these caps have their reported max used
// instead.
constexpr u32 kAdminQueueEntriesCap = 8;
constexpr u32 kIoQueueEntriesCap = 64;

constexpr u32 kSqEntryBytes = 64;
constexpr u32 kCqEntryBytes = 16;

// I/O staging buffer geometry. 16 pages = 64 KiB is a sweet spot:
// big enough that a FAT cluster (4/8/16 KiB) or a GPT entry array
// (16 KiB) lands in one command, small enough that a contiguous
// frame-allocator run is practically always available.
constexpr u32 kIoBufPages = 16;
constexpr u32 kIoBufBytes = kIoBufPages * mm::kPageSize;

// PRP list page entry count — 4 KiB / 8 bytes per entry.
constexpr u32 kPrpListEntryCount = mm::kPageSize / sizeof(u64);
static_assert(kIoBufPages <= kPrpListEntryCount + 1, "staging buffer exceeds single-level PRP list reach");

// Absolute fallback budget — even respecting CAP.TO we won't poll
// forever if firmware is wedged. Roughly 10 seconds at a modern
// CPU's pause cost; re-used only if HPET isn't available.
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
    u32 entries; // identical for sq + cq in this driver
    u32 sq_tail;
    u32 cq_head;
    u32 expected_phase; // 1 on first pass; flips on wrap
    u32 id;             // queue id (0 = admin, >=1 = I/O)

    // Serialises one submitter at a time over this queue pair.
    //
    // SubmitAndWait claims an SQ slot, writes 12 fields into it, bumps
    // sq_tail, rings the doorbell, then polls/advances cq_head. NONE of
    // that was synchronised, on a kernel where the block layer is
    // reachable from any CPU. Two concurrent submitters therefore:
    //   * read the same `sq_tail` and write the SAME slot, so one
    //     command is silently overwritten before the device fetches it;
    //   * both advance cq_head, so a completion is consumed by the
    //     wrong waiter and the other spins until its deadline;
    //   * share `g_ctrl.next_cid++`, a non-atomic RMW, so two in-flight
    //     commands can carry the SAME command ID -- which is precisely
    //     the field used to tell their completions apart.
    // The 64 KiB DMA staging buffer is shared the same way, so the data
    // itself interleaves even when the queue survives.
    //
    // A SLEEPING mutex, not a spinlock: SubmitAndWait blocks on
    // `cq_wait` for the MSI-X completion.
    sched::Mutex lock;
};

struct NvmeNsCookie
{
    u32 slot_idx;
    u32 nsid;
};

constexpr const char* kNvmeNsNames[kNvmeMaxNamespaces] = {
    "nvme0n1", "nvme0n2", "nvme0n3", "nvme0n4", "nvme0n5", "nvme0n6", "nvme0n7", "nvme0n8",
};

struct Controller
{
    volatile u8* mmio;
    u64 cap;
    u32 doorbell_stride_bytes; // 4 << CAP.DSTRD
    u32 max_queue_entries;     // CAP.MQES + 1
    u64 cap_to_ms;             // CAP.TO * 500
    u32 admin_queue_entries;   // min(kAdminQueueEntriesCap, max_queue_entries)
    u32 io_queue_entries;      // min(kIoQueueEntriesCap, max_queue_entries)
    u32 mps_min;               // CAP.MPSMIN (2^(12+MPSMIN) bytes)
    u32 mps_max;               // CAP.MPSMAX
    u32 mdts_max_bytes;        // Identify Controller MDTS translated to bytes; 0 = unlimited
    Queue admin;
    Queue io;
    // Primary namespace (slot 0) mirrors kept for backward-compatible
    // panic-write / self-test accessors.
    u64 ns_sector_count;
    u32 ns_sector_size;
    // Multi-namespace fixed-capacity tables (up to kNvmeMaxNamespaces).
    // Statically owned inside g_ctrl — zero KMalloc on init or S3 resume.
    NvmeNamespaceDesc namespaces[kNvmeMaxNamespaces];
    NvmeNsCookie ns_cookies[kNvmeMaxNamespaces];
    u32 ns_block_handles[kNvmeMaxNamespaces];
    u32 prev_ns_block_handles[kNvmeMaxNamespaces];
    u32 ns_count;
    u32 next_cid;
    // Staging buffer + single-level PRP list. Allocated once at init.
    mm::PhysAddr io_buf_phys;
    u8* io_buf_virt;
    mm::PhysAddr prp_list_phys;
    u64* prp_list_virt;
    u32 block_handle;
    bool online;
    bool has_pci_addr;
    pci::DeviceAddress pci_addr;
    // Serialises lifecycle transitions (NvmeHandleDetach, NvmeReattach,
    // NvmeTeardown) strictly outside staging_lock -> io.lock -> admin.lock.
    sched::Mutex lifecycle_lock;
    // Serialises callers over the shared 64 KiB DMA staging buffer + PRP list
    // outside SubmitAndWait's internal queue lock. Lock order when held:
    // lifecycle_lock -> staging_lock -> io.lock -> admin.lock.
    sched::Mutex staging_lock;
    // MSI-X state. `irq_vector` is non-zero when
    // `PciMsixBindSimple` succeeded; in that case the I/O CQ is
    // created with IEN=1 and SubmitAndWait blocks on `cq_wait`
    // between polls instead of burning CPU. Polling-only fallback
    // preserved for controllers that don't expose MSI-X.
    u8 irq_vector;
    pci::MsixRoute msix_route;
    duetos::sched::WaitQueue cq_wait;
    bool suspended;
    bool detached;
    bool pending_detach;
};

constinit Controller g_ctrl = {};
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
constinit pci::DeviceAddress g_cached_pci_addr = {};
constinit u64 g_cached_bar0_phys = 0;
constinit u64 g_cached_bar0_size = 0;
constinit volatile u8* g_cached_mmio = nullptr;

// Compute doorbell virtual address for a queue.
volatile u32* SqTailDoorbell(u32 qid)
{
    const u64 off = kDoorbellBase + (2 * qid) * g_ctrl.doorbell_stride_bytes;
    return reinterpret_cast<volatile u32*>(g_ctrl.mmio + off);
}

volatile u32* CqHeadDoorbell(u32 qid)
{
    const u64 off = kDoorbellBase + (2 * qid + 1) * g_ctrl.doorbell_stride_bytes;
    return reinterpret_cast<volatile u32*>(g_ctrl.mmio + off);
}

inline volatile u32& Reg32(u64 offset)
{
    return *reinterpret_cast<volatile u32*>(g_ctrl.mmio + offset);
}

inline volatile u64& Reg64(u64 offset)
{
    return *reinterpret_cast<volatile u64*>(g_ctrl.mmio + offset);
}

void CpuPause()
{
    asm volatile("pause" ::: "memory");
}

// All-ones is what a PCIe root complex synthesises for a read to a
// device whose BAR decode is gone — the canonical "the controller
// isn't there any more" signal. CSTS never legitimately reads all-ones
// on a live controller (its upper bits are reserved-zero), so combined
// with CFS (Controller Fatal Status) this is an unambiguous
// surprise-removal / dead-controller sentinel.
constexpr u32 kMmioGone = 0xFFFFFFFFu;

// True when `csts` (a freshly-read CSTS word) says the controller is
// gone or wedged: all-ones MMIO decode, or the latched fatal-status
// bit. Unlike AHCI the NVMe completion slot lives in host RAM — a
// removed device simply never writes the phase bit — so CSTS (which IS
// MMIO) is the only reliable in-band "device vanished" signal.
bool NvmeCstsGone(u32 csts)
{
    return csts == kMmioGone || (csts & kCstsCfs) != 0;
}

// Latch the controller offline so every subsequent I/O fails fast (the
// `!g_ctrl.online` guard at the top of each op) instead of re-burning
// the full CAP.TO+500 ms completion budget against absent hardware.
// Idempotent: only the first transition logs / fires, so a poll that
// keeps observing the dead controller stays quiet after the first beat.
// Leaves a WARN sentinel + an ArmedLog probe + a StorageError ereport
// (so the FMA diagnosis engine correlates the loss) behind it.
void NvmeMarkGone(u32 csts)
{
    if (!__atomic_exchange_n(&g_ctrl.online, false, __ATOMIC_SEQ_CST))
        return;
    // Defer full queue quiesce + block-handle unregister to NvmeHotplugPoll /
    // NvmeHealthPoll so SubmitAndWait never inverts staging_lock -> io.lock.
    __atomic_store_n(&g_ctrl.pending_detach, true, __ATOMIC_RELEASE);
    KLOG_WARN_V("drivers/nvme", "controller vanished — marking offline (surprise-removal / fatal status)", csts);
    KBP_PROBE_V(::duetos::debug::ProbeId::kStorageDeviceGone, csts);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::StorageError,
                                     ::duetos::diag::fma::EreportSeverity::Critical, /*target_id=*/0, csts, 0,
                                     "drv.nvme");
}

// True if HPET is online and ready to tell time. HpetReadCounter
// returns 0 when HpetInit didn't land; we treat that as "no
// wall-clock available" and fall back to a pause-count budget.
bool HpetOnline()
{
    return arch::HpetPeriodFemtoseconds() != 0;
}

// Compute an HPET counter deadline `ms` milliseconds in the future.
// Only meaningful when HpetOnline() — caller must check.
u64 HpetDeadlineMs(u64 ms)
{
    // ticks = ms * 1e12 / period_fs. Keep the divide last so the
    // intermediate multiply doesn't lose precision.
    const u64 period_fs = arch::HpetPeriodFemtoseconds();
    const u64 ticks = (ms * 1'000'000'000'000ULL) / period_fs;
    return arch::HpetReadCounter() + ticks;
}

// Test whether `deadline` (as returned by HpetDeadlineMs) has passed.
// Uses signed modular difference so HPET counter wraparound never stalls.
bool HpetDeadlinePassed(u64 deadline)
{
    return static_cast<i64>(arch::HpetReadCounter() - deadline) >= 0;
}

// Wait for CSTS.RDY to reach `expected` (0 or 1). Returns false on
// timeout or controller fatal status; caller should bail out of
// bring-up. Uses CAP.TO * 500 ms as the upper bound when HPET is
// available; otherwise falls back to a fixed pause-count budget.
bool WaitReady(u32 expected)
{
    const bool have_hpet = HpetOnline();
    // CAP.TO is the worst-case wall-clock the controller is allowed
    // to miss the transition by. Add a 500 ms cushion so we don't
    // race the controller's own tick boundary.
    const u64 budget_ms = g_ctrl.cap_to_ms + 500;
    const u64 deadline = have_hpet ? HpetDeadlineMs(budget_ms) : 0;
    u64 pause_iters = 0;
    for (;;)
    {
        const u32 csts = Reg32(kRegCsts);
        if (csts & kCstsCfs)
        {
            // CSTS bit decode (NVMe Base Spec §3.1.6): RDY=0, CFS=1,
            // SHST=3:2, NSSRO=4, PP=5. Surface them as a flag list
            // alongside the raw hex so the operator sees "CFS|...".
            core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "CSTS.CFS set during wait", csts);
            arch::SerialWrite("[E] drivers/nvme : CSTS bits [");
            bool first = true;
            if (csts & 0x01)
            {
                arch::SerialWrite("RDY");
                first = false;
            }
            if (csts & 0x02)
            {
                if (!first)
                    arch::SerialWrite("|");
                arch::SerialWrite("CFS");
                first = false;
            }
            const u32 shst = (csts >> 2) & 0x3;
            if (shst != 0)
            {
                if (!first)
                    arch::SerialWrite("|");
                arch::SerialWrite(shst == 1 ? "SHST=processing" : (shst == 2 ? "SHST=complete" : "SHST=rsvd"));
                first = false;
            }
            if (csts & 0x10)
            {
                if (!first)
                    arch::SerialWrite("|");
                arch::SerialWrite("NSSRO");
                first = false;
            }
            if (csts & 0x20)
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
                core::LogWith2Values(core::LogLevel::Error, "drivers/nvme", "CSTS.RDY wait timed out", "expected",
                                     expected, "budget_ms", budget_ms);
                return false;
            }
        }
        else if (++pause_iters >= kFallbackPauseBudget)
        {
            core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "CSTS.RDY wait timed out (no HPET); expected",
                               expected);
            return false;
        }
        CpuPause();
    }
}

// Zero a page via its direct-map alias.
void ZeroFrame(mm::PhysAddr phys)
{
    auto* bytes = static_cast<u8*>(mm::PhysToVirt(phys));
    for (u64 i = 0; i < mm::kPageSize; ++i)
        bytes[i] = 0;
}

// Allocate + zero one DMA-safe page. Returns 0 on OOM.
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

// Stand up a Queue with one page each for SQ + CQ. Caller fills `id`.
bool QueueInit(Queue& q, u32 entries, u32 id)
{
    if (entries * kSqEntryBytes > mm::kPageSize || entries * kCqEntryBytes > mm::kPageSize)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "queue entries exceed one page");
        return false;
    }
    const mm::PhysAddr sq_phys = AllocZeroedPage();
    if (sq_phys == 0)
    {
        // OOM during NVMe queue creation — admin or I/O queue can't
        // come online without backing pages. Existing `core::Log`
        // call above for the entries-exceed-page case set the
        // pattern; route this OOM path through it too.
        KLOG_ERROR("drivers/nvme", "submission queue page allocation failed");
        return false;
    }
    const mm::PhysAddr cq_phys = AllocZeroedPage();
    if (cq_phys == 0)
    {
        KLOG_ERROR("drivers/nvme", "completion queue page allocation failed");
        mm::FreeFrame(sq_phys);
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
    return true;
}

// Set for the entire duration of any panic-time write (the single
// chokepoint PanicWriteChunked, which both NvmePanicWriteDump and
// NvmePanicWriteFixJournal funnel through). SubmitAndWait consults
// this to force the CQ busy-wait path instead of WaitQueueBlock:
// in panic/trap context the scheduler is not running and the
// MSI-X completion ISR cannot make forward progress, so blocking
// on the wait queue would wedge the box inside the panic handler
// and silently lose the crash dump. Honoured even when MSI-X is
// bound — matching the contract documented in the header.
constinit bool g_panic_write_active = false;

struct PanicWriteScope
{
    PanicWriteScope() { g_panic_write_active = true; }
    ~PanicWriteScope() { g_panic_write_active = false; }
};

// Submit one command into `q` and poll its completion. `entry.cdw0`
// must carry opcode; this helper fills in CID and returns true iff
// the completion status field is zero. On failure the split SC/SCT
// fields are logged so a real-disk error is triageable from the
// boot log alone. Poll deadline is driven by CAP.TO (via HPET) with
// a pause-count fallback for hosts that missed HPET init.
// Holds `q.lock` for the submit->complete window, EXCEPT in panic
// context.
//
// Skipping it there is deliberate and necessary, not a shortcut:
// PanicBroadcastNmi has already halted every peer CPU, so there is no
// concurrency left to guard against; the scheduler is not running, so a
// sleeping mutex could never be acquired; and if some task happened to
// hold this lock when the box panicked, waiting for it would wedge the
// handler and silently lose the crash dump — the exact failure
// g_panic_write_active exists to prevent on the completion path.
struct QueueSubmitScope
{
    sched::Mutex* m;
    bool held;

    explicit QueueSubmitScope(sched::Mutex& mu) : m(&mu), held(!g_panic_write_active)
    {
        if (held)
            sched::MutexLock(m);
    }
    ~QueueSubmitScope()
    {
        if (held)
            sched::MutexUnlock(m);
    }
    QueueSubmitScope(const QueueSubmitScope&) = delete;
    QueueSubmitScope& operator=(const QueueSubmitScope&) = delete;
};

bool SubmitAndWait(Queue& q, SqEntry entry)
{
    // Covers slot claim, the 12 field stores, the doorbell, and the
    // completion poll — the whole sequence must be atomic with respect
    // to another submitter or the queue state desynchronises.
    QueueSubmitScope guard(q.lock);

    if (q.sq == nullptr || q.cq == nullptr || q.entries == 0 || g_ctrl.mmio == nullptr ||
        (q.id != 0 && !__atomic_load_n(&g_ctrl.online, __ATOMIC_ACQUIRE)))
    {
        return false;
    }

    const u16 cid = static_cast<u16>(__atomic_fetch_add(&g_ctrl.next_cid, 1u, __ATOMIC_RELAXED) & 0xFFFFu);
    // Preserve caller-supplied opcode; fuse = 0; CID in upper 16.
    entry.cdw0 = (entry.cdw0 & 0x0000FFFFu) | (static_cast<u32>(cid) << 16);

    const u32 tail = q.sq_tail;
    // Field-by-field to satisfy volatile — no implicit volatile
    // assignment operator. Each write is a single 32/64-bit MMIO
    // store, which is what the device expects anyway.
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
    const u32 new_tail = (tail + 1) % q.entries;
    q.sq_tail = new_tail;
    // Ensure every SQ-entry store above is globally visible BEFORE
    // the doorbell write below. Without this fence, real-hardware
    // NVMe controllers (Samsung, WD/SanDisk) routinely fetch a
    // half-written SQ entry and either error out or DMA garbage —
    // QEMU TCG silently allows the out-of-order behaviour, which is
    // why the missing barrier didn't show up earlier.
    asm volatile("sfence" ::: "memory");
    *SqTailDoorbell(q.id) = new_tail;

    // Poll the CQ slot at cq_head until its phase flips. CAP.TO is
    // the spec-defined worst-case command completion time; add a
    // 500 ms cushion the same way WaitReady does.
    const bool have_hpet = HpetOnline();
    const u64 budget_ms = g_ctrl.cap_to_ms + 500;
    const u64 deadline = have_hpet ? HpetDeadlineMs(budget_ms) : 0;
    const u32 head = q.cq_head;
    volatile CqEntry& cq_slot = q.cq[head];
    u64 pause_iters = 0;
    for (;;)
    {
        const u32 dw3 = cq_slot.cid_phase_status;
        const u32 phase = (dw3 >> 16) & 0x1;
        if (phase == q.expected_phase)
        {
            const u32 status_full = (dw3 >> 17) & 0x7FFF;
            // Decode per NVMe spec §4.6.1:
            //   SC  = bits 0..7  (status code)
            //   SCT = bits 8..10 (status code type)
            //   M   = bit 13     (more)
            //   DNR = bit 14     (do not retry)
            const u32 sc = status_full & 0xFF;
            const u32 sct = (status_full >> 8) & 0x7;
            const u32 new_head = (head + 1) % q.entries;
            q.cq_head = new_head;
            if (new_head == 0)
            {
                q.expected_phase ^= 1;
            }
            *CqHeadDoorbell(q.id) = new_head;
            if (status_full != 0)
            {
                // Surface both the (sct, sc) pair AND the human-readable
                // status name + the opcode name. A reader who's never
                // memorised the NVMe spec figures sees "Internal Error"
                // / "LBA Out of Range" / "Invalid Opcode" instead of
                // chasing down `sct=0 sc=6` in a PDF.
                const u8 op = static_cast<u8>(entry.cdw0 & 0xFFu);
                const bool is_admin = (q.id == 0);
                core::LogWith2Values(core::LogLevel::Error, "drivers/nvme", "command failed", "sct",
                                     static_cast<u64>(sct), "sc", static_cast<u64>(sc));
                core::LogWithString(core::LogLevel::Error, "drivers/nvme", "  status", "name",
                                    NvmeStatusName(static_cast<u8>(sct), static_cast<u8>(sc)));
                core::LogWithString(core::LogLevel::Error, "drivers/nvme", "  opcode", "name",
                                    NvmeOpcodeName(is_admin ? 0 : 1, op));
                return false;
            }
            return true;
        }
        // Still pending. Before paying the deadline check, ask whether
        // the controller is even still there. A surprise-removed NVMe
        // device never writes the CQ phase bit (the CQ lives in host
        // RAM the absent device can't reach), so without this the loop
        // would burn the full CAP.TO+500 ms budget on EVERY I/O to a
        // yanked drive, and the controller would stay marked online.
        // CSTS is MMIO: it reads all-ones once the BAR decode is gone
        // and latches CFS on a fatal internal error — either means
        // "stop polling, fail fast forever". The normal fast-completion
        // path above returns before reaching this read, so a healthy
        // controller never pays for it.
        const u32 csts = Reg32(kRegCsts);
        if (NvmeCstsGone(csts))
        {
            NvmeMarkGone(csts);
            return false;
        }
        if (have_hpet)
        {
            if (HpetDeadlinePassed(deadline))
            {
                core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "completion timed out (ms)", budget_ms);
                return false;
            }
        }
        else if (++pause_iters >= kFallbackPauseBudget)
        {
            core::Log(core::LogLevel::Error, "drivers/nvme", "completion timed out (no HPET)");
            return false;
        }

        // When MSI-X is bound AND we're on the I/O queue, block on
        // the IRQ-signalled wait queue instead of burning CPU. The
        // admin queue stays strictly polled — it's only used for
        // bring-up, and blocking on a wait queue before the task
        // scheduler is fully running would deadlock. The phase
        // re-check under Cli is a fast path only: it skips the
        // deschedule when the completion landed while we were
        // deciding. It is NOT a lost-wakeup guard — the completion
        // ISR runs on whichever CPU the MSI-X vector is routed to,
        // so Cli on this CPU excludes nothing on SMP, and a wake
        // landing between the re-check and the enqueue inside the
        // block would find an empty queue. Hence the wait is TIMED:
        // an untimed block would sleep forever on a live controller,
        // and because it never returns, the CSTS surprise-removal
        // escape and the CAP.TO+500 ms deadline above would never
        // get to run again either. A timeout wake costs one tick and
        // is a free retry — this loop re-reads the phase bit, CSTS
        // and the deadline on every iteration — so the return value
        // carries nothing we don't re-derive.
        // Panic-time writes must NEVER block here: the scheduler is
        // not running and the completion ISR cannot wake us, so we
        // fall through to the CpuPause() busy-wait path instead.
        if (g_ctrl.irq_vector != 0 && q.id != 0 && !g_panic_write_active)
        {
            duetos::arch::Cli();
            const u32 dw3_recheck = cq_slot.cid_phase_status;
            const u32 phase_recheck = (dw3_recheck >> 16) & 0x1;
            if (phase_recheck == q.expected_phase)
            {
                duetos::arch::Sti();
                continue;
            }
            // TIMED, not untimed: an ISR-woken wait that misses its wake
            // (lost MSI-X completion) would otherwise block forever and
            // defeat this function's own deadline loop.
            duetos::sched::WaitQueueBlockTimeout(&g_ctrl.cq_wait, /*ticks=*/1);
            // Resume IF state is the switching-out peer's, not ours — see the
            // note in virtio_blk.cpp:320-323. Without this, SubmitAndWait
            // returns IRQs-off to the block and VFS layers above it.
            duetos::arch::Sti();
        }
        else
        {
            CpuPause();
        }
    }
}

// --- PCI discovery + controller enable --------------------------------------

const pci::Device* FindNvme()
{
    for (u64 i = 0; i < pci::PciDeviceCount(); ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.class_code == kPciClassMassStorage && d.subclass == kPciSubclassNvm && d.prog_if == kPciProgIfNvme)
        {
            return &d;
        }
    }
    return nullptr;
}

void EnablePciBusMaster(pci::DeviceAddress addr)
{
    // Command register is 16 bits at offset 0x04; Status is 16 bits at 0x06.
    // Read both via PciConfigRead32 so we can write them back together.
    const u32 cmd_status = pci::PciConfigRead32(addr, 0x04);
    const u16 status = static_cast<u16>(cmd_status >> 16);
    u16 cmd = static_cast<u16>(cmd_status & 0xFFFF);
    cmd |= (kPciCmdMmio | kPciCmdBusMaster);
    const u32 updated = static_cast<u32>(cmd) | (static_cast<u32>(status) << 16);
    pci::PciConfigWrite32(addr, 0x04, updated);
}

bool ResetAndEnable(const pci::Device* dev)
{
    // Clear CC.EN, wait for CSTS.RDY = 0.
    const u32 cc_pre = Reg32(kRegCc);
    Reg32(kRegCc) = cc_pre & ~kCcEnable;
    if (!WaitReady(0))
    {
        return false;
    }

    // Allocate admin queues using the per-controller cap derived
    // from CAP.MQES. Fitness self-check first — if the controller
    // reports MQES below our smallest admin queue, we can't bring
    // it up.
    if (g_ctrl.admin_queue_entries < 2)
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "admin queue floor (2 entries) exceeds CAP.MQES+1",
                           g_ctrl.admin_queue_entries);
        return false;
    }
    if (!QueueInit(g_ctrl.admin, g_ctrl.admin_queue_entries, 0))
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "admin queue allocation failed");
        return false;
    }

    // AQA: Admin SQ size in bits 0..11, CQ size in bits 16..27, both 0-based.
    const u32 aqs0 = (g_ctrl.admin_queue_entries - 1) & 0xFFF;
    const u32 aqa = aqs0 | (aqs0 << 16);
    Reg32(kRegAqa) = aqa;
    Reg64(kRegAsq) = g_ctrl.admin.sq_phys;
    Reg64(kRegAcq) = g_ctrl.admin.cq_phys;

    // CC: MPS = host page size encoding (0 for 4 KiB), CSS = 000
    // (NVM command set), AMS = 000 (round robin), IOSQES = 6
    // (64 bytes, log2), IOCQES = 4 (16 bytes, log2), EN = 1.
    u32 cc = 0;
    cc |= (kHostMpsEncoding & 0xF) << 7;
    cc |= (6U << 16); // IOSQES
    cc |= (4U << 20); // IOCQES
    cc |= kCcEnable;
    Reg32(kRegCc) = cc;

    if (!WaitReady(kCstsReady))
    {
        return false;
    }

    core::Log(core::LogLevel::Info, "drivers/nvme", "controller enabled");
    (void)dev;
    return true;
}

// --- Identify + I/O queue creation ------------------------------------------

bool IdentifyController()
{
    const mm::PhysAddr buf = AllocZeroedPage();
    if (buf == 0)
    {
        // No backing page for the IDENTIFY data buffer — driver
        // can't continue without controller metadata (LBA size,
        // namespace count, vendor capabilities). Surface via klog
        // so a panic-time replay carries the OOM cause.
        KLOG_ERROR("drivers/nvme", "IDENTIFY buffer page allocation failed");
        return false;
    }
    SqEntry e{};
    e.cdw0 = kAdminOpIdentify;
    e.nsid = 0;
    e.prp1 = buf;
    e.cdw10 = 0x1; // CNS = Identify Controller
    const bool ok = SubmitAndWait(g_ctrl.admin, e);
    if (ok)
    {
        const u8* bytes = static_cast<const u8*>(mm::PhysToVirt(buf));

        // Model number is at byte offset 24, 40 bytes, space-padded
        // ASCII. Copy the first 20 printable chars into a local
        // NUL-terminated buffer and ship it through LogWithString
        // — fixed-width padding stays, non-printables become '.'
        // for safety.
        static char model[21];
        for (u32 i = 0; i < 20; ++i)
        {
            const char c = static_cast<char>(bytes[24 + i]);
            model[i] = (c >= 0x20 && c < 0x7F) ? c : '.';
        }
        model[20] = 0;
        core::LogWithString(core::LogLevel::Info, "drivers/nvme", "identify controller", "model", model);

        // MDTS (byte 77): Maximum Data Transfer Size in units of
        // CAP.MPSMIN pages. 0 == unlimited. We translate to bytes
        // against the HOST page size since that's the unit every
        // I/O caller will care about; MPSMIN and our host page are
        // both 4 KiB when validation passed, so the translation is
        // a pass-through. A controller with MPSMIN > 0 that still
        // accepted enable is a contradiction, so we'd refuse it
        // further down the init path.
        const u8 mdts = bytes[77];
        g_ctrl.mdts_max_bytes = (mdts == 0) ? 0 : (mm::kPageSize << mdts);
        core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "MDTS max bytes (0=unlimited)", g_ctrl.mdts_max_bytes);
    }
    mm::FreeFrame(buf);
    return ok;
}

u32 IdentifyActiveNamespaceList(u32* out_nsids, u32 cap)
{
    const mm::PhysAddr buf = AllocZeroedPage();
    if (buf == 0)
    {
        return 0u;
    }
    SqEntry e{};
    e.cdw0 = kAdminOpIdentify;
    e.nsid = 0u;
    e.prp1 = buf;
    e.cdw10 = kNvmeCnsActiveNsList; // CNS = Active Namespace ID List (0x02)
    u32 found = 0u;
    if (SubmitAndWait(g_ctrl.admin, e))
    {
        const u8* bytes = static_cast<const u8*>(mm::PhysToVirt(buf));
        found = NvmeParseActiveNamespaceList(bytes, out_nsids, cap);
    }
    mm::FreeFrame(buf);
    return found;
}

bool IdentifyNamespace(u32 nsid, NvmeNamespaceDesc* out)
{
    if (nsid == 0u || out == nullptr)
    {
        return false;
    }
    const mm::PhysAddr buf = AllocZeroedPage();
    if (buf == 0)
    {
        return false;
    }
    SqEntry e{};
    e.cdw0 = kAdminOpIdentify;
    e.nsid = nsid;
    e.prp1 = buf;
    e.cdw10 = kNvmeCnsIdentifyNs; // CNS = Identify Namespace (0x00)
    const bool cmd_ok = SubmitAndWait(g_ctrl.admin, e);
    bool parsed = false;
    if (cmd_ok)
    {
        const u8* bytes = static_cast<const u8*>(mm::PhysToVirt(buf));
        parsed = NvmeParseIdentifyNamespace(nsid, bytes, out);
    }
    mm::FreeFrame(buf);
    return parsed;
}

bool EnumerateNamespaces()
{
    g_ctrl.ns_count = 0u;
    g_ctrl.ns_sector_count = 0u;
    g_ctrl.ns_sector_size = 0u;
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        g_ctrl.namespaces[i] = NvmeNamespaceDesc{};
        g_ctrl.ns_cookies[i] = NvmeNsCookie{i, 0u};
        g_ctrl.ns_block_handles[i] = kBlockHandleInvalid;
    }

    u32 candidate_nsids[kNvmeMaxNamespaces] = {};
    u32 candidate_count = IdentifyActiveNamespaceList(candidate_nsids, kNvmeMaxNamespaces);
    bool used_fallback = false;
    if (candidate_count == 0u)
    {
        // Older / minimal controllers (or NVMe 1.0 silicon) may reject CNS=0x02
        // or return an empty list; fall back cleanly to namespace 1.
        candidate_nsids[0] = 1u;
        candidate_count = 1u;
        used_fallback = true;
    }

    for (u32 i = 0u; i < candidate_count && g_ctrl.ns_count < kNvmeMaxNamespaces; ++i)
    {
        NvmeNamespaceDesc desc{};
        if (!IdentifyNamespace(candidate_nsids[i], &desc))
        {
            continue;
        }
        const u32 slot = g_ctrl.ns_count;
        g_ctrl.namespaces[slot] = desc;
        g_ctrl.ns_cookies[slot] = NvmeNsCookie{slot, desc.nsid};
        g_ctrl.ns_block_handles[slot] = kBlockHandleInvalid;
        ++g_ctrl.ns_count;
        core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "namespace geometry", "nsid", desc.nsid, "sectors",
                             desc.sector_count);
        core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "  format", "bytes/sec", desc.sector_size,
                             "meta_bytes", desc.metadata_bytes);
    }

    // If CNS=0x02 returned NSIDs that all failed Identify, try NSID=1 once.
    if (g_ctrl.ns_count == 0u && !used_fallback)
    {
        NvmeNamespaceDesc desc{};
        if (IdentifyNamespace(1u, &desc))
        {
            g_ctrl.namespaces[0] = desc;
            g_ctrl.ns_cookies[0] = NvmeNsCookie{0u, desc.nsid};
            g_ctrl.ns_block_handles[0] = kBlockHandleInvalid;
            g_ctrl.ns_count = 1u;
            core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "fallback namespace 1 geometry", "sectors",
                                 desc.sector_count, "bytes/sec", desc.sector_size);
        }
    }

    if (g_ctrl.ns_count == 0u)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "no active namespaces discovered");
        return false;
    }

    g_ctrl.ns_sector_count = g_ctrl.namespaces[0].sector_count;
    g_ctrl.ns_sector_size = g_ctrl.namespaces[0].sector_size;
    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "active namespaces enumerated", g_ctrl.ns_count);
    return true;
}

// MSI-X IRQ handler. Hardware asserts the vector whenever an
// entry lands on the I/O CQ with its phase bit flipped; the
// handler's only job is to wake any task blocked in
// SubmitAndWait. Acknowledgement happens on the CQ side via the
// head-doorbell write the completion-processing path already
// does. NVMe has no device-level "IRQ pending" register to clear
// (unlike xHCI's IMAN.IP); the head-doorbell + CQ phase bits are
// the only state.
void NvmeIrqHandler()
{
    duetos::sched::WaitQueueWakeOne(&g_ctrl.cq_wait);
}

bool CreateIoQueues()
{
    if (g_ctrl.io_queue_entries < 2)
    {
        core::LogWithValue(core::LogLevel::Error, "drivers/nvme", "I/O queue floor (2 entries) exceeds CAP.MQES+1",
                           g_ctrl.io_queue_entries);
        return false;
    }
    if (!QueueInit(g_ctrl.io, g_ctrl.io_queue_entries, 1))
    {
        return false;
    }

    const u32 qs0 = (g_ctrl.io_queue_entries - 1) & 0xFFFF;

    // Create I/O CQ first — the SQ references it.
    SqEntry cq_cmd{};
    cq_cmd.cdw0 = kAdminOpCreateCq;
    cq_cmd.prp1 = g_ctrl.io.cq_phys;
    // DW10: bits 0..15 = QID, bits 16..31 = Queue Size (0-based).
    cq_cmd.cdw10 = (1 & 0xFFFF) | (qs0 << 16);
    // DW11: bit 0 = PC (physically contiguous); bit 1 = IEN
    // (Interrupt Enable); bits 16..31 = IV (Interrupt Vector,
    // index into the MSI-X table we programmed). Arm IEN + IV=0
    // only when we successfully bound a vector; otherwise leave
    // IEN clear so the controller never generates MSIs we can't
    // receive.
    cq_cmd.cdw11 = 0x1;
    if (g_ctrl.irq_vector != 0)
    {
        cq_cmd.cdw11 |= (1u << 1); // IEN
        // IV already 0 (we use MSI-X table entry 0).
    }
    if (!SubmitAndWait(g_ctrl.admin, cq_cmd))
    {
        return false;
    }

    SqEntry sq_cmd{};
    sq_cmd.cdw0 = kAdminOpCreateSq;
    sq_cmd.prp1 = g_ctrl.io.sq_phys;
    sq_cmd.cdw10 = (1 & 0xFFFF) | (qs0 << 16);
    // DW11: bit 0 = PC, bits 16..31 = CQID = 1.
    sq_cmd.cdw11 = 0x1 | (1U << 16);
    if (!SubmitAndWait(g_ctrl.admin, sq_cmd))
    {
        return false;
    }

    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "I/O queue pair online (qid=1), entries",
                       g_ctrl.io_queue_entries);
    return true;
}

// --- BlockDevice vtable -----------------------------------------------------

// Build PRP1 / PRP2 for a staging-buffer-backed transfer of
// `byte_count` bytes. The staging buffer is always page-aligned, so
// PRP1 is the staging base and PRP2 either references a second page
// directly (two-page transfers) or a PRP list page populated with
// each remaining page's physical address. The PRP list is single-
// level — one 4 KiB page holds 512 entries, reaching 2 MiB of
// payload past PRP1, well above our 16-page (64 KiB) staging cap.
void BuildPrp(u32 byte_count, u64* prp1_out, u64* prp2_out)
{
    const u64 base = g_ctrl.io_buf_phys;
    if (byte_count <= mm::kPageSize)
    {
        *prp1_out = base;
        *prp2_out = 0;
        return;
    }
    if (byte_count <= 2 * mm::kPageSize)
    {
        *prp1_out = base;
        *prp2_out = base + mm::kPageSize;
        return;
    }
    // 3+ pages — use the PRP list. List entries cover pages 2..N-1
    // (0-indexed). Page 0 goes in PRP1; each subsequent page's
    // physical address lands in prp_list[i-1].
    const u32 page_count = (byte_count + mm::kPageSize - 1) / mm::kPageSize;
    *prp1_out = base;
    *prp2_out = g_ctrl.prp_list_phys;
    for (u32 i = 1; i < page_count; ++i)
    {
        g_ctrl.prp_list_virt[i - 1] = base + static_cast<u64>(i) * mm::kPageSize;
    }
}

bool ResolveNsCookie(void* cookie, NvmeNamespaceDesc* out_ns)
{
    if (cookie == nullptr || out_ns == nullptr)
    {
        return false;
    }
    const auto* ns_cookie = static_cast<const NvmeNsCookie*>(cookie);
    const u32 slot = ns_cookie->slot_idx;
    if (slot >= g_ctrl.ns_count || slot >= kNvmeMaxNamespaces)
    {
        return false;
    }
    const NvmeNamespaceDesc& ns = g_ctrl.namespaces[slot];
    if (!ns.active || ns.nsid == 0u || ns.nsid != ns_cookie->nsid || ns.sector_size == 0u || ns.sector_count == 0u)
    {
        return false;
    }
    *out_ns = ns;
    return true;
}

i32 NvmeDoIo(const NvmeNamespaceDesc& ns, bool write, u64 lba, u32 count, void* user_buf)
{
    NvmeIoFlightScope flight;
    if (count == 0u)
    {
        return -1;
    }
    if (!__atomic_load_n(&g_ctrl.online, __ATOMIC_SEQ_CST))
    {
        return -1;
    }
    // Caller-supplied buffer is required for non-zero counts. A null
    // here would silently dereference inside the copy loops below.
    if (user_buf == nullptr)
    {
        return -1;
    }
    const u32 ss = ns.sector_size;
    // ns.sector_size is validated during EnumerateNamespaces and
    // should never be zero on an `online` controller. Guard rather
    // than divide-by-zero.
    if (ss == 0u || ns.nsid == 0u)
    {
        return -1;
    }
    // LBA range check: the namespace exposes a finite set of LBAs;
    // a request that runs off the end is a caller bug. Without this
    // guard we'd happily issue an out-of-range NVMe Read/Write and
    // the controller would either reject (best case) or return
    // garbage from outside the namespace.
    const u64 last_lba = lba + (count - 1u);
    if (last_lba < lba || last_lba >= ns.sector_count)
    {
        return -1;
    }
    // Per-command cap is the lesser of our staging-buffer size and
    // the controller's MDTS (when set). Callers doing larger I/O
    // must loop over this limit — the block layer already does.
    u32 per_cmd_bytes = kIoBufBytes;
    if (g_ctrl.mdts_max_bytes != 0 && g_ctrl.mdts_max_bytes < per_cmd_bytes)
    {
        per_cmd_bytes = g_ctrl.mdts_max_bytes;
    }
    const u32 per_cmd_max_sectors = per_cmd_bytes / ss;
    if (per_cmd_max_sectors == 0 || count > per_cmd_max_sectors)
    {
        return -1;
    }

    auto* bytes = static_cast<u8*>(user_buf);
    const u64 total_bytes = static_cast<u64>(count) * ss;

    // Serialise access to the controller's shared staging buffer + PRP list
    // across SMP callers so concurrent Read/Write requests cannot overwrite
    // each other's DMA payload or PRP entries.
    QueueSubmitScope staging_guard(g_ctrl.staging_lock);
    if (!g_ctrl.online || g_ctrl.io_buf_virt == nullptr || g_ctrl.prp_list_virt == nullptr)
    {
        return -1;
    }

    if (write)
    {
        for (u64 i = 0; i < total_bytes; ++i)
            g_ctrl.io_buf_virt[i] = bytes[i];
    }

    u64 prp1 = 0;
    u64 prp2 = 0;
    BuildPrp(static_cast<u32>(total_bytes), &prp1, &prp2);

    SqEntry e{};
    e.cdw0 = write ? kIoOpWrite : kIoOpRead;
    e.nsid = ns.nsid;
    e.prp1 = prp1;
    e.prp2 = prp2;
    // DW10/11: SLBA low/high.
    e.cdw10 = static_cast<u32>(lba & 0xFFFFFFFFu);
    e.cdw11 = static_cast<u32>((lba >> 32) & 0xFFFFFFFFu);
    // DW12: NLB (0-based) in bits 0..15. FUA/LR flags zero.
    e.cdw12 = (count - 1u) & 0xFFFFu;

    if (!SubmitAndWait(g_ctrl.io, e))
    {
        return -1;
    }

    if (!write)
    {
        for (u64 i = 0; i < total_bytes; ++i)
            bytes[i] = g_ctrl.io_buf_virt[i];
    }
    return 0;
}

i32 NvmeBlockRead(void* cookie, u64 lba, u32 count, void* buf)
{
    KDBG_2V(Storage, "drivers/nvme", "NvmeBlockRead", "lba", lba, "count", count);
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ns))
    {
        return -1;
    }
    return NvmeDoIo(ns, /*write=*/false, lba, count, buf);
}

i32 NvmeBlockWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    KDBG_2V(Storage, "drivers/nvme", "NvmeBlockWrite", "lba", lba, "count", count);
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ns))
    {
        return -1;
    }
    return NvmeDoIo(ns, /*write=*/true, lba, count, const_cast<void*>(buf));
}

// NVMe Flush — commits the controller's volatile write cache to
// non-volatile media for the given namespace. NVMe Base Spec §5.2.
// VWC=0 controllers are required to complete this successfully as
// a no-op, so the host is always free to issue it unconditionally.
// Without this, every BlockDeviceFlush() the FS layer issues
// returns success without any data actually durable on the drive —
// power-loss between an FS-level commit and the next dependent
// write loses the commit (FAT32 dirent + cluster chain split, etc.).
i32 NvmeBlockFlush(void* cookie)
{
    KDBG(Storage, "drivers/nvme", "NvmeBlockFlush");
    NvmeIoFlightScope flight;
    if (!__atomic_load_n(&g_ctrl.online, __ATOMIC_SEQ_CST))
        return -1;
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ns))
        return -1;

    SqEntry e{};
    e.cdw0 = kIoOpFlush;
    e.nsid = ns.nsid;
    // Flush takes no data transfer — PRP1/PRP2 unused. CDW10..15
    // ignored by Flush per §5.2.
    if (!SubmitAndWait(g_ctrl.io, e))
    {
        return -1;
    }
    return 0;
}

// NVMe Dataset Management Deallocate (TRIM). Submits one DSM
// command (opcode 0x09) with the AD bit set and a single
// 16-byte range descriptor describing [lba, lba+count). NVMe
// Base Spec §5.5. The range list lives in a DMA-coherent page;
// v0 issues one range per call (no coalescing) because the
// FAT cluster allocator already frees small contiguous runs
// and the per-command setup cost is dominated by the
// SubmitAndWait round trip rather than the range count.
i32 NvmeBlockDiscard(void* cookie, u64 lba, u32 count)
{
    KDBG_2V(Storage, "drivers/nvme", "NvmeBlockDiscard", "lba", lba, "count", count);
    NvmeIoFlightScope flight;
    if (!__atomic_load_n(&g_ctrl.online, __ATOMIC_SEQ_CST))
        return -1;
    if (count == 0u)
        return -1;
    NvmeNamespaceDesc ns{};
    if (!ResolveNsCookie(cookie, &ns))
        return -1;
    // NVMe DSM length-in-LBs field is 32-bit; the block layer's
    // u32 count already fits. Guard u64 wrap for paranoia.
    const u64 last = lba + (count - 1u);
    if (last < lba || last >= ns.sector_count)
        return -1;

    // Borrow one frame from the page allocator for the range
    // descriptor list. v0 issues one descriptor; the rest of the
    // page stays zero (which the spec allows — only NR+1
    // descriptors are consulted).
    const mm::PhysAddr range_phys = AllocZeroedPage();
    if (range_phys == 0)
    {
        KLOG_ERROR("drivers/nvme", "DSM range page allocation failed");
        return -1;
    }
    auto* ranges = static_cast<DsmRange*>(mm::PhysToVirt(range_phys));
    ranges[0].context_attrs = 0;
    ranges[0].length_in_lbs = count;
    ranges[0].starting_lba = lba;

    SqEntry e{};
    e.cdw0 = kIoOpDatasetManagement;
    e.nsid = ns.nsid;
    e.prp1 = range_phys;
    e.prp2 = 0;
    // CDW10: NR = Number of Ranges − 1.
    e.cdw10 = 0; // one range
    // CDW11: AD bit set = Deallocate hint.
    e.cdw11 = kDsmAttrDeallocate;

    const bool ok = SubmitAndWait(g_ctrl.io, e);
    mm::FreeFrame(range_phys);
    return ok ? 0 : -1;
}

// Panic-time write surface — see header for the full rationale.
// All state lives in `g_ctrl` (already-allocated DMA queues +
// staging buffer); no allocations along the way; busy-waits on
// the CQ phase tag inside SubmitAndWait. Callable from panic /
// trap context.
constinit bool g_panic_last_ok = false;
constinit u64 g_panic_last_bytes = 0;

constinit const BlockOps kNvmeBlockOps = {
    /*.read = */ &NvmeBlockRead,
    /*.write = */ &NvmeBlockWrite,
    /*.flush = */ &NvmeBlockFlush,
    /*.discard = */ &NvmeBlockDiscard,
};

bool RegisterAsBlockDevice()
{
    // Contiguous 16-page staging buffer so PRP list entries point
    // at consecutive physical pages without per-page allocation.
    auto stage_phys_r = mm::AllocateContiguousFrames(kIoBufPages);
    if (!stage_phys_r)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "contiguous staging buffer allocation failed");
        return false;
    }
    const mm::PhysAddr stage_phys = stage_phys_r.value();
    g_ctrl.io_buf_phys = stage_phys;
    g_ctrl.io_buf_virt = static_cast<u8*>(mm::PhysToVirt(stage_phys));
    for (u64 i = 0; i < kIoBufBytes; ++i)
        g_ctrl.io_buf_virt[i] = 0;

    // One PRP list page. Entries are written on demand by BuildPrp,
    // but the backing page has to exist up-front because its
    // physical address is what we hand the controller.
    const mm::PhysAddr list_phys = AllocZeroedPage();
    if (list_phys == 0)
    {
        mm::FreeContiguousFrames(stage_phys, kIoBufPages);
        core::Log(core::LogLevel::Error, "drivers/nvme", "PRP list page allocation failed");
        return false;
    }
    g_ctrl.prp_list_phys = list_phys;
    g_ctrl.prp_list_virt = static_cast<u64*>(mm::PhysToVirt(list_phys));

    u32 registered = 0u;
    for (u32 slot = 0u; slot < g_ctrl.ns_count && slot < kNvmeMaxNamespaces; ++slot)
    {
        BlockDesc desc{};
        desc.name = kNvmeNsNames[slot];
        desc.ops = &kNvmeBlockOps;
        desc.cookie = &g_ctrl.ns_cookies[slot];
        desc.sector_size = g_ctrl.namespaces[slot].sector_size;
        desc.sector_count = g_ctrl.namespaces[slot].sector_count;
        const u32 h = BlockDeviceRegister(desc);
        if (h == kBlockHandleInvalid)
        {
            if (slot == 0u)
            {
                mm::FreeContiguousFrames(stage_phys, kIoBufPages);
                mm::FreeFrame(list_phys);
                g_ctrl.io_buf_phys = 0;
                g_ctrl.io_buf_virt = nullptr;
                g_ctrl.prp_list_phys = 0;
                g_ctrl.prp_list_virt = nullptr;
                return false;
            }
            core::LogWithValue(core::LogLevel::Warn, "drivers/nvme",
                               "block registry full; truncating additional NVMe namespaces at slot", slot);
            for (u32 rem = slot; rem < kNvmeMaxNamespaces; ++rem)
            {
                g_ctrl.namespaces[rem].active = false;
                g_ctrl.ns_block_handles[rem] = kBlockHandleInvalid;
            }
            break;
        }
        g_ctrl.ns_block_handles[slot] = h;
        ++registered;
    }
    g_ctrl.ns_count = registered;
    g_ctrl.block_handle = g_ctrl.ns_block_handles[0];
    return registered > 0u;
}

// Walk a byte buffer through NvmeDoIo in per-command chunks
// bounded by the staging buffer + MDTS. Each chunk goes through
// the same polled completion path the regular block-layer write
// uses, with no logging on the hot path so a panic-time caller
// doesn't pay for klog re-entry. Returns the number of bytes
// successfully landed; sets the global ok flag.
u64 PanicWriteChunked(u64 base_lba, const u8* bytes, u64 len)
{
    // Force SubmitAndWait onto the busy-wait completion path for
    // every command issued under this call, regardless of return
    // point (RAII so the early-return ladder below can't leak the
    // flag set).
    PanicWriteScope panic_scope;
    g_panic_last_ok = false;
    g_panic_last_bytes = 0;
    if (!g_ctrl.online || g_ctrl.ns_count == 0u || !g_ctrl.namespaces[0].active || bytes == nullptr || len == 0)
    {
        return 0;
    }
    const u32 ss = g_ctrl.ns_sector_size;
    if (ss == 0)
    {
        return 0;
    }
    u32 per_cmd_bytes = kIoBufBytes;
    if (g_ctrl.mdts_max_bytes != 0 && g_ctrl.mdts_max_bytes < per_cmd_bytes)
    {
        per_cmd_bytes = g_ctrl.mdts_max_bytes;
    }
    const u32 per_cmd_max_sectors = per_cmd_bytes / ss;
    if (per_cmd_max_sectors == 0)
    {
        return 0;
    }

    u64 written = 0;
    u64 cur_lba = base_lba;
    // The reserved region's bounds, beyond which a write would
    // wrap into a different namespace area. NvmeDumpReservedLba
    // consults GPT for a recorded reservation; sector_count comes
    // from that same owned GPT entry. There is no namespace-tail fallback.
    const u64 reserved_first = NvmeDumpReservedLba();
    if (reserved_first == 0)
    {
        return 0;
    }
    u64 reserved_count = kNvmeDumpReservedSectors;
    {
        u64 gpt_first = 0;
        u64 gpt_count = 0;
        if (fs::gpt::GptFindCrashDumpRegion(g_ctrl.block_handle, &gpt_first, &gpt_count) && gpt_first == reserved_first)
        {
            reserved_count = gpt_count;
        }
    }
    const u64 reserved_last = reserved_first + reserved_count;
    if (cur_lba < reserved_first || cur_lba >= reserved_last)
    {
        return 0;
    }

    while (written < len)
    {
        const u64 chunk_bytes_raw = len - written;
        const u32 chunk_bytes = chunk_bytes_raw > per_cmd_bytes ? per_cmd_bytes : static_cast<u32>(chunk_bytes_raw);
        // Round the chunk up to a sector boundary so the controller
        // accepts the count. The trailing bytes of the staging
        // buffer past the real payload stay zero (the static buffer
        // is BSS-initialised) — fine for a crash dump tail since
        // the file's stream directory bounds the meaningful range.
        const u32 sectors = (chunk_bytes + ss - 1) / ss;
        if (sectors == 0)
        {
            break;
        }
        const u32 padded_bytes = sectors * ss;
        if (cur_lba + sectors > reserved_last)
        {
            break;
        }
        // Zero the staging buffer so any padding past the real
        // payload doesn't leak whatever the previous chunk left
        // behind.
        for (u32 i = 0; i < padded_bytes; ++i)
        {
            g_ctrl.io_buf_virt[i] = 0;
        }
        // NvmeDoIo memcpys from the user buffer into the staging
        // buffer; pass it the source range we want.
        const i32 rc =
            NvmeDoIo(g_ctrl.namespaces[0], /*write=*/true, cur_lba, sectors, const_cast<u8*>(bytes + written));
        if (rc != 0)
        {
            // Partial-write bookkeeping — record what landed,
            // even if the caller treats it as failure overall.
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

} // namespace

bool NvmeAvailable()
{
    return g_ctrl.online && g_ctrl.ns_count > 0u && g_ctrl.ns_sector_size != 0u && g_ctrl.ns_sector_count != 0u;
}

u32 NvmeBlockHandle()
{
    return NvmeBlockHandleAt(0u);
}

u32 NvmeNamespaceSectorSize()
{
    return (g_ctrl.online && g_ctrl.ns_count > 0u) ? g_ctrl.namespaces[0].sector_size : 0u;
}

u64 NvmeNamespaceSectorCount()
{
    return (g_ctrl.online && g_ctrl.ns_count > 0u) ? g_ctrl.namespaces[0].sector_count : 0u;
}

u32 NvmeNamespaceCount()
{
    return g_ctrl.online ? g_ctrl.ns_count : 0u;
}

const NvmeNamespaceDesc* NvmeNamespaceInfo(u32 idx)
{
    if (!g_ctrl.online || idx >= g_ctrl.ns_count || idx >= kNvmeMaxNamespaces)
    {
        return nullptr;
    }
    return &g_ctrl.namespaces[idx];
}

u32 NvmeBlockHandleAt(u32 idx)
{
    if (!g_ctrl.online || idx >= g_ctrl.ns_count || idx >= kNvmeMaxNamespaces)
    {
        return kBlockHandleInvalid;
    }
    return g_ctrl.ns_block_handles[idx];
}

u64 NvmeDumpReservedLba()
{
    if (!NvmeAvailable())
    {
        return 0;
    }
    // Crash-dump persistence writes ONLY into a GPT region DuetOS
    // positively owns — a partition the installer laid with
    // kDuetCrashDumpTypeGuid. There is deliberately NO "last N sectors
    // of the namespace" fallback: on a disk DuetOS didn't partition
    // (e.g. a laptop's internal SSD with Windows installed) the
    // namespace tail holds the user's data and the backup GPT, and a
    // crash dump written there corrupts the partition table. No owned,
    // sane region → 0 → the panic path skips the disk write entirely
    // (the serial/debugcon copy of the dump still emits).
    u64 gpt_first = 0;
    u64 gpt_count = 0;
    if (!fs::gpt::GptFindCrashDumpRegion(g_ctrl.block_handle, &gpt_first, &gpt_count))
    {
        return 0;
    }
    if (!fs::gpt::GptCrashDumpRegionSane(gpt_first, gpt_count, g_ctrl.ns_sector_count, kNvmeDumpReservedSectors))
    {
        return 0;
    }
    return gpt_first;
}

bool NvmePanicWriteDump(const u8* bytes, u64 len)
{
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
    // Cap the write at HALF the reserved region size — the fix
    // journal owns the back half. Splitting at half lets both
    // panic writers coexist without a new reservation entry in
    // the partition table; minidump payloads at v0 are well
    // under 2 MiB.
    const u64 reserved_bytes = u64(kNvmeDumpReservedSectors / 2) * g_ctrl.ns_sector_size;
    const u64 capped_len = (len > reserved_bytes) ? reserved_bytes : len;
    const u64 written = PanicWriteChunked(lba, bytes, capped_len);
    // Compare against what was actually attempted (capped_len), not
    // the uncapped len: an oversize-but-fully-persisted dump (len >
    // reserved_bytes) writes capped_len bytes successfully and must
    // report success, or the crash-dump caller falls back as if the
    // persist failed.
    return written == capped_len;
}

u64 NvmeFixJournalReservedLba()
{
    const u64 base = NvmeDumpReservedLba();
    if (base == 0)
        return 0;
    // Second half of the reserved region. 8192 sectors total →
    // 4096 sectors offset = 2 MiB into the reservation.
    return base + (kNvmeDumpReservedSectors / 2);
}

bool NvmePanicWriteFixJournal(const u8* bytes, u64 len)
{
    if (!NvmeAvailable())
    {
        // Don't clobber the minidump's last_ok / last_bytes
        // bookkeeping — those reflect the minidump path. The
        // fix-journal write either lands or doesn't; the
        // caller's bookkeeping is separate (FixJournalGetStats).
        return false;
    }
    const u64 lba = NvmeFixJournalReservedLba();
    if (lba == 0)
    {
        return false;
    }
    const u64 reserved_bytes = u64(kNvmeDumpReservedSectors / 2) * g_ctrl.ns_sector_size;
    const u64 capped_len = (len > reserved_bytes) ? reserved_bytes : len;
    // PanicWriteChunked sets g_panic_last_*; we restore them so
    // the minidump caller's view of NvmePanicWriteSucceededLast
    // isn't disturbed by our piggyback write.
    const bool prev_ok = g_panic_last_ok;
    const u64 prev_bytes = g_panic_last_bytes;
    const u64 written = PanicWriteChunked(lba, bytes, capped_len);
    g_panic_last_ok = prev_ok;
    g_panic_last_bytes = prev_bytes;
    // See NvmePanicWriteDump: success is measured against capped_len.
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

void NvmeInit()
{
    KLOG_TRACE_SCOPE("drivers/nvme", "NvmeInit");
    if (g_ctrl.online)
    {
        // Idempotent: a re-init without an intervening
        // NvmeTeardown reuses the existing controller state.
        // The fault-domain restart path runs Teardown first, which
        // clears g_ctrl.online so the next call here actually
        // re-discovers the device.
        return;
    }
    const pci::Device* dev = FindNvme();
    if (dev == nullptr)
    {
        core::Log(core::LogLevel::Info, "drivers/nvme", "no NVMe controller on PCI bus");
        return;
    }
    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "controller found; pci bus", dev->addr.bus);

    EnablePciBusMaster(dev->addr);
    g_ctrl.pci_addr = dev->addr;
    g_ctrl.has_pci_addr = true;

    const pci::Bar bar0 = pci::PciReadBar(dev->addr, 0);
    if (bar0.size == 0 || bar0.is_io)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "BAR0 missing or I/O — not a valid NVMe controller");
        return;
    }

    volatile u8* mmio = nullptr;
    if (g_cached_mmio != nullptr && g_cached_pci_addr.bus == dev->addr.bus &&
        g_cached_pci_addr.device == dev->addr.device && g_cached_pci_addr.function == dev->addr.function &&
        g_cached_bar0_phys == bar0.address && g_cached_bar0_size == bar0.size)
    {
        mmio = g_cached_mmio;
    }
    else
    {
        void* mapped = mm::MapMmio(bar0.address, bar0.size);
        if (mapped == nullptr)
        {
            // Debug: panic. Release: log and skip this controller —
            // the NVMe device just won't be available; storage on
            // other buses (AHCI, USB MSC) keeps working.
            core::DebugPanicOrWarn("drivers/nvme", "MapMmio failed for BAR0");
            return;
        }
        mmio = static_cast<volatile u8*>(mapped);
        g_cached_pci_addr = dev->addr;
        g_cached_bar0_phys = bar0.address;
        g_cached_bar0_size = bar0.size;
        g_cached_mmio = mmio;
    }
    g_ctrl.mmio = mmio;

    g_ctrl.cap = Reg64(kRegCap);
    const u32 vs = Reg32(kRegVs);
    g_ctrl.max_queue_entries = static_cast<u32>((g_ctrl.cap & 0xFFFF) + 1);
    const u32 dstrd = static_cast<u32>((g_ctrl.cap >> 32) & 0xF);
    g_ctrl.doorbell_stride_bytes = 4U << dstrd;
    g_ctrl.cap_to_ms = ((g_ctrl.cap >> 24) & 0xFF) * 500;
    g_ctrl.mps_min = static_cast<u32>((g_ctrl.cap >> 48) & 0xF);
    g_ctrl.mps_max = static_cast<u32>((g_ctrl.cap >> 52) & 0xF);
    g_ctrl.next_cid = 1;

    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "version", vs);
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "capabilities", "max_queue_entries",
                         g_ctrl.max_queue_entries, "doorbell_stride", g_ctrl.doorbell_stride_bytes);
    core::LogWith2Values(core::LogLevel::Info, "drivers/nvme", "page-size support", "mps_min", g_ctrl.mps_min,
                         "mps_max", g_ctrl.mps_max);
    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "timeout (ms)", g_ctrl.cap_to_ms);

    // We run a 4 KiB host page size (MPS encoding 0). The controller
    // must accept that value: MPSMIN <= 0 <= MPSMAX. Any silicon
    // that needs a bigger host page is rejected cleanly rather
    // than producing mysterious CSTS.CFS a few commands later.
    if (g_ctrl.mps_min > kHostMpsEncoding || g_ctrl.mps_max < kHostMpsEncoding)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "controller cannot operate at 4 KiB host page size");
        return;
    }

    // Derive per-controller queue depths. Cap at our compile-time
    // ceilings; clip at MQES when the controller reports a smaller
    // ceiling. The admin queue only services bring-up + occasional
    // namespace/queue commands, so its floor is tiny.
    g_ctrl.admin_queue_entries = kAdminQueueEntriesCap;
    if (g_ctrl.admin_queue_entries > g_ctrl.max_queue_entries)
    {
        g_ctrl.admin_queue_entries = g_ctrl.max_queue_entries;
    }
    g_ctrl.io_queue_entries = kIoQueueEntriesCap;
    if (g_ctrl.io_queue_entries > g_ctrl.max_queue_entries)
    {
        g_ctrl.io_queue_entries = g_ctrl.max_queue_entries;
    }

    if (!ResetAndEnable(dev))
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "reset / enable sequence failed");
        return;
    }

    if (!IdentifyController())
    {
        return;
    }
    if (!EnumerateNamespaces())
    {
        return;
    }
    if (g_ctrl.ns_sector_count == 0 || g_ctrl.ns_sector_size == 0)
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "namespace reports zero geometry");
        return;
    }

    // MSI-X for the I/O CQ — bind BEFORE CreateIoQueues so the
    // Create I/O CQ command can flip IEN=1 with IV=0 from the
    // outset. Failure falls back to polling.
    {
        pci::DeviceAddress pci_addr{};
        pci_addr.bus = dev->addr.bus;
        pci_addr.device = dev->addr.device;
        pci_addr.function = dev->addr.function;
        auto r = pci::PciMsixBindSimple(pci_addr, /*entry_index=*/0, NvmeIrqHandler, &g_ctrl.msix_route);
        if (r.has_value())
        {
            g_ctrl.irq_vector = r.value();
            core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "MSI-X bound vector", g_ctrl.irq_vector);
        }
        else
        {
            core::Log(core::LogLevel::Info, "drivers/nvme", "MSI-X unavailable — polling I/O completion");
        }
    }

    if (!CreateIoQueues())
    {
        return;
    }

    if (!RegisterAsBlockDevice())
    {
        core::Log(core::LogLevel::Error, "drivers/nvme", "block-layer registration failed");
        return;
    }

    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
        g_ctrl.prev_ns_block_handles[i] = g_ctrl.ns_block_handles[i];
    g_ctrl.detached = false;
    __atomic_store_n(&g_ctrl.pending_detach, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ctrl.online, true, __ATOMIC_RELEASE);
    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "online; registered namespaces", g_ctrl.ns_count);
}

void NvmeTeardown()
{
    KLOG_TRACE_SCOPE("drivers/nvme", "NvmeTeardown");
    QueueSubmitScope lifecycle_guard(g_ctrl.lifecycle_lock);
    NvmeLifecycleBusyScope busy_scope;
    // Mark offline first so any concurrent SubmitAndWait /
    // BlockDeviceRead path bails at the !online guard before
    // we yank the queues.
    __atomic_store_n(&g_ctrl.online, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ctrl.pending_detach, false, __ATOMIC_RELEASE);

    // Drain any in-flight I/O or admin callers in canonical lock order
    // (staging_lock -> io.lock -> admin.lock) before quiescing HW and
    // freeing DMA frames; keep the mutex structs intact on teardown.
    QueueSubmitScope staging_guard(g_ctrl.staging_lock);
    QueueSubmitScope io_guard(g_ctrl.io.lock);
    QueueSubmitScope admin_guard(g_ctrl.admin.lock);

    // Unregister all active namespace block handles so the block layer
    // immediately fails any stale handle references and reclaims slots.
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        if (g_ctrl.ns_block_handles[i] != kBlockHandleInvalid)
        {
            (void)BlockDeviceUnregister(g_ctrl.ns_block_handles[i]);
            g_ctrl.ns_block_handles[i] = kBlockHandleInvalid;
        }
        g_ctrl.prev_ns_block_handles[i] = kBlockHandleInvalid;
    }

    // Quiesce controller DMA and interrupts BEFORE freeing queue / PRP /
    // staging frames so the hardware cannot DMA into recycled physical memory.
    if (g_ctrl.mmio != nullptr && Reg32(kRegCsts) != kMmioGone)
    {
        const u32 cc = Reg32(kRegCc);
        if ((cc & kCcEnable) != 0)
        {
            Reg32(kRegCc) = cc & ~kCcEnable;
            WaitReady(0);
        }
    }
    if (g_ctrl.has_pci_addr)
    {
        if (g_ctrl.irq_vector != 0)
        {
            pci::PciMsixFunctionMask(g_ctrl.pci_addr);
        }
        const u32 cmd_status = pci::PciConfigRead32(g_ctrl.pci_addr, 0x04);
        if (cmd_status != 0xFFFFFFFFu)
        {
            const u16 cmd = static_cast<u16>(cmd_status & 0xFFFFu);
            if ((cmd & kPciCmdBusMaster) != 0)
            {
                const u16 new_cmd = static_cast<u16>(cmd & ~kPciCmdBusMaster);
                pci::PciConfigWrite32(g_ctrl.pci_addr, 0x04, static_cast<u32>(new_cmd));
            }
        }
    }

    // Free the DMA-page-backed queues + staging + PRP list.
    // Each came from mm::AllocateContiguousFrames or
    // AllocZeroedPage (one frame). FreeFrame / FreeContiguousFrames
    // are no-ops on a 0 phys, so the early-exit init paths that
    // never allocated anything are still safe through here.
    if (g_ctrl.admin.sq_phys != 0)
    {
        mm::FreeFrame(g_ctrl.admin.sq_phys);
    }
    if (g_ctrl.admin.cq_phys != 0)
    {
        mm::FreeFrame(g_ctrl.admin.cq_phys);
    }
    if (g_ctrl.io.sq_phys != 0)
    {
        mm::FreeFrame(g_ctrl.io.sq_phys);
    }
    if (g_ctrl.io.cq_phys != 0)
    {
        mm::FreeFrame(g_ctrl.io.cq_phys);
    }
    if (g_ctrl.io_buf_virt != nullptr)
    {
        const mm::PhysAddr stage_phys = mm::VirtToPhys(g_ctrl.io_buf_virt);
        if (stage_phys != 0)
        {
            mm::FreeContiguousFrames(stage_phys, kIoBufPages);
        }
    }
    if (g_ctrl.prp_list_phys != 0)
    {
        mm::FreeFrame(g_ctrl.prp_list_phys);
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
    };
    reset_queue_fields(g_ctrl.admin);
    reset_queue_fields(g_ctrl.io);
    g_ctrl.mmio = nullptr;
    g_ctrl.cap = 0;
    g_ctrl.doorbell_stride_bytes = 0;
    g_ctrl.max_queue_entries = 0;
    g_ctrl.cap_to_ms = 0;
    g_ctrl.admin_queue_entries = 0;
    g_ctrl.io_queue_entries = 0;
    g_ctrl.mps_min = 0;
    g_ctrl.mps_max = 0;
    g_ctrl.mdts_max_bytes = 0;
    g_ctrl.ns_sector_count = 0;
    g_ctrl.ns_sector_size = 0;
    g_ctrl.ns_count = 0u;
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        g_ctrl.namespaces[i] = NvmeNamespaceDesc{};
        g_ctrl.ns_cookies[i] = NvmeNsCookie{i, 0u};
        g_ctrl.ns_block_handles[i] = kBlockHandleInvalid;
    }
    g_ctrl.next_cid = 0;
    g_ctrl.io_buf_phys = 0;
    g_ctrl.io_buf_virt = nullptr;
    g_ctrl.prp_list_phys = 0;
    g_ctrl.prp_list_virt = nullptr;
    g_ctrl.block_handle = kBlockHandleInvalid;
    g_ctrl.online = false;
    g_ctrl.has_pci_addr = false;
    g_ctrl.pci_addr = {};
    g_ctrl.irq_vector = 0;
    g_ctrl.msix_route = {};
    g_ctrl.cq_wait = {};
    __atomic_store_n(&g_ctrl.suspended, false, __ATOMIC_RELEASE);
    g_ctrl.detached = false;
    __atomic_store_n(&g_ctrl.pending_detach, false, __ATOMIC_RELEASE);
}

::duetos::power::SuspendVerdict NvmeSuspendPrepare()
{
    if (__atomic_load_n(&g_nvme_lifecycle_busy, __ATOMIC_ACQUIRE) != 0u)
        return ::duetos::power::SuspendVerdict::Refuse;
    if (!__atomic_load_n(&g_ctrl.online, __ATOMIC_ACQUIRE))
        return ::duetos::power::SuspendVerdict::Ready;
    if (__atomic_load_n(&g_nvme_in_flight, __ATOMIC_ACQUIRE) != 0u || g_panic_write_active)
        return ::duetos::power::SuspendVerdict::Refuse;

    // Close admission and publish suspended flag, then re-verify zero
    // in-flight I/O and zero lifecycle transitions with SEQ_CST Dekker
    // ordering so neither an I/O caller nor NvmeReattach can race S3.
    __atomic_store_n(&g_ctrl.suspended, true, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_ctrl.online, false, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&g_nvme_in_flight, __ATOMIC_SEQ_CST) != 0u ||
        __atomic_load_n(&g_nvme_lifecycle_busy, __ATOMIC_SEQ_CST) != 0u)
    {
        __atomic_store_n(&g_ctrl.online, true, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ctrl.suspended, false, __ATOMIC_RELEASE);
        return ::duetos::power::SuspendVerdict::Refuse;
    }

    // Quiesce controller DMA and interrupts while retaining MMIO + DMA pages.
    if (g_ctrl.mmio != nullptr && Reg32(kRegCsts) != kMmioGone)
    {
        const u32 cc = Reg32(kRegCc);
        if ((cc & kCcEnable) != 0u)
        {
            Reg32(kRegCc) = cc & ~kCcEnable;
            (void)WaitReady(0);
        }
    }
    if (g_ctrl.has_pci_addr)
    {
        if (g_ctrl.irq_vector != 0u)
            pci::PciMsixFunctionMask(g_ctrl.pci_addr);
        const u32 cmd_status = pci::PciConfigRead32(g_ctrl.pci_addr, 0x04);
        if (cmd_status != 0xFFFFFFFFu)
        {
            const u16 cmd = static_cast<u16>(cmd_status & 0xFFFFu);
            if ((cmd & kPciCmdBusMaster) != 0u)
            {
                const u16 new_cmd = static_cast<u16>(cmd & ~kPciCmdBusMaster);
                pci::PciConfigWrite32(g_ctrl.pci_addr, 0x04, static_cast<u32>(new_cmd));
            }
        }
    }
    __atomic_store_n(&g_ctrl.suspended, true, __ATOMIC_RELEASE);
    return ::duetos::power::SuspendVerdict::Ready;
}

void NvmeSuspendResume()
{
    if (!__atomic_exchange_n(&g_ctrl.suspended, false, __ATOMIC_ACQ_REL))
        return;

    if (!g_ctrl.has_pci_addr || g_ctrl.mmio == nullptr || g_ctrl.admin.sq_phys == 0 || g_ctrl.admin.cq_phys == 0 ||
        g_ctrl.io.sq_phys == 0 || g_ctrl.io.cq_phys == 0)
    {
        return;
    }

    // Restore BAR0 if S3 platform PCI reset cleared it (no MapMmio: cached VA
    // still maps g_cached_bar0_phys), then re-enable MMIO decode + Bus Master.
    if (g_cached_bar0_phys != 0)
    {
        const u32 cur_lo = pci::PciConfigRead32(g_ctrl.pci_addr, 0x10);
        if (cur_lo != 0xFFFFFFFFu && (cur_lo & ~0xFu) == 0u)
        {
            const u32 lo = static_cast<u32>(g_cached_bar0_phys & 0xFFFFFFF0ULL) | (cur_lo & 0xFu);
            pci::PciConfigWrite32(g_ctrl.pci_addr, 0x10, lo);
            if ((cur_lo & 0x6u) == 0x4u)
            {
                pci::PciConfigWrite32(g_ctrl.pci_addr, 0x14, static_cast<u32>(g_cached_bar0_phys >> 32));
            }
        }
    }
    EnablePciBusMaster(g_ctrl.pci_addr);
    if (Reg32(kRegCsts) == kMmioGone)
        return;

    // Reset existing queue memory and ring pointers in place (zero allocations).
    ZeroFrame(g_ctrl.admin.sq_phys);
    ZeroFrame(g_ctrl.admin.cq_phys);
    ZeroFrame(g_ctrl.io.sq_phys);
    ZeroFrame(g_ctrl.io.cq_phys);
    g_ctrl.admin.sq_tail = 0;
    g_ctrl.admin.cq_head = 0;
    g_ctrl.admin.expected_phase = 1;
    g_ctrl.io.sq_tail = 0;
    g_ctrl.io.cq_head = 0;
    g_ctrl.io.expected_phase = 1;

    // Disable CC.EN -> wait RDY=0 -> reprogram AQA/ASQ/ACQ -> enable CC.EN -> wait RDY=1.
    const u32 cc_pre = Reg32(kRegCc);
    if ((cc_pre & kCcEnable) != 0u)
    {
        Reg32(kRegCc) = cc_pre & ~kCcEnable;
        if (!WaitReady(0))
            return;
    }

    const u32 aqs0 = (g_ctrl.admin_queue_entries - 1u) & 0xFFFu;
    Reg32(kRegAqa) = aqs0 | (aqs0 << 16u);
    Reg64(kRegAsq) = g_ctrl.admin.sq_phys;
    Reg64(kRegAcq) = g_ctrl.admin.cq_phys;

    u32 cc = 0u;
    cc |= (kHostMpsEncoding & 0xFu) << 7u;
    cc |= (6u << 16u); // IOSQES
    cc |= (4u << 20u); // IOCQES
    cc |= kCcEnable;
    Reg32(kRegCc) = cc;
    if (!WaitReady(kCstsReady))
        return;

    // Re-program MSI-X table entry over existing mapped table VA (no MapMmio).
    if (g_ctrl.irq_vector != 0u && g_ctrl.msix_route.table_base != nullptr)
    {
        const u8 bsp_id = static_cast<u8>(arch::LapicRead(arch::kLapicRegId) >> 24u);
        pci::PciMsixSetEntry(g_ctrl.msix_route.table_base, g_ctrl.msix_route.table_size, g_ctrl.msix_route.entry_index,
                             bsp_id, g_ctrl.irq_vector);
        pci::PciMsixUnmaskEntry(g_ctrl.msix_route.table_base, g_ctrl.msix_route.table_size,
                                g_ctrl.msix_route.entry_index);
        pci::PciMsixEnable(g_ctrl.pci_addr);
        pci::PciMsixFunctionUnmask(g_ctrl.pci_addr);
    }

    // Re-create I/O CQ and I/O SQ using the existing DMA ring pages. S3 resume
    // runs with interrupts disabled, so use PanicWriteScope to stay strictly
    // polled without taking sleeping mutexes.
    PanicWriteScope polled_scope;
    const u32 qs0 = (g_ctrl.io_queue_entries - 1u) & 0xFFFFu;

    SqEntry cq_cmd{};
    cq_cmd.cdw0 = kAdminOpCreateCq;
    cq_cmd.prp1 = g_ctrl.io.cq_phys;
    cq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    cq_cmd.cdw11 = 0x1u | ((g_ctrl.irq_vector != 0u) ? (1u << 1u) : 0u);
    if (!SubmitAndWait(g_ctrl.admin, cq_cmd))
        return;

    SqEntry sq_cmd{};
    sq_cmd.cdw0 = kAdminOpCreateSq;
    sq_cmd.prp1 = g_ctrl.io.sq_phys;
    sq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    sq_cmd.cdw11 = 0x1u | (1u << 16u);
    if (!SubmitAndWait(g_ctrl.admin, sq_cmd))
        return;

    __atomic_store_n(&g_ctrl.online, true, __ATOMIC_RELEASE);
    KLOG_INFO("drivers/nvme", "S3 resume complete (existing MMIO + DMA rings restored)");
}

void NvmeSelfTest()
{
    KLOG_TRACE_SCOPE("drivers/nvme", "NvmeSelfTest");
    using arch::SerialWrite;

    // Surprise-removal predicate check — runs unconditionally (no
    // controller required) so the device-gone classifier is exercised
    // on every boot, including profiles with no NVMe controller.
    // Healthy CSTS.RDY must read present; all-ones (BAR decode gone)
    // and CFS-set (fatal status) must both read gone.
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

    if (!g_ctrl.online)
    {
        SerialWrite("[nvme] self-test skipped (no controller online)\n");
        return;
    }

    const u32 ss = g_ctrl.ns_sector_size;
    static u8 scratch[4096];
    if (ss > sizeof(scratch))
    {
        SerialWrite("[nvme] self-test FAILED: sector size exceeds scratch\n");
        return;
    }
    for (u32 i = 0; i < ss; ++i)
        scratch[i] = 0;

    // LBA 0 on a GPT disk is the Protective MBR, which ends in the classic
    // 0x55 0xAA boot signature at offset 510/511. This is the cheapest
    // "real disk content" assertion we can make without parsing the GPT
    // — `fs/gpt::GptSelfTest` does the full parse after we return.
    const i32 rc = BlockDeviceRead(g_ctrl.block_handle, 0, 1, scratch);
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
    // Catch a controller surprise-removed BETWEEN I/O operations, or finish
    // a detach deferred from SubmitAndWait when surprise-removal happened
    // mid-command.
    if (__atomic_load_n(&g_ctrl.suspended, __ATOMIC_ACQUIRE))
        return;
    if (__atomic_load_n(&g_ctrl.pending_detach, __ATOMIC_ACQUIRE))
    {
        (void)NvmeHandleDetach();
        return;
    }
    if (!__atomic_load_n(&g_ctrl.online, __ATOMIC_ACQUIRE))
        return;
    if (g_ctrl.mmio == nullptr)
        return;
    const u32 csts = Reg32(kRegCsts);
    if (NvmeCstsGone(csts))
    {
        NvmeMarkGone(csts);
        (void)NvmeHandleDetach();
    }
}

bool NvmeHandleDetach()
{
    QueueSubmitScope lifecycle_guard(g_ctrl.lifecycle_lock);
    NvmeLifecycleBusyScope busy_scope;

    const bool was_online = __atomic_exchange_n(&g_ctrl.online, false, __ATOMIC_SEQ_CST);
    const bool was_pending = __atomic_exchange_n(&g_ctrl.pending_detach, false, __ATOMIC_SEQ_CST);

    // Drain any in-flight I/O or admin callers in canonical lock order
    // (lifecycle_lock -> staging_lock -> io.lock -> admin.lock) before
    // quiescing HW and unregistering block handles.
    QueueSubmitScope staging_guard(g_ctrl.staging_lock);
    QueueSubmitScope io_guard(g_ctrl.io.lock);
    QueueSubmitScope admin_guard(g_ctrl.admin.lock);

    bool any_handle = false;
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        if (g_ctrl.ns_block_handles[i] != kBlockHandleInvalid)
        {
            any_handle = true;
            break;
        }
    }
    if (!was_online && !was_pending && !any_handle && g_ctrl.detached)
        return false;

    // Quiesce controller DMA when MMIO decode is still live.
    if (g_ctrl.mmio != nullptr && Reg32(kRegCsts) != kMmioGone)
    {
        const u32 cc = Reg32(kRegCc);
        if ((cc & kCcEnable) != 0u)
        {
            Reg32(kRegCc) = cc & ~kCcEnable;
            (void)WaitReady(0);
        }
    }
    if (g_ctrl.has_pci_addr && g_ctrl.irq_vector != 0u)
    {
        pci::PciMsixFunctionMask(g_ctrl.pci_addr);
    }

    // Unregister every active namespace handle (`nvme0n1..nK`) cleanly while
    // retaining cached BAR0 MMIO and DMA pages for zero-MapMmio re-attach.
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        if (g_ctrl.ns_block_handles[i] != kBlockHandleInvalid)
        {
            g_ctrl.prev_ns_block_handles[i] = g_ctrl.ns_block_handles[i];
            (void)BlockDeviceUnregister(g_ctrl.ns_block_handles[i]);
            g_ctrl.ns_block_handles[i] = kBlockHandleInvalid;
        }
        g_ctrl.namespaces[i].active = false;
    }
    g_ctrl.ns_count = 0u;
    g_ctrl.ns_sector_count = 0u;
    g_ctrl.ns_sector_size = 0u;
    g_ctrl.block_handle = kBlockHandleInvalid;
    g_ctrl.detached = true;

    KLOG_WARN("drivers/nvme", "controller detached — queues quiesced and namespace block handles unregistered");
    return true;
}

bool NvmeReattach()
{
    QueueSubmitScope lifecycle_guard(g_ctrl.lifecycle_lock);
    NvmeLifecycleBusyScope busy_scope;
    if (__atomic_load_n(&g_ctrl.suspended, __ATOMIC_SEQ_CST))
        return false;
    if (__atomic_load_n(&g_ctrl.online, __ATOMIC_ACQUIRE))
        return true;

    if (g_ctrl.mmio == nullptr && g_cached_mmio != nullptr)
        g_ctrl.mmio = g_cached_mmio;
    if (!g_ctrl.has_pci_addr || g_ctrl.mmio == nullptr)
        return false;

    // Drain any residual queue/staging activity under canonical lock order
    // before touching BAR0/CC.EN or zeroing ring frames. Release the inner
    // locks before Identify/CreateIoQueues (which acquire admin.lock via
    // SubmitAndWait) while holding lifecycle_lock throughout.
    {
        QueueSubmitScope staging_guard(g_ctrl.staging_lock);
        QueueSubmitScope io_guard(g_ctrl.io.lock);
        QueueSubmitScope admin_guard(g_ctrl.admin.lock);

        // Restore BAR0 if link reset cleared it (no MapMmio: cached VA still
        // backs g_cached_bar0_phys), then re-enable MMIO decode + Bus Master.
        if (g_cached_bar0_phys != 0)
        {
            const u32 cur_lo = pci::PciConfigRead32(g_ctrl.pci_addr, 0x10);
            if (cur_lo != 0xFFFFFFFFu && (cur_lo & ~0xFu) == 0u)
            {
                const u32 lo = static_cast<u32>(g_cached_bar0_phys & 0xFFFFFFF0ULL) | (cur_lo & 0xFu);
                pci::PciConfigWrite32(g_ctrl.pci_addr, 0x10, lo);
                if ((cur_lo & 0x6u) == 0x4u)
                {
                    pci::PciConfigWrite32(g_ctrl.pci_addr, 0x14, static_cast<u32>(g_cached_bar0_phys >> 32));
                }
            }
        }
        EnablePciBusMaster(g_ctrl.pci_addr);

        const u32 csts_pre = Reg32(kRegCsts);
        if (csts_pre == kMmioGone)
            return false;

        g_ctrl.cap = Reg64(kRegCap);
        g_ctrl.max_queue_entries = static_cast<u32>((g_ctrl.cap & 0xFFFFu) + 1u);
        const u32 dstrd = static_cast<u32>((g_ctrl.cap >> 32u) & 0xFu);
        g_ctrl.doorbell_stride_bytes = 4u << dstrd;
        g_ctrl.cap_to_ms = ((g_ctrl.cap >> 24u) & 0xFFu) * 500u;
        g_ctrl.mps_min = static_cast<u32>((g_ctrl.cap >> 48u) & 0xFu);
        g_ctrl.mps_max = static_cast<u32>((g_ctrl.cap >> 52u) & 0xFu);
        if (g_ctrl.mps_min > kHostMpsEncoding || g_ctrl.mps_max < kHostMpsEncoding)
            return false;

        g_ctrl.admin_queue_entries =
            (kAdminQueueEntriesCap < g_ctrl.max_queue_entries) ? kAdminQueueEntriesCap : g_ctrl.max_queue_entries;
        g_ctrl.io_queue_entries =
            (kIoQueueEntriesCap < g_ctrl.max_queue_entries) ? kIoQueueEntriesCap : g_ctrl.max_queue_entries;
        if (g_ctrl.admin_queue_entries < 2u || g_ctrl.io_queue_entries < 2u)
            return false;

        // Reset controller via CC.EN=0 -> wait CSTS.RDY=0.
        const u32 cc_pre = Reg32(kRegCc);
        if ((cc_pre & kCcEnable) != 0u)
        {
            Reg32(kRegCc) = cc_pre & ~kCcEnable;
            if (!WaitReady(0))
                return false;
        }

        // Reuse existing admin/IO queue pages in place when present; allocate only if absent.
        if (g_ctrl.admin.sq_phys == 0 || g_ctrl.admin.cq_phys == 0)
        {
            if (!QueueInit(g_ctrl.admin, g_ctrl.admin_queue_entries, 0))
                return false;
        }
        else
        {
            ZeroFrame(g_ctrl.admin.sq_phys);
            ZeroFrame(g_ctrl.admin.cq_phys);
            g_ctrl.admin.entries = g_ctrl.admin_queue_entries;
            g_ctrl.admin.sq_tail = 0u;
            g_ctrl.admin.cq_head = 0u;
            g_ctrl.admin.expected_phase = 1u;
            g_ctrl.admin.id = 0u;
        }

        if (g_ctrl.io.sq_phys == 0 || g_ctrl.io.cq_phys == 0)
        {
            if (!QueueInit(g_ctrl.io, g_ctrl.io_queue_entries, 1))
                return false;
        }
        else
        {
            ZeroFrame(g_ctrl.io.sq_phys);
            ZeroFrame(g_ctrl.io.cq_phys);
            g_ctrl.io.entries = g_ctrl.io_queue_entries;
            g_ctrl.io.sq_tail = 0u;
            g_ctrl.io.cq_head = 0u;
            g_ctrl.io.expected_phase = 1u;
            g_ctrl.io.id = 1u;
        }

        const u32 aqs0 = (g_ctrl.admin_queue_entries - 1u) & 0xFFFu;
        Reg32(kRegAqa) = aqs0 | (aqs0 << 16u);
        Reg64(kRegAsq) = g_ctrl.admin.sq_phys;
        Reg64(kRegAcq) = g_ctrl.admin.cq_phys;

        u32 cc = 0u;
        cc |= (kHostMpsEncoding & 0xFu) << 7u;
        cc |= (6u << 16u); // IOSQES
        cc |= (4u << 20u); // IOCQES
        cc |= kCcEnable;
        Reg32(kRegCc) = cc;
        if (!WaitReady(kCstsReady))
            return false;

        if (g_ctrl.irq_vector != 0u && g_ctrl.msix_route.table_base != nullptr)
        {
            const u8 bsp_id = static_cast<u8>(arch::LapicRead(arch::kLapicRegId) >> 24u);
            pci::PciMsixSetEntry(g_ctrl.msix_route.table_base, g_ctrl.msix_route.table_size,
                                 g_ctrl.msix_route.entry_index, bsp_id, g_ctrl.irq_vector);
            pci::PciMsixUnmaskEntry(g_ctrl.msix_route.table_base, g_ctrl.msix_route.table_size,
                                    g_ctrl.msix_route.entry_index);
            pci::PciMsixEnable(g_ctrl.pci_addr);
            pci::PciMsixFunctionUnmask(g_ctrl.pci_addr);
        }
    }

    if (!IdentifyController())
        return false;
    if (!EnumerateNamespaces())
        return false;

    // Recreate I/O CQ + I/O SQ over existing DMA queue frames.
    const u32 qs0 = (g_ctrl.io_queue_entries - 1u) & 0xFFFFu;
    SqEntry cq_cmd{};
    cq_cmd.cdw0 = kAdminOpCreateCq;
    cq_cmd.prp1 = g_ctrl.io.cq_phys;
    cq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    cq_cmd.cdw11 = 0x1u | ((g_ctrl.irq_vector != 0u) ? (1u << 1u) : 0u);
    if (!SubmitAndWait(g_ctrl.admin, cq_cmd))
        return false;

    SqEntry sq_cmd{};
    sq_cmd.cdw0 = kAdminOpCreateSq;
    sq_cmd.prp1 = g_ctrl.io.sq_phys;
    sq_cmd.cdw10 = (1u & 0xFFFFu) | (qs0 << 16u);
    sq_cmd.cdw11 = 0x1u | (1u << 16u);
    if (!SubmitAndWait(g_ctrl.admin, sq_cmd))
        return false;

    // Ensure staging + PRP buffers exist (reusing existing frames when present).
    if (g_ctrl.io_buf_virt == nullptr || g_ctrl.io_buf_phys == 0)
    {
        auto stage_phys_r = mm::AllocateContiguousFrames(kIoBufPages);
        if (!stage_phys_r)
            return false;
        g_ctrl.io_buf_phys = stage_phys_r.value();
        g_ctrl.io_buf_virt = static_cast<u8*>(mm::PhysToVirt(g_ctrl.io_buf_phys));
        for (u64 i = 0; i < kIoBufBytes; ++i)
            g_ctrl.io_buf_virt[i] = 0;
    }
    if (g_ctrl.prp_list_virt == nullptr || g_ctrl.prp_list_phys == 0)
    {
        const mm::PhysAddr list_phys = AllocZeroedPage();
        if (list_phys == 0)
            return false;
        g_ctrl.prp_list_phys = list_phys;
        g_ctrl.prp_list_virt = static_cast<u64*>(mm::PhysToVirt(list_phys));
    }

    // Re-register active namespaces (`nvme0n1..nK`), reclaiming previous block slots.
    u32 registered = 0u;
    for (u32 slot = 0u; slot < g_ctrl.ns_count && slot < kNvmeMaxNamespaces; ++slot)
    {
        BlockDesc desc{};
        desc.name = kNvmeNsNames[slot];
        desc.ops = &kNvmeBlockOps;
        desc.cookie = &g_ctrl.ns_cookies[slot];
        desc.sector_size = g_ctrl.namespaces[slot].sector_size;
        desc.sector_count = g_ctrl.namespaces[slot].sector_count;
        const u32 h = BlockDeviceReattach(g_ctrl.prev_ns_block_handles[slot], desc);
        if (h == kBlockHandleInvalid)
        {
            if (slot == 0u)
                return false;
            for (u32 rem = slot; rem < kNvmeMaxNamespaces; ++rem)
            {
                g_ctrl.namespaces[rem].active = false;
                g_ctrl.ns_block_handles[rem] = kBlockHandleInvalid;
            }
            break;
        }
        g_ctrl.ns_block_handles[slot] = h;
        g_ctrl.prev_ns_block_handles[slot] = h;
        ++registered;
    }
    if (registered == 0u)
        return false;

    g_ctrl.ns_count = registered;
    g_ctrl.block_handle = g_ctrl.ns_block_handles[0];
    g_ctrl.detached = false;
    __atomic_store_n(&g_ctrl.pending_detach, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ctrl.online, true, __ATOMIC_RELEASE);
    core::LogWithValue(core::LogLevel::Info, "drivers/nvme", "re-attached online; namespaces", g_ctrl.ns_count);
    return true;
}

void NvmeHotplugPoll()
{
    if (__atomic_load_n(&g_ctrl.suspended, __ATOMIC_ACQUIRE))
        return;
    volatile u8* mmio = (g_ctrl.mmio != nullptr) ? g_ctrl.mmio : g_cached_mmio;
    if (mmio == nullptr)
        return;
    const bool was_online = __atomic_load_n(&g_ctrl.online, __ATOMIC_ACQUIRE);
    const bool was_detached = g_ctrl.detached;
    bool pending = __atomic_load_n(&g_ctrl.pending_detach, __ATOMIC_ACQUIRE);
    if (!was_online && !was_detached && g_ctrl.block_handle != kBlockHandleInvalid)
        pending = true;
    const u32 csts = *reinterpret_cast<volatile u32*>(mmio + kRegCsts);
    const NvmeHotplugAction action = NvmeEvaluateHotplugTransition(was_online, was_detached, csts, pending);
    if (action == NvmeHotplugAction::Detach)
    {
        if (was_online)
            NvmeMarkGone(csts);
        (void)NvmeHandleDetach();
    }
    else if (action == NvmeHotplugAction::Reattach)
    {
        (void)NvmeReattach();
    }
}

const char* NvmeStatusName(u8 sct, u8 sc)
{
    // Generic Command Status (NVMe Base Spec 1.4 Figure 122).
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
    // Command Specific Status.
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
    // Media and Data Integrity Errors.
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
        // Admin command set.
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
    // NVM I/O command set.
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

// Self-register NVMe as a fault domain via KERNEL_INITCALL
// (Phase::Drivers). Migrated from the inline registration in
// `kernel/core/main.cpp` so the registration lives next to the
// subsystem it owns. Pattern documented in
// `wiki/security/Kernel-Modularization.md`.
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
