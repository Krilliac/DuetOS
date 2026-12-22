#include "drivers/iommu/amdvi.h"

#include "drivers/iommu/amdvi_regs.h"
#if !defined(DUETOS_HOST_TEST)
#include "acpi/acpi.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/iommu/ivrs.h"
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sync/spinlock.h"
#else
#include <atomic>
#include <mutex>
#endif

namespace duetos::drivers::iommu
{

namespace
{

constexpr u32 kMaxAmdViIommus = 32u; // matches ivrs::kIvrsMaxIvhds
// AmdViInit sizes its IVHD key table with this, so every block the IVRS
// parser stores is seen before the per-register-file de-duplication.
static_assert(kMaxAmdViIommus >= ivrs::kIvrsMaxIvhds, "AmdViInit must scan every stored IVHD block");
constexpr u64 kCompletionMagic = 0x5649434F4D504C31ULL;
constexpr u32 kDteBytes = 32u;
constexpr u32 kTableEntries = 512u;
constexpr u64 kVa48Limit = 1ULL << 48;
#if !defined(DUETOS_HOST_TEST)
constexpr u32 kDevTableFullPages = 512u;    // 2 MiB = 65536 DTEs (full 16-bit PCI DeviceID space)
constexpr u32 kDevTableFallbackPages = 16u; // 64 KiB = 2048 DTEs (buses 0..7)
#endif

constinit AmdViIommuInfo g_iommus[kMaxAmdViIommus]{};
constinit u32 g_iommu_count = 0u;
constinit u32 g_skipped_units = 0u;
constinit bool g_initialized = false;

// Per-unit lock serialising command-buffer slot reservation, descriptor
// writes, CmdTail doorbell, completion-wait cookie storage, and completion
// polling (db:s13:00, gm:s13:00). Leaf lock; lock order:
// g_amd_ioapic_lock -> g_cmd_unit_locks[i]. Never held with g_domain_lock or
// g_ctrl_lock. Fallback lock guards unregistered/synthetic AmdViIommuInfo
// instances in self-tests and host tests.
#if defined(DUETOS_HOST_TEST)
std::mutex g_cmd_unit_locks[kMaxAmdViIommus];
std::mutex g_cmd_fallback_lock;
using CmdLockType = std::mutex;
using CmdLockGuard = std::lock_guard<std::mutex>;
AmdViHostMmioWriteHook g_host_mmio_write_hook = nullptr;
#else
constinit sync::SpinLock g_cmd_unit_locks[kMaxAmdViIommus]{};
constinit sync::SpinLock g_cmd_fallback_lock{};
using CmdLockType = sync::SpinLock;
using CmdLockGuard = sync::SpinLockGuard;
#endif

// Monotonic non-zero completion-wait cookie counter (gm:s13:00).
constinit u64 g_completion_seq = kCompletionMagic;

constinit AmdViPagingState g_paging{};
constinit bool g_paging_initialized = false;

// Entries [0, count) are fully initialised before `count` is published with
// a release store; readers load it with acquire. Only the enable path (under
// g_amd_ir_enable_busy) appends.
constinit AmdViIntrRemapTable g_live_amd_ir_tables[kAmdViMaxLiveIrTables]{};
constinit u32 g_live_amd_ir_table_count = 0u;
constinit bool g_amd_ir_enable_busy = false;
// Writer serialisation for the interrupt-remap enable path: IrEnableGuard
// (iommu.h).

u32 LiveAmdIrTableCount()
{
    return __atomic_load_n(&g_live_amd_ir_table_count, __ATOMIC_ACQUIRE);
}
constinit bool g_amd_ir_active = false;  // every MADT IOAPIC remapped (HPET raises no IRQs)
constinit bool g_amd_ir_partial = false; // per-device IRT(s) live, not every IOAPIC remapped

// Event-log drain serialisation (event-log IRQ on any CPU + process-context
// polls). Every drain of a g_iommus[] unit goes through DrainUnitSerialized:
// a drainer that finds the unit busy only sets `pending` and leaves; the
// holder re-checks it after releasing, so a record logged mid-drain is
// neither lost nor replayed and EventHead is never rewound. Bounded passes:
// the IRQ path never spins on another drainer.
constexpr u32 kEventDrainPasses = 4u;
constinit bool g_event_drain_busy[kMaxAmdViIommus]{};
constinit bool g_event_drain_pending[kMaxAmdViIommus]{};
constinit u64 g_event_irq_count = 0ULL;
// IO_PAGE_FAULT records the event-log IRQ itself drained (not the poll).
constinit u64 g_event_irq_fault_count = 0ULL;
// Event-log IRQ rate limit (FL-l18-amd-event-irq-ratelimit). The MSI is
// pinned to one CPU and a device that keeps faulting raises one interrupt
// per record, so each unit gets kAmdViEventIrqBurstPerPoll record-carrying
// IRQ drains per poll interval; past that the handler clears
// Control.EventIntEn and stops draining the unit, and the next
// AmdViPollEvents (heartbeat, 5 s) drains it and re-arms. An IRQ that finds
// no record does not count: it costs four register reads and is not
// device-triggered (QEMU's amd-iommu raises the MSI per COMPLETION_WAIT).
// window: lock-free counter. throttled / rearm: written under g_ctrl_lock,
// throttled is also read lock-free by the handler.
constinit u32 g_event_irq_window[kMaxAmdViIommus]{};
constinit bool g_event_irq_throttled[kMaxAmdViIommus]{};
constinit bool g_event_irq_rearm[kMaxAmdViIommus]{}; // EventIntEn was set when throttled
constinit u64 g_event_irq_throttle_count = 0ULL;
// Serialises every read-modify-write of the Control register (enable,
// disable, arm, IRQ throttle, poll re-arm). Leaf lock: only register reads
// and writes run under it; IRQ-disabling in the kernel, so the throttle may
// take it from the event-log interrupt.
#if defined(DUETOS_HOST_TEST)
std::mutex g_ctrl_lock;
using CtrlLockGuard = std::lock_guard<std::mutex>;
#else
constinit sync::SpinLock g_ctrl_lock{};
using CtrlLockGuard = sync::SpinLockGuard;
#endif
// Last non-page-fault event drained by the IRQ (which writes no serial),
// printed by the next AmdViPollEvents. Relaxed field stores: a torn pair
// costs one diagnostic line, never correctness.
constinit u32 g_deferred_event_count = 0u;
constinit u64 g_deferred_event_q0 = 0ULL;
constinit u64 g_deferred_event_q1 = 0ULL;
#if !defined(DUETOS_HOST_TEST)
constinit u8 g_event_irq_vector = 0u;               // 0 = not armed: heartbeat polling only
constinit bool g_event_irq_reported = false;        // process context only
constinit bool g_event_irq_fault_reported = false;  // process context only
constinit u64 g_event_irq_throttle_reported = 0ULL; // process context only
constexpr u32 kEventIrqThrottleLogBurst = 4u;       // throttle lines per boot
constinit u32 g_event_irq_throttle_lines = 0u;      // process context only
#endif

// IOAPIC remapping state (AmdViEnableIoapicRemapWithIds / the RTE hook).
// Guarded by g_amd_ioapic_lock: kernel IRQ-disabling spinlock (the hook may
// run on any CPU; its critical section is a bounded table update plus bounded
// command-buffer completion waits, no allocation).
constinit AmdViIoapicRemap g_amd_ioapic_remap[kAmdViMaxRemappedIoapics]{};
constinit u32 g_amd_ioapic_remap_count = 0u;
constinit bool g_amd_ioapic_wait_hw = true; // completion-wait policy for the RTE hook's invalidations
#if defined(DUETOS_HOST_TEST)
std::mutex g_amd_ioapic_lock;
using AmdIoapicLockGuard = std::lock_guard<std::mutex>;
#else
constinit sync::SpinLock g_amd_ioapic_lock{};
using AmdIoapicLockGuard = sync::SpinLockGuard;
#endif
constinit u32 g_amd_irt_quarantined = 0u;

#if defined(DUETOS_HOST_TEST)
constexpr u64 kHostAmdIrtBaseFakePhys = 0x0000000048000000ULL;
amdvi::AmdViDte* g_host_dte_table = nullptr;
u32 g_host_dte_entries = 0u;
alignas(4096) AmdViIrte16B g_host_amd_irt_storage[kAmdViMaxLiveIrTables][kAmdViDefaultIrteEntries]{};
#endif

#if !defined(DUETOS_HOST_TEST)
constinit AmdViDeviceDomain g_domains[kAmdViMaxIsolatedDomains]{};
constinit sync::SpinLock g_domain_lock{};
constinit AmdViDidAllocator g_did_alloc{}; // guarded by g_domain_lock
#else
AmdViDteStoreHook g_host_dte_store_hook = nullptr;
#endif

constinit u64 g_events_drained_total = 0ULL;
// IO_PAGE_FAULT receiver (iommu.cpp's fault ring); see AmdViSetFaultSink.
constinit AmdViFaultSink g_amd_fault_sink = nullptr;
constinit u64 g_event_overflows_total = 0ULL;
constinit amdvi::AmdViEvent g_last_event{};

#if defined(DUETOS_HOST_TEST)
std::mutex g_event_lock;
#else
constinit sync::SpinLock g_event_lock{};
#endif

void StoreLastEvent(const amdvi::AmdViEvent& ev)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_event_lock);
    g_last_event = ev;
#else
    sync::SpinLockGuard guard(g_event_lock);
    g_last_event = ev;
#endif
}

amdvi::AmdViEvent LoadLastEvent()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_event_lock);
    return g_last_event;
#else
    sync::SpinLockGuard guard(g_event_lock);
    return g_last_event;
#endif
}

inline u64 AtomicAddU64(u64* ptr, u64 delta)
{
#if defined(DUETOS_HOST_TEST)
    return std::atomic_ref<u64>(*ptr).fetch_add(delta, std::memory_order_relaxed) + delta;
#else
    return __atomic_add_fetch(ptr, delta, __ATOMIC_RELAXED);
#endif
}

inline u64 AtomicLoadU64(const u64* ptr)
{
#if defined(DUETOS_HOST_TEST)
    return std::atomic_ref<u64>(*const_cast<u64*>(ptr)).load(std::memory_order_relaxed);
#else
    return __atomic_load_n(ptr, __ATOMIC_RELAXED);
#endif
}

#if !defined(DUETOS_HOST_TEST)
inline void AtomicStoreU64(u64* ptr, u64 val)
{
    __atomic_store_n(ptr, val, __ATOMIC_RELAXED);
}
#endif

inline u64 ReadReg64(void* base, u32 offset)
{
    return *reinterpret_cast<volatile u64*>(reinterpret_cast<u8*>(base) + offset);
}

inline void WriteReg64(void* base, u32 offset, u64 value)
{
    *reinterpret_cast<volatile u64*>(reinterpret_cast<u8*>(base) + offset) = value;
#if defined(DUETOS_HOST_TEST)
    if (const AmdViHostMmioWriteHook hook = __atomic_load_n(&g_host_mmio_write_hook, __ATOMIC_ACQUIRE); hook != nullptr)
    {
        hook(base, offset, value);
    }
#endif
}

inline void WriteCompletionSlot(volatile u64* slot, u64 value)
{
#if defined(DUETOS_HOST_TEST)
    __atomic_store_n(const_cast<u64*>(slot), value, __ATOMIC_RELEASE);
#else
    __atomic_store_n(slot, value, __ATOMIC_RELEASE);
#endif
}

inline u64 ReadCompletionSlot(volatile u64* slot)
{
#if defined(DUETOS_HOST_TEST)
    return __atomic_load_n(const_cast<u64*>(slot), __ATOMIC_ACQUIRE);
#else
    return __atomic_load_n(slot, __ATOMIC_ACQUIRE);
#endif
}

CmdLockType& CmdLockForUnit(const AmdViIommuInfo& info)
{
    const u32 count = __atomic_load_n(&g_iommu_count, __ATOMIC_ACQUIRE);
    for (u32 i = 0u; i < count && i < kMaxAmdViIommus; ++i)
    {
        if (&g_iommus[i] == &info || (info.register_mmio != nullptr && g_iommus[i].register_mmio == info.register_mmio))
        {
            return g_cmd_unit_locks[i];
        }
    }
    return g_cmd_fallback_lock;
}

u64 NextCompletionCookie()
{
    u64 c = __atomic_add_fetch(&g_completion_seq, 1ULL, __ATOMIC_RELAXED);
    if (c == 0ULL)
        c = __atomic_add_fetch(&g_completion_seq, 1ULL, __ATOMIC_RELAXED);
    return c;
}

inline u32 RingFreeSlots(u32 head, u32 tail)
{
    using namespace amdvi;
    constexpr u32 kRing4KOffsetMask = (kRing4KBytes - 1u) & ~(kRingEntryBytes - 1u);
    const u32 used_bytes = ((tail & kRing4KOffsetMask) - (head & kRing4KOffsetMask)) & (kRing4KBytes - 1u);
    const u32 used_slots = used_bytes / kRingEntryBytes;
    constexpr u32 kMaxQueued = kRing4KEntries - 1u;
    return (used_slots >= kMaxQueued) ? 0u : (kMaxQueued - used_slots);
}

// Caller holds CmdLockForUnit(info). Reserves space for the entire batch
// (plus optional COMPLETION_WAIT) before writing any descriptor, emits a full
// fence before ringing kRegCmdTail once, clears Status.ComWaitInt before
// submitting COMPLETION_WAIT, and polls ONLY the per-command monotonic cookie
// when use_store is true (db:s13:00, gm:s13:00, gm:s13:01).
::duetos::core::Result<void> SubmitCommandBatchLocked(AmdViIommuInfo& info, const amdvi::AmdViCommand* cmds,
                                                      u32 cmd_count, bool with_completion_wait, bool wait_hw_ready)
{
    using namespace amdvi;
    void* mmio = info.register_mmio;
    if (mmio == nullptr || info.cmd_buf_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cmd_count > 0u && cmds == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 total = cmd_count + (with_completion_wait ? 1u : 0u);
    if (total == 0u || total > (kRing4KEntries - 1u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    constexpr u32 kRing4KOffsetMask = (kRing4KBytes - 1u) & ~(kRingEntryBytes - 1u);
    const u32 start_tail = info.cmd_tail_offset & kRing4KOffsetMask;
    u32 head = static_cast<u32>(ReadReg64(mmio, kRegCmdHead) & kRing4KOffsetMask);
    if (RingFreeSlots(head, start_tail) < total)
    {
        if (!wait_hw_ready)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        bool space_ok = false;
        for (u32 spin = 0u; spin < 100000u; ++spin)
        {
            head = static_cast<u32>(ReadReg64(mmio, kRegCmdHead) & kRing4KOffsetMask);
            if (RingFreeSlots(head, start_tail) >= total)
            {
                space_ok = true;
                break;
            }
        }
        if (!space_ok)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    const bool use_store = with_completion_wait && (info.completion_virt != nullptr && info.completion_phys != 0ULL);
    u64 cookie = 0ULL;
    AmdViCommand cw{};
    if (with_completion_wait)
    {
        cookie = NextCompletionCookie();
        if (use_store)
            WriteCompletionSlot(info.completion_virt, 0ULL);
        // Clear any stale Status.ComWaitInt (W1C) BEFORE ringing CmdTail (gm:s13:01).
        WriteReg64(mmio, kRegStatus, kStatusComWaitInt);
        // Request hardware memory store when a completion slot is available, or
        // ComWaitInt when falling back to register-only status polling.
        cw = MakeCmdCompletionWait(info.completion_phys, cookie, use_store, /*interrupt=*/!use_store,
                                   /*flush_queue=*/true);
    }

    auto* ring = static_cast<volatile u64*>(info.cmd_buf_virt);
    u32 cur_tail = start_tail;
    for (u32 i = 0u; i < cmd_count; ++i)
    {
        const u32 slot = cur_tail / kRingEntryBytes;
        ring[slot * 2u + 0u] = cmds[i].qword[0];
        ring[slot * 2u + 1u] = cmds[i].qword[1];
        cur_tail = RingAdvanceOffset(cur_tail, kRing4KBytes);
    }
    if (with_completion_wait)
    {
        const u32 slot = cur_tail / kRingEntryBytes;
        ring[slot * 2u + 0u] = cw.qword[0];
        ring[slot * 2u + 1u] = cw.qword[1];
        cur_tail = RingAdvanceOffset(cur_tail, kRing4KBytes);
    }

    // Ensure every ring descriptor (and cleared completion slot) is globally
    // visible before ringing kRegCmdTail once (gm:s13:00).
#if !defined(DUETOS_HOST_TEST)
    asm volatile("mfence" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
    info.cmd_tail_offset = cur_tail;
    WriteReg64(mmio, kRegCmdTail, static_cast<u64>(cur_tail));

    if (with_completion_wait && wait_hw_ready)
    {
        bool completed = false;
        for (u32 i = 0u; i < 100000u; ++i)
        {
            if (use_store)
            {
                // Require the exact monotonic store cookie; never OR with
                // Status.ComWaitInt (gm:s13:01).
                if (ReadCompletionSlot(info.completion_virt) == cookie)
                {
                    completed = true;
                    break;
                }
            }
            else if ((ReadReg64(mmio, kRegStatus) & kStatusComWaitInt) != 0ULL)
            {
                completed = true;
                break;
            }
        }
        if (!completed)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
        if (!use_store)
            WriteReg64(mmio, kRegStatus, kStatusComWaitInt);
    }

    return {};
}

bool SpinUntilReg64(void* mmio, u32 offset, u64 mask, u64 expected, u32 iter_cap = 100000u)
{
    for (u32 i = 0; i < iter_cap; ++i)
    {
        if ((ReadReg64(mmio, offset) & mask) == expected)
            return true;
    }
    return false;
}

inline bool OpsValid(const PageTableMemOps& ops)
{
    return ops.alloc_frame != nullptr && ops.phys_to_virt != nullptr;
}

inline bool PhysOpsValid(const PageTableMemOps& ops)
{
    return ops.phys_to_virt != nullptr;
}

void ZeroPageOps(const PageTableMemOps& ops, u64 phys)
{
    auto* p = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, phys));
    for (u32 i = 0u; i < kTableEntries; ++i)
        p[i] = 0ULL;
}

::duetos::core::Result<u64> EnsureChildTableAmd(const PageTableMemOps& ops, volatile u64* parent, u32 idx,
                                                u8 child_next_level)
{
    using namespace amdvi;
    const u64 entry = parent[idx];
    if (PteIsPresent(entry))
    {
        if (PteNextLevel(entry) != child_next_level)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
        return entry & kPhysAddrMask;
    }

    const u64 child_phys = ops.alloc_frame(ops.ctx);
    if (child_phys == 0ULL || (child_phys & 0xFFFULL) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    ZeroPageOps(ops, child_phys);
    parent[idx] = MakeIoDirEntry(child_phys, child_next_level, /*ir=*/true, /*iw=*/true, /*fc=*/false);
    return child_phys;
}

::duetos::core::Result<void> MapLeafPageAmd(const PageTableMemOps& ops, u64 pml4_phys, u64 iova, u64 phys,
                                            u64 page_size, bool ir, bool iw)
{
    using namespace amdvi;
    if (!OpsValid(ops) || pml4_phys == 0ULL || iova >= kVa48Limit || phys >= kIommuMaxPhys52)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!ir && !iw)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 pml4_idx = static_cast<u32>((iova >> 39u) & 0x1FFULL);
    auto* pml4 = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pml4_phys));
    auto pdpt_r = EnsureChildTableAmd(ops, pml4, pml4_idx, kPteNextLevelPdpt);
    if (!pdpt_r.has_value())
        return ::duetos::core::Err{pdpt_r.error()};
    const u64 pdpt_phys = pdpt_r.value();

    const u32 pdpt_idx = static_cast<u32>((iova >> 30u) & 0x1FFULL);
    auto* pdpt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    if (page_size == kGiB)
    {
        pdpt[pdpt_idx] = MakeIoLeafPdpte1G(phys, ir, iw, /*fc=*/false);
        return {};
    }

    auto pd_r = EnsureChildTableAmd(ops, pdpt, pdpt_idx, kPteNextLevelPd);
    if (!pd_r.has_value())
        return ::duetos::core::Err{pd_r.error()};
    const u64 pd_phys = pd_r.value();

    const u32 pd_idx = static_cast<u32>((iova >> 21u) & 0x1FFULL);
    auto* pd = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
    if (page_size == kMiB2)
    {
        pd[pd_idx] = MakeIoLeafPde2M(phys, ir, iw, /*fc=*/false);
        return {};
    }

    if (page_size != kPageBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto pt_r = EnsureChildTableAmd(ops, pd, pd_idx, kPteNextLevelPt);
    if (!pt_r.has_value())
        return ::duetos::core::Err{pt_r.error()};
    const u64 pt_phys = pt_r.value();

    const u32 pt_idx = static_cast<u32>((iova >> 12u) & 0x1FFULL);
    auto* pt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pt_phys));
    pt[pt_idx] = MakeIoLeafPte4K(phys, ir, iw, /*fc=*/false);
    return {};
}

bool UnmapPage4KAmd(const PageTableMemOps& ops, u64 pml4_phys, u64 iova)
{
    using namespace amdvi;
    if (!PhysOpsValid(ops) || pml4_phys == 0ULL || iova >= kVa48Limit)
        return false;

    const u32 pml4_idx = static_cast<u32>((iova >> 39u) & 0x1FFULL);
    const auto* pml4 = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pml4_phys));
    const u64 pml4e = pml4[pml4_idx];
    if (!PteIsPresent(pml4e) || PteNextLevel(pml4e) != kPteNextLevelPdpt)
        return false;

    const u64 pdpt_phys = pml4e & kPhysAddrMask;
    const u32 pdpt_idx = static_cast<u32>((iova >> 30u) & 0x1FFULL);
    const auto* pdpt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    const u64 pdpte = pdpt[pdpt_idx];
    if (!PteIsPresent(pdpte) || PteNextLevel(pdpte) != kPteNextLevelPd)
        return false;

    const u64 pd_phys = pdpte & kPhysAddrMask;
    const u32 pd_idx = static_cast<u32>((iova >> 21u) & 0x1FFULL);
    const auto* pd = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
    const u64 pde = pd[pd_idx];
    if (!PteIsPresent(pde) || PteNextLevel(pde) != kPteNextLevelPt)
        return false;

    const u64 pt_phys = pde & kPhysAddrMask;
    const u32 pt_idx = static_cast<u32>((iova >> 12u) & 0x1FFULL);
    auto* pt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pt_phys));
    const bool was_present = PteIsPresent(pt[pt_idx]);
    pt[pt_idx] = 0ULL;
    return was_present;
}

#if !defined(DUETOS_HOST_TEST)
void SerialWriteHex64(u64 v)
{
    char buf[19] = {'0', 'x'};
    for (int i = 0; i < 16; ++i)
    {
        const u8 nibble = static_cast<u8>((v >> ((15 - i) * 4)) & 0xFu);
        buf[2 + i] = nibble < 10 ? static_cast<char>('0' + nibble) : static_cast<char>('A' + nibble - 10);
    }
    buf[18] = 0;
    arch::SerialWrite(buf);
}

void SerialWriteDec(u32 v)
{
    char buf[12] = {0};
    if (v == 0u)
    {
        buf[0] = '0';
        arch::SerialWrite(buf);
        return;
    }
    char rev[12];
    int rl = 0;
    while (v != 0u)
    {
        rev[rl++] = static_cast<char>('0' + (v % 10u));
        v /= 10u;
    }
    int bi = 0;
    while (rl > 0)
        buf[bi++] = rev[--rl];
    arch::SerialWrite(buf);
}

void ZeroFrameBytes(u64 phys, u64 bytes)
{
    auto* p = static_cast<volatile u64*>(mm::PhysToVirt(phys));
    const u64 qwords = bytes / sizeof(u64);
    for (u64 i = 0; i < qwords; ++i)
        p[i] = 0ULL;
}

u64 KernelAllocFrameAmd(void*)
{
    auto r = mm::AllocateFrame();
    if (!r)
        return 0ULL;
    return r.value();
}

void KernelFreeFrameAmd(void*, u64 phys)
{
    if (phys != 0ULL)
        mm::FreeFrame(phys);
}

void* KernelPhysToVirtAmd(void*, u64 phys)
{
    return mm::PhysToVirt(phys);
}

PageTableMemOps KernelMemOpsAmd()
{
    PageTableMemOps ops{};
    ops.alloc_frame = &KernelAllocFrameAmd;
    ops.free_frame = &KernelFreeFrameAmd;
    ops.phys_to_virt = &KernelPhysToVirtAmd;
    ops.ctx = nullptr;
    return ops;
}

PageTableMemOps KernelPhysOnlyOpsAmd()
{
    PageTableMemOps ops{};
    ops.alloc_frame = nullptr;
    ops.free_frame = nullptr;
    ops.phys_to_virt = &KernelPhysToVirtAmd;
    ops.ctx = nullptr;
    return ops;
}

// Bounded pre-allocated frame pool so mm::AllocateFrame() / mm::FreeFrame()
// NEVER execute while holding g_domain_lock.
struct PreallocFramePoolAmd
{
    static constexpr u32 kCapacity = 64u;
    u64 frames[kCapacity]{};
    u32 count = 0u;
    u32 used = 0u;

    bool Reserve(u32 needed)
    {
        if (needed > kCapacity)
            return false;
        while (count < needed)
        {
            auto r = mm::AllocateFrame();
            if (!r)
            {
                ReleaseUnused();
                return false;
            }
            frames[count++] = r.value();
        }
        return true;
    }

    void ReleaseUnused()
    {
        while (count > used)
        {
            --count;
            if (frames[count] != 0ULL)
            {
                mm::FreeFrame(frames[count]);
                frames[count] = 0ULL;
            }
        }
    }

    static u64 PopFrame(void* ctx)
    {
        auto* self = static_cast<PreallocFramePoolAmd*>(ctx);
        if (self == nullptr || self->used >= self->count)
            return 0ULL;
        return self->frames[self->used++];
    }

    static void NoopFree(void*, u64) {}

    PageTableMemOps Ops()
    {
        PageTableMemOps ops{};
        ops.alloc_frame = &PreallocFramePoolAmd::PopFrame;
        ops.free_frame = &PreallocFramePoolAmd::NoopFree;
        ops.phys_to_virt = &KernelPhysToVirtAmd;
        ops.ctx = this;
        return ops;
    }
};

u32 ComputeMapFramesNeededAmd(u64 iova, u32 page_count)
{
    using namespace amdvi;
    if (page_count == 0u || (iova & 0xFFFULL) != 0ULL)
        return 0u;
    const u64 bytes = static_cast<u64>(page_count) * kPageBytes;
    if (iova > kVa48Limit || bytes > (kVa48Limit - iova))
        return 0u;
    const u64 last = iova + bytes - kPageBytes;
    const u64 pt_n = ((last >> 21u) - (iova >> 21u)) + 1ULL;
    const u64 pd_n = ((last >> 30u) - (iova >> 30u)) + 1ULL;
    const u64 pdpt_n = ((last >> 39u) - (iova >> 39u)) + 1ULL;
    const u64 total = pt_n + pd_n + pdpt_n;
    return (total > PreallocFramePoolAmd::kCapacity) ? (PreallocFramePoolAmd::kCapacity + 1u) : static_cast<u32>(total);
}

u32 ComputeUnityFramesNeededAmd(const UnityRange* regions, u32 count)
{
    using namespace amdvi;
    u64 total = 0ULL;
    for (u32 i = 0u; i < count; ++i)
    {
        if (regions[i].phys_end <= regions[i].phys_start || regions[i].phys_end > kVa48Limit)
            continue;
        const u64 s = regions[i].phys_start;
        const u64 last = regions[i].phys_end - kPageBytes;
        const u64 pdpt_n = ((last >> 39u) - (s >> 39u)) + 1ULL;
        const u64 gib_spans = ((last >> 30u) - (s >> 30u)) + 1ULL;
        const u64 pd_n = (gib_spans > 2ULL) ? 2ULL : gib_spans;
        const u64 mib2_spans = ((last >> 21u) - (s >> 21u)) + 1ULL;
        const u64 pt_n = (mib2_spans > 2ULL) ? 2ULL : mib2_spans;
        total += pdpt_n + pd_n + pt_n;
        if (total > PreallocFramePoolAmd::kCapacity)
            return PreallocFramePoolAmd::kCapacity + 1u;
    }
    return static_cast<u32>(total);
}

u32 CollectKernelAmdUnityRegions(UnityRange* out, u32 capacity, u32* valid_ivmds_out)
{
    using namespace amdvi;
    u32 count = 0u;
    u32 valid_ivmds = 0u;
    const u32 ivmd_n = IvrsIvmdCount();
    for (u32 i = 0u; i < ivmd_n; ++i)
    {
        const auto* ivmd = IvrsIvmd(i);
        if (ivmd == nullptr)
            continue;
        const AmdViIvmdRange range = BuildIvmdIdentityRange(ivmd->block_type, ivmd->flags, ivmd->device_id_start,
                                                            ivmd->aux_data, ivmd->start_address, ivmd->memory_length);
        if (!range.valid)
            continue;
        ++valid_ivmds;
        if (count < capacity && !range.exclusion)
        {
            UnityRange u{};
            u.phys_start = range.phys_start;
            u.phys_end = range.phys_end;
            u.segment = kUnitySegmentAll;
            u.devid_start = range.devid_start;
            u.devid_end = range.devid_end;
            u.read = range.ir || range.unity;
            u.write = range.iw || range.unity;
            u.global = (range.block_type == ivrs::kIvrsTypeIvmdAll);
            out[count++] = u;
        }
    }
    if (valid_ivmds_out != nullptr)
        *valid_ivmds_out = valid_ivmds;

    if (count < capacity)
        count += IommuCopyCriticalUnityRanges(out + count, capacity - count);
    return count;
}

// Invalidate on every enabled IOMMU and report the first failure. Every
// caller must act on it: a failed invalidation means the hardware may still
// cache the old DTE / PTEs, so memory or a domain id must not be reused.
::duetos::core::Result<void> FlushAllAmdViIommusChecked(u16 devid, u16 domain_id, u64 iova, bool inv_devtab,
                                                        bool all_pages)
{
    ::duetos::core::Result<void> first{};
    if (!AmdViAvailable())
        return first;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!g_iommus[i].enabled)
            continue;
        auto r =
            AmdViCompletePaging(g_iommus[i], devid, domain_id, iova, inv_devtab, all_pages, /*wait_hw_ready=*/true);
        if (!r.has_value() && first.has_value())
            first = r;
    }
    return first;
}

void LogIommuSummary(u32 idx, const AmdViIommuInfo& info)
{
    arch::SerialWrite("[amdvi] iommu[");
    SerialWriteDec(idx);
    arch::SerialWrite("] base=");
    SerialWriteHex64(info.register_base_phys);
    arch::SerialWrite(" devid=");
    SerialWriteHex64(info.device_id);
    arch::SerialWrite(" seg=");
    SerialWriteDec(info.pci_segment);
    arch::SerialWrite(" efr=");
    SerialWriteHex64(info.efr_raw);
    arch::SerialWrite(" hats=");
    SerialWriteDec(info.hats);
    arch::SerialWrite(" features=");
    if (info.ia_sup)
        arch::SerialWrite("IA+");
    if (info.nx_sup)
        arch::SerialWrite("NX+");
    if (info.xt_sup)
        arch::SerialWrite("XT+");
    if (info.ppr_sup)
        arch::SerialWrite("PPR+");
    if (info.gt_sup)
        arch::SerialWrite("GT+");
    if (info.ga_sup)
        arch::SerialWrite("GA+");
    arch::SerialWrite("\n");
}
#endif

} // namespace

void AmdViDecodeFromMmio(AmdViIommuInfo* info, void* mmio, u64 ivhd_efr_fallback)
{
    using namespace amdvi;
    if (info == nullptr || mmio == nullptr)
        return;

    u64 efr = ReadReg64(mmio, kRegExtFeature);
    if (efr == 0ULL && ivhd_efr_fallback != 0ULL)
        efr = ivhd_efr_fallback;

    info->efr_raw = efr;
    info->control_raw = ReadReg64(mmio, kRegControl);
    info->status_raw = ReadReg64(mmio, kRegStatus);

    info->pref_sup = (efr & kEfrPreFSup) != 0ULL;
    info->ppr_sup = (efr & kEfrPprSup) != 0ULL;
    info->xt_sup = (efr & kEfrXtSup) != 0ULL;
    info->nx_sup = (efr & kEfrNxSup) != 0ULL;
    info->gt_sup = (efr & kEfrGtSup) != 0ULL;
    info->ia_sup = (efr & kEfrIaSup) != 0ULL;
    info->ga_sup = (efr & kEfrGaSup) != 0ULL;
    info->he_sup = (efr & kEfrHeSup) != 0ULL;
    info->pc_sup = (efr & kEfrPcSup) != 0ULL;
    info->hats = static_cast<u8>((efr & kEfrHatsMask) >> kEfrHatsShift);
    info->pas_max = static_cast<u8>((efr & kEfrPasMaxMask) >> kEfrPasMaxShift);
    info->enabled = (info->control_raw & kCtrlIommuEn) != 0ULL;
}

void AmdViInit()
{
#if !defined(DUETOS_HOST_TEST)
    if (g_initialized)
        return;
    g_initialized = true;

    if (!IvrsPresent())
        return;

    // One unit per IOMMU register file: of the IVHD blocks (10h/11h/40h)
    // that share a base, only the highest type is registered. Count every
    // malformed/unmappable/overflowed distinct unit so Strict enable can fail
    // closed instead of leaving devices behind a skipped unit unprotected (db:s13:02).
    u32 ivhd_index[kMaxAmdViIommus] = {};
    amdvi::AmdViIvhdUnitKey keys[kMaxAmdViIommus] = {};
    u32 key_count = 0u;
    const u32 n = IvrsIvhdCount();
    for (u32 i = 0u; i < n; ++i)
    {
        const auto* ivhd = IvrsIvhd(i);
        if (ivhd == nullptr || ivhd->iommu_base_address == 0ULL)
        {
            ++g_skipped_units;
            continue;
        }
        // Deduplicate by base address in-place before checking capacity so
        // multiple IVHD block types (10h/11h/40h) for one physical IOMMU never
        // crowd out another unit or count as skipped.
        bool merged = false;
        for (u32 k = 0u; k < key_count; ++k)
        {
            if (keys[k].base == ivhd->iommu_base_address)
            {
                if (ivhd->block_type > keys[k].type)
                {
                    keys[k].type = ivhd->block_type;
                    ivhd_index[k] = i;
                }
                merged = true;
                break;
            }
        }
        if (merged)
            continue;
        if (key_count >= kMaxAmdViIommus)
        {
            arch::SerialWrite("[amdvi] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] skipped (exceeds kMaxAmdViIommus, base=");
            SerialWriteHex64(ivhd->iommu_base_address);
            arch::SerialWrite(")\n");
            ++g_skipped_units;
            continue;
        }
        keys[key_count] = amdvi::AmdViIvhdUnitKey{ivhd->iommu_base_address, ivhd->block_type};
        ivhd_index[key_count] = i;
        ++key_count;
    }
    if (key_count < n && g_skipped_units == 0u)
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[amdvi] ivhd blocks=");
        SerialWriteDec(n);
        arch::SerialWrite(" units=");
        SerialWriteDec(key_count);
        arch::SerialWrite(" (lower-type blocks for the same IOMMU ignored)\n");
    }
    for (u32 sel = 0u; sel < key_count && g_iommu_count < kMaxAmdViIommus; ++sel)
    {
        const u32 i = ivhd_index[sel];
        const auto* ivhd = IvrsIvhd(i);
        if (ivhd == nullptr)
        {
            ++g_skipped_units;
            continue;
        }

        void* mmio = mm::MapMmio(ivhd->iommu_base_address, amdvi::kMmioWindowBytes);
        if (mmio == nullptr)
        {
            arch::SerialWrite("[amdvi] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] map failed (base=");
            SerialWriteHex64(ivhd->iommu_base_address);
            arch::SerialWrite(")\n");
            ++g_skipped_units;
            continue;
        }

        AmdViIommuInfo* info = &g_iommus[g_iommu_count];
        *info = AmdViIommuInfo{};
        info->register_base_phys = ivhd->iommu_base_address;
        info->register_mmio = mmio;
        info->pci_segment = ivhd->pci_segment;
        info->device_id = ivhd->device_id;
        info->ivhd_type = ivhd->block_type;
        info->ivhd_flags = ivhd->flags;

        AmdViDecodeFromMmio(info, mmio, ivhd->efr_register_image);
        LogIommuSummary(g_iommu_count, *info);
        ++g_iommu_count;
    }
#endif
}

u32 AmdViSkippedUnitCount()
{
    return __atomic_load_n(&g_skipped_units, __ATOMIC_ACQUIRE);
}

bool AmdViAvailable()
{
    return g_initialized && g_iommu_count > 0u;
}

u32 AmdViIommuCount()
{
    return g_iommu_count;
}

const AmdViIommuInfo* AmdViGetIommu(u32 idx)
{
    if (!AmdViAvailable() || idx >= g_iommu_count)
        return nullptr;
    return &g_iommus[idx];
}

amdvi::AmdViDteConfig AmdViBuildDefaultDteConfig(IommuPolicyMode policy, u64 pml4_phys, bool allow_hw_passthrough)
{
    using namespace amdvi;
    AmdViDteConfig cfg{};
    cfg.valid = true;
    cfg.tv = true;
    cfg.domain_id = kAmdViDefaultDomainId;
    cfg.ir = true;
    cfg.iw = true;
    cfg.sys_mgt = 1u; // forward system management messages cleanly
    cfg.init_pass = true;
    cfg.ext_int_pass = true;
    cfg.nmi_pass = true;
    SetLintPass(cfg, true);

    if (policy == IommuPolicyMode::Passthrough && allow_hw_passthrough)
    {
        // AMD IOMMU Spec §2.2.2 Table 7: V=1, TV=1, Mode=0 disables host PT
        // translation per-device (direct passthrough) while keeping IR/IW valid.
        cfg.mode = kDteModeDisabled;
        cfg.page_table_root = 0ULL;
    }
    else
    {
        cfg.mode = kDteMode4Level;
        cfg.page_table_root = pml4_phys;
    }
    return cfg;
}

::duetos::core::Result<void> AmdViMapIdentityRangeWithOps(const PageTableMemOps& ops, u64 pml4_phys, u64 phys_start,
                                                          u64 phys_end, bool ir, bool iw)
{
    using namespace amdvi;
    if (!OpsValid(ops) || pml4_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (phys_end <= phys_start || (phys_start & 0xFFFULL) != 0ULL || (phys_end & 0xFFFULL) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (phys_end > kVa48Limit || phys_end > kIommuMaxPhys52)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 cur = phys_start;
    while (cur < phys_end)
    {
        const u64 rem = phys_end - cur;
        u64 step = kPageBytes;
        if ((cur & (kGiB - 1ULL)) == 0ULL && rem >= kGiB)
            step = kGiB;
        else if ((cur & (kMiB2 - 1ULL)) == 0ULL && rem >= kMiB2)
            step = kMiB2;

        auto r = MapLeafPageAmd(ops, pml4_phys, cur, cur, step, ir, iw);
        if (!r.has_value())
            return r;
        cur += step;
    }
    return {};
}

::duetos::core::Result<AmdViPagingState> AmdViPagingBuildWithOps(const PageTableMemOps& ops, amdvi::AmdViDte* dte_virt,
                                                                 u64 dte_phys, u32 dte_bytes,
                                                                 const AmdViPagingBuildConfig& cfg)
{
    using namespace amdvi;
    if (!OpsValid(ops) || dte_virt == nullptr || dte_phys == 0ULL || (dte_phys & 0xFFFULL) != 0ULL ||
        dte_bytes < kPageBytes || (dte_bytes % kDteBytes) != 0u)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const u64 pml4_phys = ops.alloc_frame(ops.ctx);
    if (pml4_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    const u64 pdpt_phys = ops.alloc_frame(ops.ctx);
    if (pdpt_phys == 0ULL)
    {
        if (ops.free_frame != nullptr)
            ops.free_frame(ops.ctx, pml4_phys);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }

    ZeroPageOps(ops, pml4_phys);
    ZeroPageOps(ops, pdpt_phys);

    // Populate PDPT[0..511] with 512 x 1 GiB identity leaves covering [0, 512 GiB).
    auto* pdpt = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    for (u32 i = 0u; i < kTableEntries; ++i)
        pdpt[i] = MakeIoLeafPdpte1G(static_cast<u64>(i) * kGiB, /*ir=*/true, /*iw=*/true, /*fc=*/false);

    // Link PML4[0] -> PDPT.
    auto* pml4 = static_cast<volatile u64*>(ops.phys_to_virt(ops.ctx, pml4_phys));
    pml4[0] = MakeIoDirEntry(pdpt_phys, kPteNextLevelPdpt, /*ir=*/true, /*iw=*/true, /*fc=*/false);

    // Merge IVMD + critical unity regions and map any aperture extending > 512 GiB.
    UnityRange merged[kMaxMergeUnityInputs]{};
    const u32 merged_count =
        (cfg.unity_regions != nullptr && cfg.unity_region_count > 0u)
            ? MergeUnityRegions(cfg.unity_regions, cfg.unity_region_count, merged, kMaxMergeUnityInputs)
            : 0u;

    u32 high_mapped = 0u;
    for (u32 i = 0u; i < merged_count; ++i)
    {
        if (merged[i].phys_end <= kIdentityWindow512GiB)
            continue;
        const u64 hi_start =
            (merged[i].phys_start > kIdentityWindow512GiB) ? merged[i].phys_start : kIdentityWindow512GiB;
        const u64 hi_end = (merged[i].phys_end < kVa48Limit) ? merged[i].phys_end : kVa48Limit;
        if (hi_end <= hi_start)
            continue;
        auto map_r = AmdViMapIdentityRangeWithOps(ops, pml4_phys, hi_start, hi_end, merged[i].read, merged[i].write);
        if (!map_r.has_value())
            return ::duetos::core::Err{map_r.error()};
        ++high_mapped;
    }

    // Strict unity-only default (DP-20): the identity tree above becomes the
    // legacy-identity domain; the default DTE points at a root that maps only
    // the merged IVMD + critical unity regions.
    const bool unity_only = cfg.strict_unity_only && cfg.policy == IommuPolicyMode::Strict;
    u64 default_root = pml4_phys;
    if (unity_only)
    {
        const u64 unity_root = ops.alloc_frame(ops.ctx);
        if (unity_root == 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        ZeroPageOps(ops, unity_root);
        for (u32 i = 0u; i < merged_count; ++i)
        {
            if (merged[i].phys_start >= kVa48Limit)
                continue;
            const u64 end = (merged[i].phys_end < kVa48Limit) ? merged[i].phys_end : kVa48Limit;
            auto map_r = AmdViMapIdentityRangeWithOps(ops, unity_root, merged[i].phys_start, end, merged[i].read,
                                                      merged[i].write);
            if (!map_r.has_value())
                return ::duetos::core::Err{map_r.error()};
        }
        default_root = unity_root;
    }

    const AmdViDteConfig dte_cfg = AmdViBuildDefaultDteConfig(cfg.policy, default_root, cfg.allow_hw_passthrough);
    const AmdViDte template_dte = EncodeDte(dte_cfg);
    const u32 dte_entries = dte_bytes / kDteBytes;
    for (u32 i = 0u; i < dte_entries; ++i)
        dte_virt[i] = template_dte;

    AmdViPagingState st{};
    st.dev_table_phys = dte_phys;
    st.dev_table_bytes = dte_bytes;
    st.dev_table_entries = dte_entries;
    st.pml4_phys = default_root;
    st.pdpt_phys = pdpt_phys;
    st.pt_levels = 4u;
    st.default_unity_only = unity_only;
    st.legacy_pml4_phys = unity_only ? pml4_phys : 0ULL;
    st.ivmd_region_count = merged_count;
    st.passthrough_hw = (cfg.policy == IommuPolicyMode::Passthrough) && cfg.allow_hw_passthrough;
    st.passthrough_fallback_identity = (cfg.policy == IommuPolicyMode::Passthrough) && !cfg.allow_hw_passthrough;
    st.unity_region_count = merged_count;
    st.high_unity_region_count = high_mapped;
    return st;
}

::duetos::core::Result<AmdViPagingState> AmdViPagingInit()
{
#if !defined(DUETOS_HOST_TEST)
    using namespace amdvi;

    if (g_paging_initialized)
        return g_paging;

    u32 dte_pages = kDevTableFullPages;
    auto dte_phys_r = mm::AllocateContiguousFrames(dte_pages);
    if (!dte_phys_r)
    {
        dte_pages = kDevTableFallbackPages;
        dte_phys_r = mm::AllocateContiguousFrames(dte_pages);
        if (!dte_phys_r)
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    const mm::PhysAddr dte_phys = dte_phys_r.value();
    const u32 dte_bytes = dte_pages * static_cast<u32>(kPageBytes);
    ZeroFrameBytes(dte_phys, dte_bytes);

    UnityRange raw_unity[kMaxMergeUnityInputs]{};
    u32 valid_ivmds = 0u;
    const u32 raw_unity_count = CollectKernelAmdUnityRegions(raw_unity, kMaxMergeUnityInputs, &valid_ivmds);

    AmdViPagingBuildConfig cfg{};
    cfg.policy = IommuGetPolicyMode();
    cfg.allow_hw_passthrough = true;
    cfg.unity_regions = raw_unity;
    cfg.unity_region_count = raw_unity_count;
    // DP-20: a Strict kernel boot never identity-maps 512 GiB for devices no
    // driver claimed; unconverted drivers get the legacy identity domain.
    cfg.strict_unity_only = true;

    auto* dte_virt = static_cast<AmdViDte*>(mm::PhysToVirt(dte_phys));
    auto built = AmdViPagingBuildWithOps(KernelMemOpsAmd(), dte_virt, dte_phys, dte_bytes, cfg);
    if (!built.has_value())
    {
        mm::FreeContiguousFrames(dte_phys, dte_pages);
        return built;
    }

    g_paging = built.value();
    g_paging.ivmd_region_count = valid_ivmds;
    g_paging_initialized = true;

    arch::SerialWrite("[amdvi] paging ready devtab=");
    SerialWriteHex64(g_paging.dev_table_phys);
    arch::SerialWrite(" entries=");
    SerialWriteDec(g_paging.dev_table_entries);
    arch::SerialWrite(" pml4=");
    SerialWriteHex64(g_paging.pml4_phys);
    arch::SerialWrite(" ivmds=");
    SerialWriteDec(valid_ivmds);
    arch::SerialWrite(" high_unity=");
    SerialWriteDec(g_paging.high_unity_region_count);
    if (g_paging.passthrough_hw)
        arch::SerialWrite(" mode=passthrough");
    arch::SerialWrite("\n");

    return g_paging;
#else
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<AmdViPagingState> AmdViPagingGet()
{
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    return g_paging;
}

bool AmdViEnqueueCommand(AmdViIommuInfo& info, const amdvi::AmdViCommand& cmd)
{
    CmdLockGuard guard(CmdLockForUnit(info));
    return SubmitCommandBatchLocked(info, &cmd, 1u, /*with_completion_wait=*/false, /*wait_hw_ready=*/false)
        .has_value();
}

namespace
{

// AMD IOMMU spec 48882 section 2.5.1: an overflow stops event logging until
// EventLogEn goes 0 -> 1. The caller has drained the ring. Process context
// only (spins on EventLogRun); takes g_ctrl_lock. Returns false, leaving
// EventOverflow latched for the next poll, while the log still reports
// running or once the unit was disabled.
bool RestartEventLog(void* mmio)
{
    using namespace amdvi;
    if (!SpinUntilReg64(mmio, kRegStatus, kStatusEventLogRun, 0ULL))
        return false;
    CtrlLockGuard guard(g_ctrl_lock);
    const u64 ctrl = ReadReg64(mmio, kRegControl);
    constexpr u64 kLive = kCtrlIommuEn | kCtrlEventLogEn;
    if ((ctrl & kLive) != kLive)
        return false;
    WriteReg64(mmio, kRegControl, ctrl & ~kCtrlEventLogEn);
    WriteReg64(mmio, kRegStatus, kStatusEventOverflow);
    WriteReg64(mmio, kRegControl, ctrl);
    return true;
}

// `defer_non_fault`: keep the last non-page-fault event for the next
// AmdViPollEvents to print (only the IRQ drain, which writes no serial).
u32 DrainEventsImpl(AmdViIommuInfo& info, amdvi::AmdViEvent* last_out, bool* overflow_out, bool log_serial,
                    bool defer_non_fault)
{
    using namespace amdvi;
    if (info.register_mmio == nullptr || info.event_log_virt == nullptr)
        return 0u;

    const u64 status = ReadReg64(info.register_mmio, kRegStatus);
    const bool has_overflow = (status & kStatusEventOverflow) != 0ULL;
    if (overflow_out != nullptr)
        *overflow_out = has_overflow;

    // Acknowledge before reading the tail: an event logged after the tail
    // snapshot sets EventLogInt again (and signals again when EventIntEn is
    // set) instead of being cleared unseen by a write-back after the drain.
    // EventOverflow stays latched until RestartEventLog, so a process-context
    // drain still sees it after the IRQ drained the ring.
    if ((status & kStatusEventLogInt) != 0ULL)
    {
        WriteReg64(info.register_mmio, kRegStatus, kStatusEventLogInt);
    }

    u32 head = static_cast<u32>(ReadReg64(info.register_mmio, kRegEventHead) & kRingPtrMask);
    const u32 tail = static_cast<u32>(ReadReg64(info.register_mmio, kRegEventTail) & kRingPtrMask);
    if (head >= kRing4KBytes)
        head = 0u;

    u32 drained = 0u;
    const auto* ring = static_cast<const volatile u64*>(info.event_log_virt);
    while (head != tail && drained < kRing4KEntries)
    {
        const u32 slot = head / kRingEntryBytes;
        const u64 q0 = ring[slot * 2u + 0u];
        const u64 q1 = ring[slot * 2u + 1u];
        const AmdViEvent ev = DecodeEvent(q0, q1);
        ++drained;
        if (last_out != nullptr)
            *last_out = ev;
        if (ev.valid && ev.code == AmdViEventCode::IoPageFault)
        {
            if (const AmdViFaultSink sink = __atomic_load_n(&g_amd_fault_sink, __ATOMIC_ACQUIRE); sink != nullptr)
                sink(ev.device_id, info.pci_segment, ev.address, ev.flags, (ev.flags & kEventFlagRw) != 0u);
            if (defer_non_fault) // the event-log IRQ is the only deferring drainer
                AtomicAddU64(&g_event_irq_fault_count, 1ULL);
        }

#if !defined(DUETOS_HOST_TEST)
        if (log_serial)
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[amdvi] EVENT ");
            arch::SerialWrite(EventCodeName(ev.code));
            arch::SerialWrite(" devid=");
            SerialWriteHex64(ev.device_id);
            arch::SerialWrite(" dom=");
            SerialWriteDec(ev.domain_id);
            arch::SerialWrite(" flags=");
            SerialWriteHex64(ev.flags);
            arch::SerialWrite(" addr=");
            SerialWriteHex64(ev.address);
            arch::SerialWrite("\n");
        }
#else
        (void)log_serial;
#endif
        if (!log_serial && defer_non_fault && ev.valid && ev.code != AmdViEventCode::IoPageFault)
        {
            __atomic_store_n(&g_deferred_event_q0, q0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_deferred_event_q1, q1, __ATOMIC_RELAXED);
            __atomic_add_fetch(&g_deferred_event_count, 1u, __ATOMIC_RELEASE);
        }
        head = RingAdvanceOffset(head, kRing4KBytes);
    }

    if (drained > 0u)
    {
        info.event_head_offset = head;
        WriteReg64(info.register_mmio, kRegEventHead, static_cast<u64>(head));
    }

    // The ring has room again. Not from the IRQ (the only deferring drainer):
    // the restart spins, and the next AmdViPollEvents does it.
    if (has_overflow && !defer_non_fault)
    {
        const bool restarted = RestartEventLog(info.register_mmio);
#if !defined(DUETOS_HOST_TEST)
        if (log_serial)
        {
            if (restarted)
                KLOG_WARN("iommu/amdvi", "event log overflowed; faults were lost, logging restarted");
            else
                KLOG_WARN("iommu/amdvi", "event log overflowed and could not restart; retrying next poll");
        }
#else
        (void)restarted;
#endif
    }

    return drained;
}

// Drain unit `idx` unless another context holds it (then leave `pending`
// set for the holder). Safe from IRQ and process context: no lock is spun
// on, passes are bounded. `from_irq`: no serial, defer non-fault events.
u32 DrainUnitSerialized(u32 idx, bool from_irq)
{
    using namespace amdvi;
    AmdViIommuInfo& info = g_iommus[idx];
    if (info.register_mmio == nullptr || info.event_log_virt == nullptr)
        return 0u;
    __atomic_store_n(&g_event_drain_pending[idx], true, __ATOMIC_SEQ_CST);
    u32 drained = 0u;
    for (u32 pass = 0u; pass < kEventDrainPasses; ++pass)
    {
        if (__atomic_exchange_n(&g_event_drain_busy[idx], true, __ATOMIC_SEQ_CST))
            return drained; // the holder re-checks `pending` after it releases
        if (__atomic_exchange_n(&g_event_drain_pending[idx], false, __ATOMIC_SEQ_CST))
        {
            AmdViEvent last{};
            bool overflow = false;
            const u32 n = DrainEventsImpl(info, &last, &overflow, /*log_serial=*/!from_irq,
                                          /*defer_non_fault=*/from_irq);
            if (n > 0u)
            {
                drained += n;
                AtomicAddU64(&g_events_drained_total, n);
                StoreLastEvent(last);
            }
            if (overflow && !from_irq) // the IRQ leaves the bit for the poll
                AtomicAddU64(&g_event_overflows_total, 1ULL);
        }
        __atomic_store_n(&g_event_drain_busy[idx], false, __ATOMIC_SEQ_CST);
        if (!__atomic_load_n(&g_event_drain_pending[idx], __ATOMIC_SEQ_CST))
            return drained;
    }
    // Still pending after the bound: the next IRQ or heartbeat poll takes it.
    return drained;
}

#if !defined(DUETOS_HOST_TEST)
// PCI MSI capability (PCI Local Bus 3.0 sec. 6.8.1).
constexpr u8 kPciCapMsi = 0x05u;
constexpr u32 kMsiCtrlEnable = 1u << 0;
constexpr u32 kMsiCtrlMmeMask = 0x7u << 4;
constexpr u32 kMsiCtrl64Bit = 1u << 7;
constexpr u32 kMsiCtrlPvm = 1u << 8;
constexpr u32 kMsiAddrBase = 0xFEE00000u;
constexpr u32 kPciCmdBusMaster = 1u << 2;

// Point the IOMMU function's MSI at (apic_id, vector): one message, fixed
// delivery, edge. True when MSI reads back enabled.
bool ProgramIommuMsi(pci::DeviceAddress a, u8 apic_id, u8 vector)
{
    const u32 cmd_status = pci::PciConfigRead32(a, 0x04u);
    if ((cmd_status & 0xFFFFu) == 0xFFFFu)
        return false;
    const u8 cap = pci::PciFindCapability(a, kPciCapMsi);
    if (cap == 0u)
        return false;
    // The MSI is an upstream memory write by this function: it needs Bus
    // Master Enable. Status (upper half, RW1C) written as 0.
    if ((cmd_status & kPciCmdBusMaster) == 0u)
        pci::PciConfigWrite32(a, 0x04u, (cmd_status & 0xFFFFu) | kPciCmdBusMaster);
    const u32 hdr = pci::PciConfigRead32(a, cap);
    const u32 ctrl = (hdr >> 16u) & ~kMsiCtrlMmeMask;
    pci::PciConfigWrite32(a, cap, (hdr & 0xFFFFu) | ((ctrl & ~kMsiCtrlEnable) << 16u));
    pci::PciConfigWrite32(a, static_cast<u8>(cap + 4u), kMsiAddrBase | (static_cast<u32>(apic_id) << 12u));
    const bool is64 = (ctrl & kMsiCtrl64Bit) != 0u;
    if (is64)
        pci::PciConfigWrite32(a, static_cast<u8>(cap + 8u), 0u);                                  // upper address
    pci::PciConfigWrite32(a, static_cast<u8>(cap + (is64 ? 12u : 8u)), static_cast<u32>(vector)); // fixed, edge
    if ((ctrl & kMsiCtrlPvm) != 0u)
    {
        // Firmware may have left the single vector masked: an "armed" unit
        // would then never signal.
        pci::PciConfigWrite32(a, static_cast<u8>(cap + (is64 ? 0x10u : 0x0Cu)), 0u);
    }
    pci::PciConfigWrite32(a, cap, (hdr & 0xFFFFu) | ((ctrl | kMsiCtrlEnable) << 16u));
    return (pci::PciConfigRead16(a, static_cast<u8>(cap + 2u)) & kMsiCtrlEnable) != 0u;
}

// Process context: print what the IRQ drain could not, and the one-shot
// delivery sentinel. Nothing until a vector is armed.
void ReportIrqDrainedEvents()
{
    if (__atomic_load_n(&g_event_irq_vector, __ATOMIC_ACQUIRE) == 0u)
        return;
    const u32 n = __atomic_exchange_n(&g_deferred_event_count, 0u, __ATOMIC_ACQUIRE);
    if (n != 0u)
    {
        const amdvi::AmdViEvent ev = amdvi::DecodeEvent(__atomic_load_n(&g_deferred_event_q0, __ATOMIC_RELAXED),
                                                        __atomic_load_n(&g_deferred_event_q1, __ATOMIC_RELAXED));
        arch::SerialLineGuard line;
        arch::SerialWrite("[amdvi] EVENT ");
        arch::SerialWrite(amdvi::EventCodeName(ev.code));
        arch::SerialWrite(" devid=");
        SerialWriteHex64(ev.device_id);
        arch::SerialWrite(" addr=");
        SerialWriteHex64(ev.address);
        arch::SerialWrite(" (drained at irq; non-fault events since last poll=");
        SerialWriteDec(n);
        arch::SerialWrite(")\n");
    }
    if (!g_event_irq_reported && __atomic_load_n(&g_event_irq_count, __ATOMIC_RELAXED) != 0ULL)
    {
        g_event_irq_reported = true; // smoke sentinel, once per boot
        arch::SerialLineGuard line;
        arch::SerialWrite("[amdvi] event irq delivered vector=");
        SerialWriteHex64(__atomic_load_n(&g_event_irq_vector, __ATOMIC_ACQUIRE));
        arch::SerialWrite("\n");
    }
    // The line above only proves the MSI is routed (QEMU also raises it per
    // COMPLETION_WAIT). This one proves a page fault record was drained by
    // the interrupt handler rather than the heartbeat poll.
    if (!g_event_irq_fault_reported && __atomic_load_n(&g_event_irq_fault_count, __ATOMIC_RELAXED) != 0ULL)
    {
        g_event_irq_fault_reported = true; // smoke sentinel, once per boot
        arch::SerialLineGuard line;
        arch::SerialWrite("[amdvi] event irq drained fault records=");
        SerialWriteDec(static_cast<u32>(__atomic_load_n(&g_event_irq_fault_count, __ATOMIC_RELAXED)));
        arch::SerialWrite("\n");
    }
    const u64 throttles = __atomic_load_n(&g_event_irq_throttle_count, __ATOMIC_RELAXED);
    if (throttles != g_event_irq_throttle_reported && g_event_irq_throttle_lines < kEventIrqThrottleLogBurst)
    {
        g_event_irq_throttle_reported = throttles;
        ++g_event_irq_throttle_lines;
        arch::SerialLineGuard line;
        arch::SerialWrite("[amdvi] event irq storm: interrupt masked until this poll, re-armed (throttles=");
        SerialWriteDec(static_cast<u32>(throttles));
        arch::SerialWrite(")\n");
    }
}
#endif

// Event-log IRQ context: unit `idx` used up its burst. Mask its event
// interrupt; AmdViPollEvents drains the unit and re-arms.
void ThrottleEventIrq(u32 idx)
{
    using namespace amdvi;
    CtrlLockGuard guard(g_ctrl_lock);
    if (g_event_irq_throttled[idx])
        return;
    void* mmio = g_iommus[idx].register_mmio;
    const u64 ctrl = ReadReg64(mmio, kRegControl);
    const bool was_armed = (ctrl & kCtrlEventIntEn) != 0ULL;
    if (was_armed)
        WriteReg64(mmio, kRegControl, ctrl & ~kCtrlEventIntEn);
    g_event_irq_rearm[idx] = was_armed;
    __atomic_store_n(&g_event_irq_throttled[idx], true, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_event_irq_throttle_count, 1ULL, __ATOMIC_RELAXED);
}

// Process context (AmdViPollEvents), before the unit is drained: open a new
// burst window and, when the IRQ throttled the unit, set EventIntEn again.
// A unit that was disabled meanwhile (IommuEn or EventLogEn clear) is left
// alone.
void RearmEventIrq(u32 idx)
{
    using namespace amdvi;
    __atomic_store_n(&g_event_irq_window[idx], 0u, __ATOMIC_RELEASE);
    if (!__atomic_load_n(&g_event_irq_throttled[idx], __ATOMIC_ACQUIRE))
        return;
    CtrlLockGuard guard(g_ctrl_lock);
    if (!g_event_irq_throttled[idx])
        return;
    __atomic_store_n(&g_event_irq_window[idx], 0u, __ATOMIC_RELEASE);
    void* mmio = g_iommus[idx].register_mmio;
    constexpr u64 kLive = kCtrlIommuEn | kCtrlEventLogEn;
    if (g_event_irq_rearm[idx] && mmio != nullptr)
    {
        const u64 ctrl = ReadReg64(mmio, kRegControl);
        if ((ctrl & kLive) == kLive)
            WriteReg64(mmio, kRegControl, ctrl | kCtrlEventIntEn);
    }
    g_event_irq_rearm[idx] = false;
    __atomic_store_n(&g_event_irq_throttled[idx], false, __ATOMIC_RELEASE);
}

// Caller holds g_ctrl_lock. The unit behind `mmio` is being disabled: a
// pending throttle must not set EventIntEn on it later. (A reprogram does
// not call this: the re-arm needs IommuEn and EventLogEn set.)
void ForgetEventIrqThrottleLocked(const void* mmio)
{
    for (u32 i = 0u; i < kMaxAmdViIommus; ++i)
    {
        if (g_iommus[i].register_mmio == mmio)
            g_event_irq_rearm[i] = false;
    }
}

} // namespace

u32 AmdViDrainEventsOnMmio(AmdViIommuInfo& info, amdvi::AmdViEvent* last_out, bool* overflow_out, bool log_serial)
{
    return DrainEventsImpl(info, last_out, overflow_out, log_serial, /*defer_non_fault=*/false);
}

void AmdViHandleEventIrq()
{
    // IRQ context: lock-free apart from the IRQ-disabling stats lock, no
    // allocation, no serial. Page faults reach the fault ring through the
    // sink; IommuFaultPoll reports them at heartbeat cadence.
    __atomic_add_fetch(&g_event_irq_count, 1ULL, __ATOMIC_RELAXED);
    const u32 count = __atomic_load_n(&g_iommu_count, __ATOMIC_ACQUIRE);
    for (u32 i = 0u; i < count; ++i)
    {
        // A throttled unit waits for the next poll: no drain here, so an
        // interrupt source that ignores EventIntEn still costs O(1) per IRQ.
        if (__atomic_load_n(&g_event_irq_throttled[i], __ATOMIC_ACQUIRE))
            continue;
        if (DrainUnitSerialized(i, /*from_irq=*/true) == 0u)
            continue;
        if (__atomic_add_fetch(&g_event_irq_window[i], 1u, __ATOMIC_ACQ_REL) > kAmdViEventIrqBurstPerPoll)
            ThrottleEventIrq(i);
    }
}

u64 AmdViEventIrqThrottleCount()
{
    return __atomic_load_n(&g_event_irq_throttle_count, __ATOMIC_RELAXED);
}

u64 AmdViEventIrqCount()
{
    return __atomic_load_n(&g_event_irq_count, __ATOMIC_RELAXED);
}

u64 AmdViEventIrqFaultCount()
{
    return __atomic_load_n(&g_event_irq_fault_count, __ATOMIC_RELAXED);
}

u32 AmdViArmEventIrq()
{
    using namespace amdvi;
    // Eligible: enabled, event log on, PCI segment 0 (config access is
    // segment 0 only). Counted before touching the LAPIC or the vector pool
    // so iommu=off / Intel / failed-enable boots stay silent.
    // GAP: units on a non-zero PCI segment and XT-interrupt-only units stay
    // heartbeat-polled -- revisit with multi-segment PCI / the MMIO IntCapXT
    // registers.
    u32 eligible = 0u;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        const AmdViIommuInfo& info = g_iommus[i];
        if (info.enabled && info.register_mmio != nullptr && info.event_log_virt != nullptr && info.pci_segment == 0u &&
            (ReadReg64(info.register_mmio, kRegControl) & kCtrlEventLogEn) != 0u)
            ++eligible;
    }
    if (eligible == 0u)
        return 0u;
#if !defined(DUETOS_HOST_TEST)
    if (__atomic_load_n(&g_event_irq_vector, __ATOMIC_ACQUIRE) != 0u)
        return 0u; // already armed
    // Compatibility-format MSI carries 8 destination bits (same limit as
    // PciMsixBindSimple).
    const u32 apic_id = arch::LapicCurrentId();
    if (apic_id > 0xFFu)
    {
        arch::SerialWrite("[amdvi] event irq unavailable (apic id > 0xff); heartbeat poll\n");
        return 0u;
    }
    const u8 vector = arch::IrqAllocVector();
    if (vector == 0u)
    {
        arch::SerialWrite("[amdvi] event irq unavailable (no vector); heartbeat poll\n");
        return 0u;
    }
    // Handler first: an event logged the instant MSI is live must find it.
    arch::IrqInstall(vector, &AmdViHandleEventIrq);

    u32 armed = 0u;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        AmdViIommuInfo& info = g_iommus[i];
        if (!info.enabled || info.register_mmio == nullptr || info.event_log_virt == nullptr || info.pci_segment != 0u)
            continue;
        if ((ReadReg64(info.register_mmio, kRegControl) & kCtrlEventLogEn) == 0u)
            continue;
        const pci::DeviceAddress addr{static_cast<u8>(info.device_id >> 8u),
                                      static_cast<u8>((info.device_id >> 3u) & 0x1Fu),
                                      static_cast<u8>(info.device_id & 0x7u), 0u};
        if (!ProgramIommuMsi(addr, static_cast<u8>(apic_id), vector))
        {
            {
                arch::SerialLineGuard line;
                arch::SerialWrite("[amdvi] unit has no usable MSI; heartbeat poll devid=");
                SerialWriteHex64(info.device_id);
                arch::SerialWrite("\n");
            }
            continue;
        }
        {
            CtrlLockGuard guard(g_ctrl_lock);
            const u64 ctrl = ReadReg64(info.register_mmio, kRegControl);
            if ((ctrl & kCtrlEventLogEn) == 0u)
                continue; // disabled since the check above
            WriteReg64(info.register_mmio, kRegControl, ctrl | kCtrlEventIntEn);
            info.control_raw = ctrl | kCtrlEventIntEn;
        }
        ++armed;
    }
    if (armed == 0u)
    {
        arch::IrqFreeVector(vector); // no MSI was enabled: nothing can signal it
        arch::SerialWrite("[amdvi] event irq unavailable; heartbeat poll\n");
        return 0u;
    }
    __atomic_store_n(&g_event_irq_vector, vector, __ATOMIC_RELEASE);
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[amdvi] event irq armed vector=");
        SerialWriteHex64(vector);
        arch::SerialWrite(" units=");
        SerialWriteDec(armed);
        arch::SerialWrite("\n");
    }
    // Anything logged before EventIntEn raised no interrupt: take it now.
    (void)AmdViPollEvents();
    return armed;
#else
    return 0u;
#endif
}

::duetos::core::Result<void> AmdViDisableOnMmio(AmdViIommuInfo& info, bool wait_hw_ready)
{
    using namespace amdvi;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 ctrl = 0ULL;
    {
        CtrlLockGuard guard(g_ctrl_lock);
        ctrl = ReadReg64(mmio, kRegControl);
        ctrl &= ~(kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn | kCtrlEventIntEn | kCtrlPprLogEn | kCtrlPprEn);
        WriteReg64(mmio, kRegControl, ctrl);
        ForgetEventIrqThrottleLocked(mmio);
    }

    if (wait_hw_ready)
    {
        if (!SpinUntilReg64(mmio, kRegStatus, kStatusCmdBufRun | kStatusEventLogRun, 0ULL))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    info.control_raw = ctrl;
    info.enabled = false;
    return {};
}

::duetos::core::Result<void> AmdViCompletePaging(AmdViIommuInfo& info, u16 devid, u16 domain_id, u64 iova,
                                                 bool invalidate_devtab, bool all_pages, bool wait_hw_ready)
{
    using namespace amdvi;
    if (info.register_mmio == nullptr || info.cmd_buf_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    AmdViCommand cmds[2]{};
    u32 n = 0u;
    if (invalidate_devtab)
        cmds[n++] = MakeCmdInvalidateDevtabEntry(devid);

    const u64 inv_addr = all_pages ? kCmdInvPagesAllAddr : (iova & ~0xFFFULL);
    cmds[n++] = MakeCmdInvalidateIommuPages(domain_id, inv_addr, all_pages, /*pde_bit=*/true);

    CmdLockGuard guard(CmdLockForUnit(info));
    return SubmitCommandBatchLocked(info, cmds, n, /*with_completion_wait=*/true, wait_hw_ready);
}

namespace
{

// Bring-up step 5 (AmdViProgramOneMmio): wait for the command buffer and event
// log to run, then issue INVALIDATE_IOMMU_ALL + COMPLETION_WAIT (or, when
// EFR.IASup == 0, wait-batched INVALIDATE_DEVTAB_ENTRY for every active DTE
// and INVALIDATE_IOMMU_PAGES(ALL) for every 16-bit DomainID; gm:s13:02).
::duetos::core::Result<void> AmdViInvalidateAfterEnable(AmdViIommuInfo& info, u32 dte_entries, bool wait_hw_ready)
{
    using namespace amdvi;
    void* mmio = info.register_mmio;
    if (wait_hw_ready)
    {
        if (!SpinUntilReg64(mmio, kRegStatus, kStatusCmdBufRun | kStatusEventLogRun,
                            kStatusCmdBufRun | kStatusEventLogRun))
        {
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
        }
    }
    if (info.ia_sup)
    {
        const AmdViCommand inv_all = MakeCmdInvalidateIommuAll();
        CmdLockGuard guard(CmdLockForUnit(info));
        return SubmitCommandBatchLocked(info, &inv_all, 1u, /*with_completion_wait=*/true, wait_hw_ready);
    }

    // Legacy silicon without EFR.IASup (gm:s13:02): every active DTE and every
    // 16-bit DomainID must be invalidated in ring-bounded batches. Without
    // hardware progress (`!wait_hw_ready`), the 256-slot ring cannot hold the
    // full invalidation set, so fail closed before mutating the ring.
    if (dte_entries == 0u || dte_entries > 65536u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!wait_hw_ready)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    constexpr u32 kMaxBatch = kRing4KEntries - 2u; // 254 invalidations + 1 COMPLETION_WAIT = 255
    AmdViCommand batch[kMaxBatch]{};
    u32 batch_n = 0u;

    CmdLockGuard guard(CmdLockForUnit(info));
    auto flush_batch = [&]() -> ::duetos::core::Result<void>
    {
        if (batch_n == 0u)
            return {};
        auto r = SubmitCommandBatchLocked(info, batch, batch_n, /*with_completion_wait=*/true, /*wait_hw_ready=*/true);
        batch_n = 0u;
        return r;
    };

    for (u32 devid = 0u; devid < dte_entries; ++devid)
    {
        batch[batch_n++] = MakeCmdInvalidateDevtabEntry(static_cast<u16>(devid));
        if (batch_n == kMaxBatch)
        {
            auto r = flush_batch();
            if (!r.has_value())
                return r;
        }
    }
    for (u32 dom = 0u; dom <= 0xFFFFu; ++dom)
    {
        batch[batch_n++] = MakeCmdInvalidateIommuPages(static_cast<u16>(dom), kCmdInvPagesAllAddr, /*size_bit=*/true,
                                                       /*pde_bit=*/true);
        if (batch_n == kMaxBatch)
        {
            auto r = flush_batch();
            if (!r.has_value())
                return r;
        }
    }
    return flush_batch();
}

} // namespace

::duetos::core::Result<void> AmdViProgramOneMmio(AmdViIommuInfo& info, const AmdViPagingState& paging,
                                                 bool wait_hw_ready, bool* disabled_preenabled_out)
{
    using namespace amdvi;
    if (disabled_preenabled_out != nullptr)
        *disabled_preenabled_out = false;

    void* mmio = info.register_mmio;
    if (mmio == nullptr || info.cmd_buf_virt == nullptr || info.event_log_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 desired_devtab = EncodeDeviceTableBase(paging.dev_table_phys, paging.dev_table_bytes);
    const u64 desired_cmdbuf = EncodeRingBase(info.cmd_buf_phys, kRingLen256);
    const u64 desired_evlog = EncodeRingBase(info.event_log_phys, kRingLen256);

    const u64 cur_ctrl = ReadReg64(mmio, kRegControl);
    if ((cur_ctrl & kCtrlIommuEn) != 0ULL)
    {
        if (ReadReg64(mmio, kRegDeviceTableBase) == desired_devtab &&
            ReadReg64(mmio, kRegCommandBufferBase) == desired_cmdbuf &&
            ReadReg64(mmio, kRegEventLogBase) == desired_evlog)
        {
            // Already enabled with OUR Device Table and rings — idempotent.
            info.enabled = true;
            return {};
        }

        // BIOS/UEFI pre-enabled the IOMMU with a foreign Device Table or rings.
        // Halt translation, Command Buffer, and Event Log cleanly before reprogramming.
        auto dis_r = AmdViDisableOnMmio(info, wait_hw_ready);
        if (!dis_r.has_value())
            return dis_r;
        if (disabled_preenabled_out != nullptr)
            *disabled_preenabled_out = true;
    }

    // 1. Ensure translation, command buffer, and event log are halted before reprogramming bases.
    {
        CtrlLockGuard guard(g_ctrl_lock);
        u64 ctrl = ReadReg64(mmio, kRegControl);
        ctrl &= ~(kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn);
        WriteReg64(mmio, kRegControl, ctrl);
    }

    // 2. Program Device Table, Command Buffer, and Event Log base registers.
    WriteReg64(mmio, kRegDeviceTableBase, desired_devtab);
    WriteReg64(mmio, kRegCommandBufferBase, desired_cmdbuf);
    WriteReg64(mmio, kRegEventLogBase, desired_evlog);

    // 3. Reset ring head/tail pointers and clear sticky status bits.
    info.cmd_tail_offset = 0u;
    info.event_head_offset = 0u;
    WriteReg64(mmio, kRegCmdHead, 0ULL);
    WriteReg64(mmio, kRegCmdTail, 0ULL);
    WriteReg64(mmio, kRegEventHead, 0ULL);
    WriteReg64(mmio, kRegEventTail, 0ULL);
    WriteReg64(mmio, kRegStatus, kStatusEventOverflow | kStatusEventLogInt | kStatusComWaitInt);

    // 4. Enable translation together with the Event Log and Command Buffer
    // (coherent + posted-write pass). QEMU's amd-iommu runs the command
    // processor only while IommuEn is set (it reports CmdBufRun and executes
    // commands only then), so a global invalidation queued with translation
    // still off never completes and the bring-up timed out there. The Device
    // Table is complete before this write; entries the IOMMU may still cache
    // from firmware are dropped by the invalidation right below, and if that
    // cannot be confirmed translation is switched off again (no half-enabled
    // IOMMU behind a "leaving translation off" log line).
    u64 final_ctrl = 0ULL;
    {
        CtrlLockGuard guard(g_ctrl_lock);
        final_ctrl = ReadReg64(mmio, kRegControl) | kCtrlEventLogEn | kCtrlCmdBufEn | kCtrlCoherent | kCtrlPassPw |
                     kCtrlResPassPw | kCtrlIommuEn;
        WriteReg64(mmio, kRegControl, final_ctrl);
    }
    if ((ReadReg64(mmio, kRegControl) & kCtrlIommuEn) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    auto ready_r = AmdViInvalidateAfterEnable(info, paging.dev_table_entries, wait_hw_ready);
    if (!ready_r.has_value())
    {
        (void)AmdViDisableOnMmio(info, wait_hw_ready);
        return ready_r;
    }

    info.control_raw = final_ctrl;
    info.enabled = true;

#if !defined(DUETOS_HOST_TEST)
    if (wait_hw_ready)
    {
        arch::SerialWrite("[amdvi] iommu[base=");
        SerialWriteHex64(info.register_base_phys);
        arch::SerialWrite("] translation ENABLED (devtab=");
        SerialWriteHex64(paging.dev_table_phys);
        arch::SerialWrite(" pml4=");
        SerialWriteHex64(paging.pml4_phys);
        arch::SerialWrite(")\n");
    }
#endif
    return {};
}

::duetos::core::Result<void> AmdViProgramAndEnable()
{
#if !defined(DUETOS_HOST_TEST)
    if (!AmdViAvailable())
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto paging_r = AmdViPagingGet();
    if (!paging_r.has_value())
        return ::duetos::core::Err{paging_r.error()};
    const AmdViPagingState paging = paging_r.value();

    for (u32 i = 0; i < g_iommu_count; ++i)
    {
        AmdViIommuInfo& info = g_iommus[i];
        if (info.cmd_buf_virt == nullptr)
        {
            auto cmd_r = mm::AllocateFrame();
            if (!cmd_r)
                return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
            auto ev_r = mm::AllocateFrame();
            if (!ev_r)
            {
                mm::FreeFrame(cmd_r.value());
                return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
            }
            auto cw_r = mm::AllocateFrame();
            if (!cw_r)
            {
                mm::FreeFrame(ev_r.value());
                mm::FreeFrame(cmd_r.value());
                return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
            }
            ZeroFrameBytes(cmd_r.value(), amdvi::kPageBytes);
            ZeroFrameBytes(ev_r.value(), amdvi::kPageBytes);
            ZeroFrameBytes(cw_r.value(), amdvi::kPageBytes);
            info.cmd_buf_phys = cmd_r.value();
            info.cmd_buf_virt = mm::PhysToVirt(cmd_r.value());
            info.event_log_phys = ev_r.value();
            info.event_log_virt = mm::PhysToVirt(ev_r.value());
            info.completion_phys = cw_r.value();
            info.completion_virt = static_cast<volatile u64*>(mm::PhysToVirt(cw_r.value()));
        }

        bool disabled_preenabled = false;
        auto r = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/true, &disabled_preenabled);
        if (!r.has_value())
        {
            arch::SerialWrite("[amdvi] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] program FAILED — leaving translation off\n");
            KLOG_WARN_V("iommu/amdvi", "MMIO program failed, error", static_cast<u64>(r.error()));
            for (u32 j = 0u; j < i; ++j)
                (void)AmdViDisableOnMmio(g_iommus[j], /*wait_hw_ready=*/true);
            return r;
        }
        if (disabled_preenabled)
        {
            arch::SerialWrite("[amdvi] iommu[base=");
            SerialWriteHex64(info.register_base_phys);
            arch::SerialWrite("] disabled BIOS pre-enabled translation before re-init\n");
        }
    }
    return {};
#else
    if (!AmdViAvailable())
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

u32 AmdViPollEvents()
{
    if (!AmdViAvailable())
        return 0u;

    u32 total = 0u;
    for (u32 i = 0; i < g_iommu_count; ++i)
    {
        // Re-arm before the drain: a record logged in between is either
        // drained right here or raises the interrupt again.
        RearmEventIrq(i);
        total += DrainUnitSerialized(i, /*from_irq=*/false);
    }
#if !defined(DUETOS_HOST_TEST)
    ReportIrqDrainedEvents();
#endif
    return total;
}

void AmdViSetFaultSink(AmdViFaultSink sink)
{
    __atomic_store_n(&g_amd_fault_sink, sink, __ATOMIC_RELEASE);
}

AmdViEventStats AmdViEventStatsSnapshot()
{
    AmdViEventStats s{};
    s.events_drained = AtomicLoadU64(&g_events_drained_total);
    s.overflows = AtomicLoadU64(&g_event_overflows_total);
    s.last_event = LoadLastEvent();
    return s;
}

::duetos::core::Result<u64> AmdViWalkTables(const amdvi::AmdViDte* dte_table, u32 dte_entries, const u64* pml4,
                                            u64 pml4_phys, const u64* pdpt, u64 pdpt_phys, u16 devid, u64 iova,
                                            bool require_write)
{
    using namespace amdvi;
    if (dte_table == nullptr || devid >= dte_entries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    const AmdViDteConfig dte = DecodeDte(dte_table[devid]);
    if (!dte.valid)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if (!dte.ir || (require_write && !dte.iw))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};

    // AMD IOMMU Spec §2.2.2 Table 7: V=1, TV=0 has no valid translation info.
    if (!dte.tv)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    // Host PT translation disabled (Mode = 0) with TV=1 -> identity passthrough.
    if (dte.mode == kDteModeDisabled)
        return iova;

    const u64* active_pdpt = nullptr;
    if (dte.mode == kDteMode4Level)
    {
        if ((iova >> 48) != 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (pml4 == nullptr || dte.page_table_root != pml4_phys)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        const u32 pml4_idx = static_cast<u32>((iova >> 39) & 0x1FFULL);
        const u64 pml4e = pml4[pml4_idx];
        if (!PteIsPresent(pml4e))
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        if ((pml4e & kPteIr) == 0ULL || (require_write && (pml4e & kPteIw) == 0ULL))
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        if (PteNextLevel(pml4e) != kPteNextLevelPdpt)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        if ((pml4e & kPhysAddrMask) != pdpt_phys || pdpt == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        active_pdpt = pdpt;
    }
    else if (dte.mode == kDteMode3Level)
    {
        if ((iova >> 39) != 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (pdpt == nullptr || dte.page_table_root != pdpt_phys)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        active_pdpt = pdpt;
    }
    else
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    const u32 pdpt_idx = static_cast<u32>((iova >> 30) & 0x1FFULL);
    const u64 pdpte = active_pdpt[pdpt_idx];
    if (!PteIsPresent(pdpte))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if ((pdpte & kPteIr) == 0ULL || (require_write && (pdpte & kPteIw) == 0ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    if (!PteIsLargeLeaf(pdpte))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    const u64 page_size = PteLeafPageSizeBytes(pdpte);
    if (page_size != kGiB)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    const u64 phys_base = PteLeafPhysBase(pdpte);
    return phys_base + (iova & (kGiB - 1ULL));
}

::duetos::core::Result<u64> AmdViWalkWithOps(const PageTableMemOps& ops, const amdvi::AmdViDte* dte_table,
                                             u32 dte_entries, u16 devid, u64 iova, bool require_write)
{
    using namespace amdvi;
    if (!PhysOpsValid(ops) || dte_table == nullptr || devid >= dte_entries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    const AmdViDteConfig dte = DecodeDte(dte_table[devid]);
    if (!dte.valid)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if (!dte.ir || (require_write && !dte.iw))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    if (!dte.tv)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if (dte.mode == kDteModeDisabled)
        return iova;

    u64 pdpt_phys = 0ULL;
    if (dte.mode == kDteMode4Level)
    {
        if (iova >= kVa48Limit)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (dte.page_table_root == 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        const auto* pml4 = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, dte.page_table_root));
        const u64 pml4e = pml4[static_cast<u32>((iova >> 39u) & 0x1FFULL)];
        if (!PteIsPresent(pml4e))
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        if ((pml4e & kPteIr) == 0ULL || (require_write && (pml4e & kPteIw) == 0ULL))
            return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
        if (PteNextLevel(pml4e) != kPteNextLevelPdpt)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        pdpt_phys = pml4e & kPhysAddrMask;
    }
    else if (dte.mode == kDteMode3Level)
    {
        if ((iova >> 39u) != 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        if (dte.page_table_root == 0ULL)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
        pdpt_phys = dte.page_table_root;
    }
    else
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    // Level 3: PDPT (1 GiB leaf or pointer to PD).
    const auto* pdpt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
    const u64 pdpte = pdpt[static_cast<u32>((iova >> 30u) & 0x1FFULL)];
    if (!PteIsPresent(pdpte))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if ((pdpte & kPteIr) == 0ULL || (require_write && (pdpte & kPteIw) == 0ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    if (PteIsLargeLeaf(pdpte))
    {
        const u64 page_size = PteLeafPageSizeBytes(pdpte);
        if (page_size != kGiB)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        return PteLeafPhysBase(pdpte) + (iova & (kGiB - 1ULL));
    }
    if (PteNextLevel(pdpte) != kPteNextLevelPd)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    // Level 2: PD (2 MiB leaf or pointer to PT).
    const u64 pd_phys = pdpte & kPhysAddrMask;
    const auto* pd = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
    const u64 pde = pd[static_cast<u32>((iova >> 21u) & 0x1FFULL)];
    if (!PteIsPresent(pde))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if ((pde & kPteIr) == 0ULL || (require_write && (pde & kPteIw) == 0ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    if (PteIsLargeLeaf(pde))
    {
        const u64 page_size = PteLeafPageSizeBytes(pde);
        if (page_size != kMiB2)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        return PteLeafPhysBase(pde) + (iova & (kMiB2 - 1ULL));
    }
    if (PteNextLevel(pde) != kPteNextLevelPt)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    // Level 1: PT (4 KiB leaf).
    const u64 pt_phys = pde & kPhysAddrMask;
    const auto* pt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pt_phys));
    const u64 pte = pt[static_cast<u32>((iova >> 12u) & 0x1FFULL)];
    if (!PteIsPresent(pte))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if ((pte & kPteIr) == 0ULL || (require_write && (pte & kPteIw) == 0ULL))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};
    if (PteNextLevel(pte) != kPteNextLevelLeaf4K)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    return (pte & kPhysAddrMask) + (iova & (kPageBytes - 1ULL));
}

bool AmdViQuarantineDomainId(AmdViDidAllocator& alloc, u16 domain_id)
{
    const u32 n = (alloc.quarantined_count < kAmdViMaxQuarantinedDomainIds) ? alloc.quarantined_count
                                                                            : kAmdViMaxQuarantinedDomainIds;
    for (u32 i = 0u; i < n; ++i)
    {
        if (alloc.quarantined_dids[i] == domain_id)
            return true;
    }
    if (alloc.quarantined_count >= kAmdViMaxQuarantinedDomainIds)
    {
        alloc.quarantined_count = kAmdViMaxQuarantinedDomainIds + 1u; // refuse all future allocations
        return false;
    }
    alloc.quarantined_dids[alloc.quarantined_count++] = domain_id;
    return true;
}

namespace
{

// Round-robin isolated DomainID: with an allocator, a freed id is reused only
// after the whole 16-bit space was offered and quarantined ids never are.
// Without one (direct *WithOps callers in tests), the lowest free id.
u16 AllocAmdIsolatedDomainId(AmdViDidAllocator* alloc, const AmdViDeviceDomain* domains, u32 max_domains)
{
    constexpr u32 kLimit = 0x10000u;
    constexpr u32 kSpan = kLimit - kAmdViFirstIsolatedDomainId;
    if (alloc != nullptr && alloc->quarantined_count > kAmdViMaxQuarantinedDomainIds)
        return 0u;
    u32 cand = kAmdViFirstIsolatedDomainId;
    if (alloc != nullptr && alloc->next_did >= kAmdViFirstIsolatedDomainId)
        cand = alloc->next_did;
    for (u32 probe = 0u; probe < kSpan; ++probe)
    {
        const u16 did = static_cast<u16>(cand);
        cand = (cand + 1u >= kLimit) ? kAmdViFirstIsolatedDomainId : cand + 1u;
        bool skip = false;
        if (alloc != nullptr)
        {
            const u32 n = (alloc->quarantined_count < kAmdViMaxQuarantinedDomainIds) ? alloc->quarantined_count
                                                                                     : kAmdViMaxQuarantinedDomainIds;
            for (u32 q = 0u; q < n && !skip; ++q)
                skip = alloc->quarantined_dids[q] == did;
        }
        for (u32 i = 0u; i < max_domains && !skip; ++i)
            skip = domains[i].active && domains[i].domain_id == did;
        if (skip)
            continue;
        if (alloc != nullptr)
            alloc->next_did = static_cast<u16>(cand);
        return did;
    }
    return 0u;
}

void StoreDteQword(amdvi::AmdViDte* slot, u32 qword, u64 value)
{
    // Volatile 8-byte stores keep program order; x86 TSO keeps it for the
    // IOMMU's coherent table walker.
    *reinterpret_cast<volatile u64*>(&slot->qword[qword]) = value;
#if defined(DUETOS_HOST_TEST)
    if (g_host_dte_store_hook != nullptr)
        g_host_dte_store_hook(slot, qword, value);
#endif
}

} // namespace

void AmdViWriteDte(amdvi::AmdViDte* slot, const amdvi::AmdViDte& next)
{
    using namespace amdvi;
    if (slot == nullptr)
        return;
    // Step 1: block. V=1, TV=1, IR=IW=0 aborts every DMA whatever the other
    // qwords say, so the following stores never expose a torn translation.
    const u64 cur0 = *reinterpret_cast<const volatile u64*>(&slot->qword[0]);
    StoreDteQword(slot, 0u, (cur0 & ~(kDteQ0Ir | kDteQ0Iw)) | kDteQ0Valid | kDteQ0Tv);
    // Step 2: everything but qword 0.
    StoreDteQword(slot, 1u, next.qword[1]);
    StoreDteQword(slot, 2u, next.qword[2]);
    StoreDteQword(slot, 3u, next.qword[3]);
    // Step 3: the final qword 0 publishes the new translation.
    StoreDteQword(slot, 0u, next.qword[0]);
}

amdvi::AmdViDte AmdViComposeDtePreservingIr(const amdvi::AmdViDte& current, const amdvi::AmdViDteConfig& next_cfg)
{
    amdvi::AmdViDte out = EncodeDte(next_cfg);
    out.qword[2] = current.qword[2];
    out.qword[3] = current.qword[3];
    return out;
}

amdvi::AmdViDte AmdViBlockedDte(const amdvi::AmdViDte& current)
{
    using namespace amdvi;
    AmdViDte out{};
    out.qword[0] = kDteQ0Valid | kDteQ0Tv; // Mode=0, IR=IW=0: all DMA aborted
    out.qword[1] = current.qword[1] & kDteQ1DomainIdMask;
    out.qword[2] = current.qword[2];
    out.qword[3] = current.qword[3];
    return out;
}

#if defined(DUETOS_HOST_TEST)
void AmdViSetDteStoreHookForHostTest(AmdViDteStoreHook hook)
{
    g_host_dte_store_hook = hook;
}
#endif

::duetos::core::Result<void> AmdViAssignLegacyIdentityWithOps(amdvi::AmdViDte* dte_table, u32 dte_entries,
                                                              const AmdViPagingState& paging, u16 devid)
{
    if (dte_table == nullptr || devid >= dte_entries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!paging.default_unity_only || paging.legacy_pml4_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    amdvi::AmdViDteConfig cfg = AmdViBuildDefaultDteConfig(IommuPolicyMode::Strict, paging.legacy_pml4_phys, false);
    cfg.domain_id = kAmdViLegacyIdentityDomainId;
    AmdViWriteDte(&dte_table[devid], AmdViComposeDtePreservingIr(dte_table[devid], cfg));
    return {};
}

::duetos::core::Result<void> AmdViSetDteSuppressFaultWithOps(amdvi::AmdViDte* dte_table, u32 dte_entries, u16 devid)
{
    using namespace amdvi;
    if (dte_table == nullptr || devid >= dte_entries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u64 q0 = *reinterpret_cast<const volatile u64*>(&dte_table[devid].qword[0]);
    if ((q0 & kDteQ0Valid) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    // One 8-byte store: only the suppress bit changes.
    const u64 q1 = *reinterpret_cast<const volatile u64*>(&dte_table[devid].qword[1]);
    StoreDteQword(&dte_table[devid], 1u, q1 | kDteQ1SuppressFault);
    return {};
}

::duetos::core::Result<void> AmdViAssignLegacyIdentity(u16 devid)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    ::duetos::core::Result<void> r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    {
        sync::SpinLockGuard guard(g_domain_lock);
        bool isolated = false;
        for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
            isolated = isolated || (g_domains[i].active && g_domains[i].devid == devid);
        auto* dte_virt = static_cast<amdvi::AmdViDte*>(mm::PhysToVirt(g_paging.dev_table_phys));
        if (isolated)
            r = ::duetos::core::Err{::duetos::core::ErrorCode::Busy}; // a driver already isolated it
        else
            r = AmdViAssignLegacyIdentityWithOps(dte_virt, g_paging.dev_table_entries, g_paging, devid);
    }
    if (!r.has_value())
        return r;
    return FlushAllAmdViIommusChecked(devid, kAmdViLegacyIdentityDomainId, 0ULL, /*inv_devtab=*/true,
                                      /*all_pages=*/true);
#else
    (void)devid;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> AmdViSuppressDeviceFaults(u16 devid)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    ::duetos::core::Result<void> r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    u16 did = 0u;
    {
        sync::SpinLockGuard guard(g_domain_lock);
        auto* dte_virt = static_cast<amdvi::AmdViDte*>(mm::PhysToVirt(g_paging.dev_table_phys));
        r = AmdViSetDteSuppressFaultWithOps(dte_virt, g_paging.dev_table_entries, devid);
        if (r.has_value())
            did = static_cast<u16>(dte_virt[devid].qword[1] & amdvi::kDteQ1DomainIdMask);
    }
    if (!r.has_value())
        return r;
    return FlushAllAmdViIommusChecked(devid, did, 0ULL, /*inv_devtab=*/true, /*all_pages=*/false);
#else
    (void)devid;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<u16> AmdViAssignDeviceDomainWithOps(const PageTableMemOps& ops, amdvi::AmdViDte* dte_table,
                                                           u32 dte_entries, AmdViDeviceDomain* domains, u32 max_domains,
                                                           u16 pci_segment, u16 devid, const UnityRange* all_unity,
                                                           u32 all_unity_count, AmdViDidAllocator* did_alloc)
{
    using namespace amdvi;
    if (!OpsValid(ops) || dte_table == nullptr || devid >= dte_entries || domains == nullptr || max_domains == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u32 free_slot = max_domains;
    for (u32 i = 0u; i < max_domains; ++i)
    {
        if (domains[i].active)
        {
            if (domains[i].pci_segment == pci_segment && domains[i].devid == devid)
                return domains[i].domain_id;
        }
        else if (free_slot == max_domains)
        {
            free_slot = i;
        }
    }
    if (free_slot == max_domains)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    UnityRange dev_unity[kAmdViMaxDeviceUnityRegions]{};
    const u32 dev_unity_count = (all_unity != nullptr && all_unity_count > 0u)
                                    ? FilterAndMergeUnityRegionsForDevice(all_unity, all_unity_count, pci_segment,
                                                                          devid, dev_unity, kAmdViMaxDeviceUnityRegions)
                                    : 0u;

    for (u32 i = 0u; i < dev_unity_count; ++i)
    {
        if (dev_unity[i].phys_end > kVa48Limit)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    const u64 iso_pml4_phys = ops.alloc_frame(ops.ctx);
    if (iso_pml4_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    ZeroPageOps(ops, iso_pml4_phys);

    // Pre-map all matching IVMD + critical unity regions BEFORE switching DTE.
    for (u32 i = 0u; i < dev_unity_count; ++i)
    {
        auto map_r = AmdViMapIdentityRangeWithOps(ops, iso_pml4_phys, dev_unity[i].phys_start, dev_unity[i].phys_end,
                                                  dev_unity[i].read, dev_unity[i].write);
        if (!map_r.has_value())
        {
            AmdViFreeIoPtTreeWithOps(ops, iso_pml4_phys);
            return ::duetos::core::Err{map_r.error()};
        }
    }

    const u16 dom_id = AllocAmdIsolatedDomainId(did_alloc, domains, max_domains);
    if (dom_id == 0u)
    {
        AmdViFreeIoPtTreeWithOps(ops, iso_pml4_phys);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    AmdViDteConfig dte_cfg = AmdViBuildDefaultDteConfig(IommuPolicyMode::Strict, iso_pml4_phys, false);
    dte_cfg.domain_id = dom_id;
    AmdViWriteDte(&dte_table[devid], AmdViComposeDtePreservingIr(dte_table[devid], dte_cfg));

    AmdViDeviceDomain& slot = domains[free_slot];
    slot = AmdViDeviceDomain{};
    slot.active = true;
    slot.pci_segment = pci_segment;
    slot.devid = devid;
    slot.domain_id = dom_id;
    slot.pml4_phys = iso_pml4_phys;
    slot.unity_count = dev_unity_count;
    for (u32 i = 0u; i < dev_unity_count; ++i)
        slot.unity_regions[i] = dev_unity[i];
    slot.mapped_page_count = 0u;

    return dom_id;
}

::duetos::core::Result<void> AmdViMapDevicePagesWithOps(const PageTableMemOps& ops, AmdViDeviceDomain& domain, u64 iova,
                                                        u64 phys, u32 page_count, bool ir, bool iw)
{
    using namespace amdvi;
    if (!OpsValid(ops) || !domain.active || domain.pml4_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (page_count == 0u || (iova & 0xFFFULL) != 0ULL || (phys & 0xFFFULL) != 0ULL || (!ir && !iw))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 bytes = static_cast<u64>(page_count) * kPageBytes;
    if (iova > kVa48Limit || bytes > (kVa48Limit - iova) || phys > kIommuMaxPhys52 || bytes > (kIommuMaxPhys52 - phys))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Preserve IVMD / critical unity regions: fail closed on overlap.
    if (UnityRegionsOverlapSpan(domain.unity_regions, domain.unity_count, iova, iova + bytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};

    for (u32 i = 0u; i < page_count; ++i)
    {
        const u64 off = static_cast<u64>(i) * kPageBytes;
        auto r = MapLeafPageAmd(ops, domain.pml4_phys, iova + off, phys + off, kPageBytes, ir, iw);
        if (!r.has_value())
        {
            // Roll back all pages mapped earlier in this call so a partial map never leaks.
            for (u32 k = 0u; k < i; ++k)
            {
                const u64 rollback_off = static_cast<u64>(k) * kPageBytes;
                (void)UnmapPage4KAmd(ops, domain.pml4_phys, iova + rollback_off);
            }
            return r;
        }
    }
    domain.mapped_page_count += page_count;
    return {};
}

::duetos::core::Result<void> AmdViUnmapDevicePagesWithOps(const PageTableMemOps& ops, AmdViDeviceDomain& domain,
                                                          u64 iova, u32 page_count)
{
    using namespace amdvi;
    if (!PhysOpsValid(ops) || !domain.active || domain.pml4_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (page_count == 0u || (iova & 0xFFFULL) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u64 bytes = static_cast<u64>(page_count) * kPageBytes;
    if (iova > kVa48Limit || bytes > (kVa48Limit - iova))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Fail closed before mutating any PTE if the unmap span touches a unity-protected region.
    if (UnityRegionsOverlapSpan(domain.unity_regions, domain.unity_count, iova, iova + bytes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::PermissionDenied};

    u32 unmapped = 0u;
    for (u32 i = 0u; i < page_count; ++i)
    {
        const u64 off = static_cast<u64>(i) * kPageBytes;
        if (UnmapPage4KAmd(ops, domain.pml4_phys, iova + off))
            ++unmapped;
    }
    if (domain.mapped_page_count >= unmapped)
        domain.mapped_page_count -= unmapped;
    else
        domain.mapped_page_count = 0u;
    return {};
}

void AmdViFreeIoPtTreeWithOps(const PageTableMemOps& ops, u64 pml4_phys)
{
    using namespace amdvi;
    if (!PhysOpsValid(ops) || ops.free_frame == nullptr || pml4_phys == 0ULL)
        return;

    const auto* pml4 = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pml4_phys));
    for (u32 i = 0u; i < kTableEntries; ++i)
    {
        const u64 pml4e = pml4[i];
        if (!PteIsPresent(pml4e) || PteNextLevel(pml4e) != kPteNextLevelPdpt)
            continue;
        const u64 pdpt_phys = pml4e & kPhysAddrMask;
        if (pdpt_phys == 0ULL)
            continue;

        const auto* pdpt = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pdpt_phys));
        for (u32 j = 0u; j < kTableEntries; ++j)
        {
            const u64 pdpte = pdpt[j];
            if (!PteIsPresent(pdpte) || PteIsLargeLeaf(pdpte) || PteNextLevel(pdpte) != kPteNextLevelPd)
                continue;
            const u64 pd_phys = pdpte & kPhysAddrMask;
            if (pd_phys == 0ULL)
                continue;

            const auto* pd = static_cast<const volatile u64*>(ops.phys_to_virt(ops.ctx, pd_phys));
            for (u32 k = 0u; k < kTableEntries; ++k)
            {
                const u64 pde = pd[k];
                if (!PteIsPresent(pde) || PteIsLargeLeaf(pde) || PteNextLevel(pde) != kPteNextLevelPt)
                    continue;
                const u64 pt_phys = pde & kPhysAddrMask;
                if (pt_phys != 0ULL)
                    ops.free_frame(ops.ctx, pt_phys);
            }
            ops.free_frame(ops.ctx, pd_phys);
        }
        ops.free_frame(ops.ctx, pdpt_phys);
    }
    ops.free_frame(ops.ctx, pml4_phys);
}

::duetos::core::Result<void> AmdViDestroyDeviceDomainWithOps(const PageTableMemOps& ops, amdvi::AmdViDte* dte_table,
                                                             u32 dte_entries, const AmdViPagingState& paging,
                                                             AmdViDeviceDomain* domains, u32 max_domains, u16 domain_id,
                                                             IommuDetachMode detach_mode, u16* detached_devid_out,
                                                             u64* detached_pml4_out)
{
    using namespace amdvi;
    if (detached_devid_out != nullptr)
        *detached_devid_out = 0u;
    if (detached_pml4_out != nullptr)
        *detached_pml4_out = 0ULL;
    if (!PhysOpsValid(ops) || dte_table == nullptr || dte_entries == 0u || domains == nullptr || max_domains == 0u ||
        domain_id < kAmdViFirstIsolatedDomainId)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    AmdViDeviceDomain* target = nullptr;
    for (u32 i = 0u; i < max_domains; ++i)
    {
        if (domains[i].active && domains[i].domain_id == domain_id)
        {
            target = &domains[i];
            break;
        }
    }
    if (target == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if (target->devid >= dte_entries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    const u16 devid = target->devid;
    const u64 old_pml4 = target->pml4_phys;

    if (detach_mode == IommuDetachMode::FailClosed)
    {
        // Blocked, not zeroed: an all-zero DTE has V=0, which does not
        // translate. Interrupt-remapping qwords are kept.
        AmdViWriteDte(&dte_table[devid], AmdViBlockedDte(dte_table[devid]));
    }
    else
    {
        const IommuPolicyMode restore_policy =
            paging.passthrough_hw ? IommuPolicyMode::Passthrough : IommuPolicyMode::Strict;
        const AmdViDteConfig def_cfg =
            AmdViBuildDefaultDteConfig(restore_policy, paging.pml4_phys, paging.passthrough_hw);
        AmdViWriteDte(&dte_table[devid], AmdViComposeDtePreservingIr(dte_table[devid], def_cfg));
    }

    *target = AmdViDeviceDomain{};

    if (detached_devid_out != nullptr)
        *detached_devid_out = devid;
    if (detached_pml4_out != nullptr)
        *detached_pml4_out = old_pml4;

    if (ops.free_frame != nullptr && old_pml4 != 0ULL)
        AmdViFreeIoPtTreeWithOps(ops, old_pml4);

    return {};
}

::duetos::core::Result<u16> AmdViAssignDeviceDomain(u16 devid, u16 pci_segment)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    UnityRange raw_unity[kMaxMergeUnityInputs]{};
    const u32 raw_unity_count = CollectKernelAmdUnityRegions(raw_unity, kMaxMergeUnityInputs, nullptr);

    UnityRange dev_unity[kAmdViMaxDeviceUnityRegions]{};
    const u32 dev_unity_count = FilterAndMergeUnityRegionsForDevice(raw_unity, raw_unity_count, pci_segment, devid,
                                                                    dev_unity, kAmdViMaxDeviceUnityRegions);

    // Pre-allocate isolated PML4 + unity intermediate frames OUTSIDE g_domain_lock.
    const u32 unity_frames = ComputeUnityFramesNeededAmd(dev_unity, dev_unity_count);
    const u32 needed = (unity_frames > PreallocFramePoolAmd::kCapacity - 1u) ? (PreallocFramePoolAmd::kCapacity + 1u)
                                                                             : (1u + unity_frames);
    PreallocFramePoolAmd pool{};
    if (!pool.Reserve(needed))
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    ::duetos::core::Result<u16> assign_r = ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    {
        sync::SpinLockGuard guard(g_domain_lock);
        auto* dte_virt = static_cast<amdvi::AmdViDte*>(mm::PhysToVirt(g_paging.dev_table_phys));
        assign_r = AmdViAssignDeviceDomainWithOps(pool.Ops(), dte_virt, g_paging.dev_table_entries, g_domains,
                                                  kAmdViMaxIsolatedDomains, pci_segment, devid, raw_unity,
                                                  raw_unity_count, &g_did_alloc);
    }

    pool.ReleaseUnused();
    if (!assign_r.has_value())
        return assign_r;

    // The DTE now names the isolated domain, but until the invalidation
    // completes the IOMMU may keep using the cached previous DTE (identity or
    // passthrough). Reporting success then would claim an isolation the
    // hardware does not enforce: tear the domain down fail-closed instead
    // (destroy quarantines the id if its own flush fails too).
    auto flush_r = FlushAllAmdViIommusChecked(devid, assign_r.value(), 0ULL, /*inv_devtab=*/true, /*all_pages=*/true);
    if (!flush_r.has_value())
    {
        KLOG_WARN_V("iommu/amdvi", "assign: DTE invalidation failed; domain destroyed fail-closed", devid);
        (void)AmdViDestroyDeviceDomain(assign_r.value(), IommuDetachMode::FailClosed);
        return ::duetos::core::Err{flush_r.error()};
    }
    return assign_r.value();
#else
    (void)devid;
    (void)pci_segment;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> AmdViMapDevicePages(u16 devid, u64 iova, u64 phys, u32 page_count, bool ir, bool iw)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    const u32 needed = ComputeMapFramesNeededAmd(iova, page_count);
    PreallocFramePoolAmd pool{};
    if (needed > 0u && !pool.Reserve(needed))
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    u16 dom_id = 0u;
    bool attempted = false;
    ::duetos::core::Result<void> map_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_domain_lock);
        AmdViDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].devid == devid)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            dom_id = target->domain_id;
            attempted = true;
            map_r = AmdViMapDevicePagesWithOps(pool.Ops(), *target, iova, phys, page_count, ir, iw);
        }
    }

    pool.ReleaseUnused();
    // Flush IOTLB on both success and mid-loop rolled-back failure so no stale
    // entries persist; a failed flush is the caller's error too.
    if (attempted && dom_id != 0u)
    {
        auto flush_r = FlushAllAmdViIommusChecked(devid, dom_id, iova, /*inv_devtab=*/false,
                                                  /*all_pages=*/(!map_r.has_value() || page_count > 1u));
        if (map_r.has_value() && !flush_r.has_value())
            return flush_r;
    }
    return map_r;
#else
    (void)devid;
    (void)iova;
    (void)phys;
    (void)page_count;
    (void)ir;
    (void)iw;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> AmdViUnmapDevicePages(u16 devid, u64 iova, u32 page_count)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    u16 dom_id = 0u;
    ::duetos::core::Result<void> unmap_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_domain_lock);
        AmdViDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].devid == devid)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            unmap_r = AmdViUnmapDevicePagesWithOps(KernelPhysOnlyOpsAmd(), *target, iova, page_count);
            if (unmap_r.has_value())
                dom_id = target->domain_id;
        }
    }

    if (!unmap_r.has_value())
        return unmap_r;
    // Until the IOTLB invalidation completes the device may still reach the
    // old pages: a failed flush must reach the caller so it does not free them.
    return FlushAllAmdViIommusChecked(devid, dom_id, iova, /*inv_devtab=*/false, /*all_pages=*/(page_count > 1u));
#else
    (void)devid;
    (void)iova;
    (void)page_count;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

const AmdViDeviceDomain* AmdViLookupDeviceDomain(u16 devid)
{
#if !defined(DUETOS_HOST_TEST)
    sync::SpinLockGuard guard(g_domain_lock);
    for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
    {
        if (g_domains[i].active && g_domains[i].devid == devid)
            return &g_domains[i];
    }
#else
    (void)devid;
#endif
    return nullptr;
}

const AmdViDeviceDomain* AmdViLookupDeviceDomainById(u16 domain_id)
{
#if !defined(DUETOS_HOST_TEST)
    if (domain_id < kAmdViFirstIsolatedDomainId)
        return nullptr;
    sync::SpinLockGuard guard(g_domain_lock);
    for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
    {
        if (g_domains[i].active && g_domains[i].domain_id == domain_id)
            return &g_domains[i];
    }
#else
    (void)domain_id;
#endif
    return nullptr;
}

::duetos::core::Result<void> AmdViMapDeviceDomainPages(u16 domain_id, u64 iova, u64 phys, u32 page_count, bool ir,
                                                       bool iw)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (domain_id < kAmdViFirstIsolatedDomainId)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 needed = ComputeMapFramesNeededAmd(iova, page_count);
    PreallocFramePoolAmd pool{};
    if (needed > 0u && !pool.Reserve(needed))
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

    u16 devid = 0u;
    bool attempted = false;
    ::duetos::core::Result<void> map_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_domain_lock);
        AmdViDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].domain_id == domain_id)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            devid = target->devid;
            attempted = true;
            map_r = AmdViMapDevicePagesWithOps(pool.Ops(), *target, iova, phys, page_count, ir, iw);
        }
    }

    pool.ReleaseUnused();
    if (attempted)
    {
        // A failed flush after a successful page-table write is reported (as
        // VT-d does): the DMA layer then rolls the range back and keeps it
        // stuck if that cannot be proven either (dma.cpp DmaMapRange).
        auto flush_r = FlushAllAmdViIommusChecked(devid, domain_id, iova, /*inv_devtab=*/false,
                                                  /*all_pages=*/(!map_r.has_value() || page_count > 1u));
        if (map_r.has_value() && !flush_r.has_value())
            return flush_r;
    }
    return map_r;
#else
    (void)domain_id;
    (void)iova;
    (void)phys;
    (void)page_count;
    (void)ir;
    (void)iw;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> AmdViUnmapDeviceDomainPages(u16 domain_id, u64 iova, u32 page_count)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (domain_id < kAmdViFirstIsolatedDomainId)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u16 devid = 0u;
    ::duetos::core::Result<void> unmap_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_domain_lock);
        AmdViDeviceDomain* target = nullptr;
        for (u32 i = 0u; i < kAmdViMaxIsolatedDomains; ++i)
        {
            if (g_domains[i].active && g_domains[i].domain_id == domain_id)
            {
                target = &g_domains[i];
                break;
            }
        }
        if (target != nullptr)
        {
            unmap_r = AmdViUnmapDevicePagesWithOps(KernelPhysOnlyOpsAmd(), *target, iova, page_count);
            if (unmap_r.has_value())
                devid = target->devid;
        }
    }

    if (!unmap_r.has_value())
        return unmap_r;
    // The PTEs are gone but the IOTLB may still hold them until the
    // invalidation completes: report a failed flush so IommuUnmapDeviceRange
    // -> DmaUnmapRange keeps the range stuck and FreeDmaCoherent leaks the
    // frames instead of reusing memory the device can still reach.
    return FlushAllAmdViIommusChecked(devid, domain_id, iova, /*inv_devtab=*/false,
                                      /*all_pages=*/(page_count > 1u));
#else
    (void)domain_id;
    (void)iova;
    (void)page_count;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

::duetos::core::Result<void> AmdViDestroyDeviceDomain(u16 domain_id, IommuDetachMode detach_mode)
{
#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (domain_id < kAmdViFirstIsolatedDomainId)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u16 detached_devid = 0u;
    u64 detached_pml4 = 0ULL;
    ::duetos::core::Result<void> destroy_r = ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    {
        sync::SpinLockGuard guard(g_domain_lock);
        auto* dte_virt = static_cast<amdvi::AmdViDte*>(mm::PhysToVirt(g_paging.dev_table_phys));
        destroy_r = AmdViDestroyDeviceDomainWithOps(KernelPhysOnlyOpsAmd(), dte_virt, g_paging.dev_table_entries,
                                                    g_paging, g_domains, kAmdViMaxIsolatedDomains, domain_id,
                                                    detach_mode, &detached_devid, &detached_pml4);
    }
    if (!destroy_r.has_value())
        return destroy_r;

    // Flush DTE + IOTLB BEFORE freeing detached I/O page-table frames. A
    // failed flush means the IOMMU may still cache the detached tree and
    // translations tagged with this domain id: leak the tree and never
    // reuse the id.
    auto flush_r = FlushAllAmdViIommusChecked(detached_devid, domain_id, 0ULL, /*inv_devtab=*/true,
                                              /*all_pages=*/true);
    if (!flush_r.has_value())
    {
        arch::SerialWrite("[amdvi] destroy domain flush FAILED -- quarantining detached tree and domain id\n");
        sync::SpinLockGuard guard(g_domain_lock);
        (void)AmdViQuarantineDomainId(g_did_alloc, domain_id);
        return flush_r;
    }
    if (detached_pml4 != 0ULL)
        AmdViFreeIoPtTreeWithOps(KernelMemOpsAmd(), detached_pml4);
    return {};
#else
    (void)domain_id;
    (void)detach_mode;
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

u32 EncodeAmdViIrte4B(const AmdViIrteConfig& cfg)
{
    // AMD IOMMU Spec §2.2.5.1 Table 20 (32-bit legacy IRTE; GuestMode=0).
    u32 raw = 0u;
    if (cfg.remap_en)
        raw |= (1u << 0u);
    if (cfg.sup_iopf)
        raw |= (1u << 1u);
    raw |= (static_cast<u32>(static_cast<u8>(cfg.int_type) & 0x7u) << 2u);
    if (cfg.rq_eoi)
        raw |= (1u << 5u);
    if (cfg.logical_dest)
        raw |= (1u << 6u);
    // Bit 7 (GuestMode) is reserved 0 in 4-byte legacy format.
    raw |= ((cfg.dest_apic_id & 0xFFu) << 8u);
    raw |= (static_cast<u32>(cfg.vector) << 16u);
    return raw;
}

AmdViIrteConfig DecodeAmdViIrte4B(u32 raw)
{
    AmdViIrteConfig cfg{};
    cfg.remap_en = (raw & (1u << 0u)) != 0u;
    cfg.sup_iopf = (raw & (1u << 1u)) != 0u;
    cfg.int_type = static_cast<AmdViIntType>((raw >> 2u) & 0x7u);
    cfg.rq_eoi = (raw & (1u << 5u)) != 0u;
    cfg.logical_dest = (raw & (1u << 6u)) != 0u;
    cfg.guest_mode = (raw & (1u << 7u)) != 0u;
    cfg.dest_apic_id = (raw >> 8u) & 0xFFu;
    cfg.vector = static_cast<u8>((raw >> 16u) & 0xFFu);
    return cfg;
}

AmdViIrte16B EncodeAmdViIrte16B(const AmdViIrteConfig& cfg)
{
    // AMD IOMMU Spec §2.2.5.2 Table 21 (128-bit GA / x2APIC IRTE, GuestMode=0):
    //   qword[0]: [0]=RemapEn, [1]=SupIOPF, [4:2]=IntType, [5]=RQEOI, [6]=DM,
    //             [7]=GuestMode, [31:8]=Destination[23:0]
    //   qword[1]: [7:0]=Vector, [63:56]=Destination[31:24]
    AmdViIrte16B irte{};
    u64 q0 = 0ULL;
    if (cfg.remap_en)
        q0 |= (1ULL << 0u);
    if (cfg.sup_iopf)
        q0 |= (1ULL << 1u);
    q0 |= (static_cast<u64>(static_cast<u8>(cfg.int_type) & 0x7u) << 2u);
    if (cfg.rq_eoi)
        q0 |= (1ULL << 5u);
    if (cfg.logical_dest)
        q0 |= (1ULL << 6u);
    if (cfg.guest_mode)
        q0 |= (1ULL << 7u);
    q0 |= ((static_cast<u64>(cfg.dest_apic_id) & 0x00FFFFFFULL) << 8u);

    u64 q1 = static_cast<u64>(cfg.vector);
    q1 |= ((static_cast<u64>(cfg.dest_apic_id >> 24u) & 0xFFULL) << 56u);

    irte.qword[0] = q0;
    irte.qword[1] = q1;
    return irte;
}

AmdViIrteConfig DecodeAmdViIrte16B(const AmdViIrte16B& irte)
{
    AmdViIrteConfig cfg{};
    const u64 q0 = irte.qword[0];
    const u64 q1 = irte.qword[1];
    cfg.remap_en = (q0 & (1ULL << 0u)) != 0ULL;
    cfg.sup_iopf = (q0 & (1ULL << 1u)) != 0ULL;
    cfg.int_type = static_cast<AmdViIntType>((q0 >> 2u) & 0x7ULL);
    cfg.rq_eoi = (q0 & (1ULL << 5u)) != 0ULL;
    cfg.logical_dest = (q0 & (1ULL << 6u)) != 0ULL;
    cfg.guest_mode = (q0 & (1ULL << 7u)) != 0ULL;
    const u32 dest_lo24 = static_cast<u32>((q0 >> 8u) & 0x00FFFFFFULL);
    const u32 dest_hi8 = static_cast<u32>((q1 >> 56u) & 0xFFULL);
    cfg.dest_apic_id = dest_lo24 | (dest_hi8 << 24u);
    cfg.vector = static_cast<u8>(q1 & 0xFFULL);
    return cfg;
}

::duetos::core::Result<void> AmdViProgramDteIntrRemap(amdvi::AmdViDte* dte, const AmdViDteIntRemapConfig& cfg)
{
    using namespace amdvi;
    if (dte == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cfg.int_tab_len > kAmdViMaxIntTabLen)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cfg.int_ctl > kAmdViDteIntCtlRemap)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((cfg.int_table_root_phys & 0x3FULL) != 0ULL || cfg.int_table_root_phys >= kIommuMaxPhys52)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (cfg.iv && cfg.int_table_root_phys == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u64 q2 = dte->qword[2] & ~kAmdViDteQ2IrFieldMask;
    if (cfg.iv)
        q2 |= kDteQ2Iv;
    q2 |= (static_cast<u64>(cfg.int_tab_len & 0xFu) << kAmdViDteQ2IntTabLenShift);
    if (cfg.ignore_unmapped)
        q2 |= kAmdViDteQ2Ig;
    q2 |= (cfg.int_table_root_phys & kAmdViDteQ2IntTableRootMask);
    q2 |= (static_cast<u64>(cfg.int_ctl & 0x3u) << kAmdViDteQ2IntCtlShift);
    dte->qword[2] = q2;
    return {};
}

AmdViDteIntRemapConfig AmdViDecodeDteIntrRemap(const amdvi::AmdViDte& dte)
{
    using namespace amdvi;
    AmdViDteIntRemapConfig cfg{};
    const u64 q2 = dte.qword[2];
    cfg.iv = (q2 & kDteQ2Iv) != 0ULL;
    cfg.int_tab_len = static_cast<u8>((q2 & kAmdViDteQ2IntTabLenMask) >> kAmdViDteQ2IntTabLenShift);
    cfg.ignore_unmapped = (q2 & kAmdViDteQ2Ig) != 0ULL;
    cfg.int_table_root_phys = q2 & kAmdViDteQ2IntTableRootMask;
    cfg.int_ctl = static_cast<u8>((q2 & kAmdViDteQ2IntCtlMask) >> kAmdViDteQ2IntCtlShift);
    return cfg;
}

amdvi::AmdViCommand AmdViMakeCmdInvalidateIntTable(u16 device_id)
{
    using namespace amdvi;
    AmdViCommand cmd{};
    cmd.qword[0] =
        (static_cast<u64>(AmdViCmdOpcode::InvalidateIntTable) << kCmdOpcodeShift) | static_cast<u64>(device_id);
    cmd.qword[1] = 0ULL;
    return cmd;
}

::duetos::core::Result<void> AmdViInvalidateInterruptTable(AmdViIommuInfo& info, u16 device_id, bool wait_hw_ready)
{
    if (info.register_mmio == nullptr || info.cmd_buf_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const amdvi::AmdViCommand cmd = AmdViMakeCmdInvalidateIntTable(device_id);
    CmdLockGuard guard(CmdLockForUnit(info));
    return SubmitCommandBatchLocked(info, &cmd, 1u, /*with_completion_wait=*/true, wait_hw_ready);
}

::duetos::core::Result<void> AmdViFlushAllInterruptTablesChecked(u16 device_id, bool wait_hw_ready)
{
    ::duetos::core::Result<void> first{};
    if (!AmdViAvailable())
        return first;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!g_iommus[i].enabled)
            continue;
        auto r = AmdViInvalidateInterruptTable(g_iommus[i], device_id, wait_hw_ready);
        if (!r.has_value() && first.has_value())
            first = r;
    }
    return first;
}

void AmdViFlushAllInterruptTables(u16 device_id, bool wait_hw_ready)
{
    (void)AmdViFlushAllInterruptTablesChecked(device_id, wait_hw_ready);
}

u32 AmdViEncodeMsiAddress(u32 apic_base)
{
    return (apic_base & kAmdViMsiBaseMask) == kAmdViMsiBaseAddr ? apic_base : kAmdViMsiBaseAddr;
}

u32 AmdViEncodeMsiDataForIrte(u16 irte_index)
{
    return static_cast<u32>(irte_index) & kAmdViMsiIndexMask;
}

u64 AmdViEncodeIoapicRteForIrte(u16 irte_index, bool level_trigger, bool active_low, bool masked)
{
    // Standard x86 IOAPIC RTE carrying the 8-bit IRT index in Vector[7:0];
    // AMD-Vi identifies the IOAPIC via its IVHD SpecialDevice Source DeviceID.
    u64 rte = static_cast<u64>(irte_index & 0xFFu);
    if (active_low)
        rte |= (1ULL << 13u);
    if (level_trigger)
        rte |= (1ULL << 15u);
    if (masked)
        rte |= (1ULL << 16u);
    return rte;
}

::duetos::core::Result<void> AmdViIntrRemapTable::InitCommon(u64 table_phys, u32 num_entries, u16 device_id,
                                                             AmdViIrteMode mode)
{
    if (table_phys == 0ULL || (table_phys & 0x3FULL) != 0ULL || table_phys >= kIommuMaxPhys52)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (num_entries == 0u || num_entries > kAmdViMaxManagedIrteEntries || (num_entries & (num_entries - 1u)) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u8 log2_n = 0u;
    u32 tmp = num_entries;
    while (tmp > 1u)
    {
        tmp >>= 1u;
        ++log2_n;
    }
    if (log2_n > kAmdViMaxIntTabLen)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    for (u32 w = 0u; w < kBitmapWords; ++w)
        alloc_bitmap_[w] = 0ULL;

    table_phys_ = table_phys;
    capacity_ = num_entries;
    allocated_count_ = 0u;
    device_id_ = device_id;
    int_tab_len_ = log2_n;
    mode_ = mode;
    initialized_ = true;
    return {};
}

::duetos::core::Result<void> AmdViIntrRemapTable::Init4B(u32* entries_virt, u64 table_phys, u32 num_entries,
                                                         u16 device_id)
{
    if (entries_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    auto common_r = InitCommon(table_phys, num_entries, device_id, AmdViIrteMode::Legacy4B);
    if (!common_r.has_value())
        return common_r;
    for (u32 i = 0u; i < num_entries; ++i)
        entries_virt[i] = 0u;
    entries_4b_ = entries_virt;
    entries_16b_ = nullptr;
    return {};
}

::duetos::core::Result<void> AmdViIntrRemapTable::Init16B(AmdViIrte16B* entries_virt, u64 table_phys, u32 num_entries,
                                                          u16 device_id)
{
    if (entries_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    auto common_r = InitCommon(table_phys, num_entries, device_id, AmdViIrteMode::Ga16B);
    if (!common_r.has_value())
        return common_r;
    for (u32 i = 0u; i < num_entries; ++i)
        entries_virt[i] = AmdViIrte16B{};
    entries_4b_ = nullptr;
    entries_16b_ = entries_virt;
    return {};
}

void AmdViIntrRemapTable::Reset()
{
    if (entries_4b_ != nullptr)
    {
        for (u32 i = 0u; i < capacity_; ++i)
            entries_4b_[i] = 0u;
    }
    if (entries_16b_ != nullptr)
    {
        for (u32 i = 0u; i < capacity_; ++i)
            entries_16b_[i] = AmdViIrte16B{};
    }
    for (u32 w = 0u; w < kBitmapWords; ++w)
        alloc_bitmap_[w] = 0ULL;
    entries_4b_ = nullptr;
    entries_16b_ = nullptr;
    table_phys_ = 0ULL;
    capacity_ = 0u;
    allocated_count_ = 0u;
    device_id_ = 0u;
    int_tab_len_ = 0u;
    mode_ = AmdViIrteMode::Legacy4B;
    initialized_ = false;
}

bool AmdViIntrRemapTable::IsAllocated(u16 index) const
{
    if (!initialized_ || static_cast<u32>(index) >= capacity_)
        return false;
    const u32 word = static_cast<u32>(index) / 64u;
    const u32 bit = static_cast<u32>(index) % 64u;
    return (alloc_bitmap_[word] & (1ULL << bit)) != 0ULL;
}

::duetos::core::Result<u16> AmdViIntrRemapTable::AllocSlot()
{
    return AllocContiguous(1u);
}

::duetos::core::Result<void> AmdViIntrRemapTable::ReserveSlot(u16 index)
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (static_cast<u32>(index) >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (IsAllocated(index))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    alloc_bitmap_[static_cast<u32>(index) / 64u] |= (1ULL << (static_cast<u32>(index) % 64u));
    if (mode_ == AmdViIrteMode::Legacy4B)
        entries_4b_[index] = 0u;
    else
        entries_16b_[index] = AmdViIrte16B{};
    ++allocated_count_;
    return {};
}

::duetos::core::Result<u16> AmdViIntrRemapTable::AllocContiguous(u32 count)
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (count == 0u || (count & (count - 1u)) != 0u || count > capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    for (u32 base = 0u; base + count <= capacity_; base += count)
    {
        bool all_free = true;
        for (u32 off = 0u; off < count; ++off)
        {
            const u32 idx = base + off;
            if ((alloc_bitmap_[idx / 64u] & (1ULL << (idx % 64u))) != 0ULL)
            {
                all_free = false;
                break;
            }
        }
        if (all_free)
        {
            for (u32 off = 0u; off < count; ++off)
            {
                const u32 idx = base + off;
                alloc_bitmap_[idx / 64u] |= (1ULL << (idx % 64u));
                if (mode_ == AmdViIrteMode::Legacy4B)
                    entries_4b_[idx] = 0u;
                else
                    entries_16b_[idx] = AmdViIrte16B{};
            }
            allocated_count_ += count;
            return static_cast<u16>(base);
        }
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
}

::duetos::core::Result<void> AmdViIntrRemapTable::ProgramSlot(u16 index, const AmdViIrteConfig& cfg)
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (static_cast<u32>(index) >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!IsAllocated(index))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    if (mode_ == AmdViIrteMode::Legacy4B)
    {
        if (cfg.guest_mode || cfg.dest_apic_id > 0xFFu)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        entries_4b_[index] = EncodeAmdViIrte4B(cfg);
    }
    else
    {
        entries_16b_[index] = EncodeAmdViIrte16B(cfg);
    }
    return {};
}

::duetos::core::Result<u16> AmdViIntrRemapTable::AllocAndProgram(const AmdViIrteConfig& cfg)
{
    auto slot_r = AllocSlot();
    if (!slot_r.has_value())
        return slot_r;
    const u16 index = slot_r.value();
    auto prog_r = ProgramSlot(index, cfg);
    if (!prog_r.has_value())
    {
        (void)FreeSlot(index);
        return ::duetos::core::Err{prog_r.error()};
    }
    return index;
}

::duetos::core::Result<void> AmdViIntrRemapTable::FreeSlot(u16 index)
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (static_cast<u32>(index) >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!IsAllocated(index))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    if (mode_ == AmdViIrteMode::Legacy4B)
        entries_4b_[index] = 0u;
    else
        entries_16b_[index] = AmdViIrte16B{};

    const u32 word = static_cast<u32>(index) / 64u;
    const u32 bit = static_cast<u32>(index) % 64u;
    alloc_bitmap_[word] &= ~(1ULL << bit);
    if (allocated_count_ > 0u)
        --allocated_count_;
    return {};
}

::duetos::core::Result<AmdViIrteConfig> AmdViIntrRemapTable::ReadSlot(u16 index) const
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (static_cast<u32>(index) >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!IsAllocated(index))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if (mode_ == AmdViIrteMode::Legacy4B)
        return DecodeAmdViIrte4B(entries_4b_[index]);
    return DecodeAmdViIrte16B(entries_16b_[index]);
}

AmdViDteIntRemapConfig AmdViIntrRemapTable::MakeDteConfig(bool enable_remap, bool ignore_unmapped) const
{
    AmdViDteIntRemapConfig cfg{};
    cfg.iv = initialized_ && enable_remap;
    cfg.int_tab_len = int_tab_len_;
    cfg.ignore_unmapped = ignore_unmapped;
    cfg.int_table_root_phys = initialized_ ? table_phys_ : 0ULL;
    cfg.int_ctl = (initialized_ && enable_remap) ? kAmdViDteIntCtlRemap : kAmdViDteIntCtlForward;
    return cfg;
}

::duetos::core::Result<void> AmdViIntrRemapTable::ProgramDte(amdvi::AmdViDte* dte, bool enable_remap,
                                                             bool ignore_unmapped) const
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    return AmdViProgramDteIntrRemap(dte, MakeDteConfig(enable_remap, ignore_unmapped));
}

::duetos::core::Result<AmdViIrteConfig> AmdViIntrRemapTable::LookupMsiVector(u32 msi_addr_lo, u32 msi_data) const
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if ((msi_addr_lo & kAmdViMsiBaseMask) != kAmdViMsiBaseAddr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 idx = msi_data & kAmdViMsiIndexMask;
    if (idx >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    const AmdViIrteConfig cfg = (mode_ == AmdViIrteMode::Legacy4B) ? DecodeAmdViIrte4B(entries_4b_[idx])
                                                                   : DecodeAmdViIrte16B(entries_16b_[idx]);
    if (!cfg.remap_en)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    return cfg;
}

amdvi::AmdViCommand AmdViIntrRemapTable::MakeInvalidateCommand() const
{
    return AmdViMakeCmdInvalidateIntTable(device_id_);
}

bool AmdViInterruptRemapReady(const AmdViIommuInfo& info, bool require_x2apic, bool require_16b_ga)
{
    if (info.register_base_phys == 0ULL && info.register_mmio == nullptr)
        return false;
    if (require_16b_ga && !info.ga_sup)
        return false;
    if (require_x2apic && (!info.xt_sup || !info.ga_sup))
        return false;
    return true;
}

namespace
{

// Re-issue INVALIDATE_DEVTAB_ENTRY + INVALIDATE_INTERRUPT_TABLE +
// COMPLETION_WAIT atomically for `device_id` on one unit after its DTE was
// updated or restored (db:s13:00, gm:s13:00).
::duetos::core::Result<void> FlushDevtabAndIntTable(AmdViIommuInfo& info, u16 device_id, bool wait_hw_ready)
{
    const amdvi::AmdViCommand cmds[2] = {
        amdvi::MakeCmdInvalidateDevtabEntry(device_id),
        AmdViMakeCmdInvalidateIntTable(device_id),
    };
    CmdLockGuard guard(CmdLockForUnit(info));
    return SubmitCommandBatchLocked(info, cmds, 2u, /*with_completion_wait=*/true, wait_hw_ready);
}

bool ReflushRestoredDte(AmdViIommuInfo& info, u16 device_id, bool wait_hw_ready)
{
    return FlushDevtabAndIntTable(info, device_id, wait_hw_ready).has_value();
}

// Free an IRT frame only when the hardware provably dropped every reference
// to it; otherwise leak it on purpose (a later reuse while the IOMMU still
// caches the old DTE/IRTEs would be a hardware use-after-free).
void ReleaseOrQuarantineIrt(u64 irt_phys, u16 device_id, bool quiesced)
{
    if (quiesced)
    {
#if !defined(DUETOS_HOST_TEST)
        mm::FreeFrame(irt_phys);
#endif
        return;
    }
    ++g_amd_irt_quarantined;
#if !defined(DUETOS_HOST_TEST)
    arch::SerialWrite("[amdvi] intremap rollback could not re-invalidate devid=");
    SerialWriteHex64(device_id);
    arch::SerialWrite(" -- quarantining irt=");
    SerialWriteHex64(irt_phys);
    arch::SerialWrite("\n");
#else
    (void)irt_phys;
    (void)device_id;
#endif
}

} // namespace

::duetos::core::Result<void> AmdViEnableIntrRemapForDeviceWithOps(AmdViIommuInfo& info, amdvi::AmdViDte* dte_table,
                                                                  u32 dte_entries, u16 device_id, void* irt_virt,
                                                                  u64 irt_phys, u32 num_entries, bool use_16b_ga,
                                                                  bool require_x2apic, AmdViIntrRemapTable* out_table,
                                                                  bool wait_hw_ready, bool* irt_quiesced_out)
{
    using namespace amdvi;
    if (irt_quiesced_out != nullptr)
        *irt_quiesced_out = true; // nothing references irt_phys until the DTE is written

    // 1. Strictly fail closed with ZERO DTE or command-ring writes if IR unsupported.
    if (!AmdViInterruptRemapReady(info, require_x2apic, use_16b_ga))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    if (dte_table == nullptr || static_cast<u32>(device_id) >= dte_entries || irt_virt == nullptr ||
        out_table == nullptr || info.register_mmio == nullptr || info.cmd_buf_virt == nullptr)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // 2. Initialize the per-device IRT manager (4B legacy or 16B GA/x2APIC).
    ::duetos::core::Result<void> init_r =
        use_16b_ga ? out_table->Init16B(static_cast<AmdViIrte16B*>(irt_virt), irt_phys, num_entries, device_id)
                   : out_table->Init4B(static_cast<u32*>(irt_virt), irt_phys, num_entries, device_id);
    if (!init_r.has_value())
        return init_r;

    // 3. Program DTE Qword 2 (IV / IntTabLen / IntTableRootPtr / IntCtl=Remap),
    //    preserving DMA translation fields in Qwords 0/1.
    const AmdViDte saved_dte = dte_table[device_id];
    auto dte_r = out_table->ProgramDte(&dte_table[device_id], /*enable_remap=*/true, /*ignore_unmapped=*/false);
    if (!dte_r.has_value())
    {
        out_table->Reset();
        return dte_r;
    }

    // 4. Flush cached DTE + Interrupt Remapping Table atomically via Command
    //    Buffer (INVALIDATE_DEVTAB_ENTRY + INVALIDATE_INTERRUPT_TABLE +
    //    COMPLETION_WAIT). The IOMMU may fetch the new DTE from memory at any
    //    time after the write above, so every failure path restores the DTE
    //    AND re-issues the invalidations before the caller may reuse `irt_phys`.
    auto inv_r = FlushDevtabAndIntTable(info, device_id, wait_hw_ready);

    if (!inv_r.has_value())
    {
        dte_table[device_id] = saved_dte;
        out_table->Reset();
        const bool quiesced = ReflushRestoredDte(info, device_id, wait_hw_ready);
        if (irt_quiesced_out != nullptr)
            *irt_quiesced_out = quiesced;
        return inv_r;
    }

    return {};
}

::duetos::core::Result<void> AmdViEnableIntrRemapForDevice(u16 device_id, u32 num_entries, bool wait_hw_ready)
{
    using namespace amdvi;

    if (!AmdViAvailable())
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
    if (num_entries == 0u || num_entries > kAmdViDefaultIrteEntries || (num_entries & (num_entries - 1u)) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    IrEnableGuard enable_guard(&g_amd_ir_enable_busy);
    if (!enable_guard.Owned())
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

    // Fail closed with ZERO mutations if any discovered unit is not IR-ready.
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!AmdViInterruptRemapReady(g_iommus[i], /*require_x2apic=*/false, /*require_16b_ga=*/false))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        if (!g_iommus[i].enabled || g_iommus[i].register_mmio == nullptr || g_iommus[i].cmd_buf_virt == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }

    // Idempotent if this device already has a live IRT.
    for (u32 i = 0u; i < LiveAmdIrTableCount(); ++i)
    {
        if (g_live_amd_ir_tables[i].Initialized() && g_live_amd_ir_tables[i].DeviceId() == device_id)
            return {};
    }
    if (LiveAmdIrTableCount() >= kAmdViMaxLiveIrTables)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};

#if !defined(DUETOS_HOST_TEST)
    if (!g_paging_initialized)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    auto* dte_table = static_cast<AmdViDte*>(mm::PhysToVirt(g_paging.dev_table_phys));
    const u32 dte_entries = g_paging.dev_table_entries;
#else
    AmdViDte* dte_table = g_host_dte_table;
    const u32 dte_entries = g_host_dte_entries;
#endif
    if (dte_table == nullptr || static_cast<u32>(device_id) >= dte_entries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 slot = LiveAmdIrTableCount();
    const bool use_16b_ga = g_iommus[0].ga_sup && ((g_iommus[0].control_raw & kCtrlGaEn) != 0ULL);

#if !defined(DUETOS_HOST_TEST)
    auto irt_frame = mm::AllocateFrame();
    if (!irt_frame)
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    const u64 irt_phys = irt_frame.value();
    ZeroFrameBytes(irt_phys, kPageBytes);
    void* irt_virt = mm::PhysToVirt(irt_phys);
#else
    for (u32 k = 0u; k < kAmdViDefaultIrteEntries; ++k)
        g_host_amd_irt_storage[slot][k] = AmdViIrte16B{};
    const u64 irt_phys = kHostAmdIrtBaseFakePhys + static_cast<u64>(slot) * kPageBytes;
    void* irt_virt = g_host_amd_irt_storage[slot];
#endif

    const AmdViDte saved_dte = dte_table[device_id];
    bool unit0_quiesced = true;
    auto en_r = AmdViEnableIntrRemapForDeviceWithOps(g_iommus[0], dte_table, dte_entries, device_id, irt_virt, irt_phys,
                                                     num_entries, use_16b_ga, /*require_x2apic=*/false,
                                                     &g_live_amd_ir_tables[slot], wait_hw_ready, &unit0_quiesced);
    if (!en_r.has_value())
    {
        ReleaseOrQuarantineIrt(irt_phys, device_id, unit0_quiesced);
        return en_r;
    }

    for (u32 i = 1u; i < g_iommu_count; ++i)
    {
        auto extra_r = FlushDevtabAndIntTable(g_iommus[i], device_id, wait_hw_ready);
        if (!extra_r.has_value())
        {
            dte_table[device_id] = saved_dte;
            g_live_amd_ir_tables[slot].Reset();
            // Re-invalidate the restored DTE on every unit 0..i (unit i may
            // have seen the batch if it timed out after ringing CmdTail) before
            // releasing `irt_phys`; if any re-invalidation fails, quarantine the
            // frame rather than risk a hardware UAF.
            bool all_flushed = true;
            const u32 last = (extra_r.error() == ::duetos::core::ErrorCode::Timeout) ? i : (i - 1u);
            for (u32 u = 0u; u <= last; ++u)
            {
                if (!ReflushRestoredDte(g_iommus[u], device_id, wait_hw_ready))
                    all_flushed = false;
            }
            ReleaseOrQuarantineIrt(irt_phys, device_id, all_flushed);
            return ::duetos::core::Err{extra_r.error()};
        }
    }

    // Publish the fully initialised slot.
    __atomic_store_n(&g_live_amd_ir_table_count, slot + 1u, __ATOMIC_RELEASE);

#if !defined(DUETOS_HOST_TEST)
    (void)IommuAttachAmdViIntrRemapTable(&g_live_amd_ir_tables[slot]);
    arch::SerialWrite("[amdvi] intremap enabled devid=");
    SerialWriteHex64(device_id);
    arch::SerialWrite(" irt=");
    SerialWriteHex64(irt_phys);
    arch::SerialWrite(" entries=");
    SerialWriteDec(num_entries);
    arch::SerialWrite("\n");
#endif
    return {};
}

::duetos::core::Result<void> AmdViEnableIntrRemapAtBoot(bool wait_hw_ready)
{
    if (!AmdViAvailable())
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!AmdViInterruptRemapReady(g_iommus[i], /*require_x2apic=*/false, /*require_16b_ga=*/false))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    }

    auto r = AmdViEnableIntrRemapForDevice(g_iommus[0].device_id, kAmdViDefaultIrteEntries, wait_hw_ready);
    if (!r.has_value())
        return r;

#if !defined(DUETOS_HOST_TEST)
    // IOAPICs: one IRT per IVRS special-device DeviceID, then the RTE hook so
    // every pin IoApicRoute programs is translated (index = vector) with the
    // IRTE written and invalidated while the pin is masked. IOAPICs are not
    // mapped yet at this point of boot (IoApicInit runs later and masks every
    // pin), so the hook installation converts nothing; if they were, it would
    // convert every routed pin (mask -> translate -> restore mask state).
    u8 ids[kAmdViMaxRemappedIoapics]{};
    const u64 madt_n = acpi::IoApicCount();
    const u32 n_ioapics = madt_n > kAmdViMaxRemappedIoapics ? kAmdViMaxRemappedIoapics : static_cast<u32>(madt_n);
    for (u32 i = 0u; i < n_ioapics; ++i)
        ids[i] = acpi::IoApic(i).id;
    IvrsSpecialDevice specials[kIvrsMaxSpecialDevices]{};
    u32 n_specials = 0u;
    for (u32 i = 0u; i < IvrsSpecialDeviceCount() && n_specials < kIvrsMaxSpecialDevices; ++i)
    {
        if (const IvrsSpecialDevice* sd = IvrsSpecialDeviceAt(i); sd != nullptr)
            specials[n_specials++] = *sd;
    }
    const u32 covered = AmdViEnableIoapicRemapWithIds(ids, n_ioapics, specials, n_specials, wait_hw_ready);
    bool hook_ok = covered > 0u && arch::IoApicSetRteRemapHook(&AmdViIoapicRteRemapHook);
    if (covered > 0u && !hook_ok)
        arch::SerialWrite("[amdvi] intremap: IOAPIC RTE hook refused an already-routed pin; RTEs restored\n");
    g_amd_ir_active = hook_ok && madt_n > 0u && covered == madt_n && madt_n <= kAmdViMaxRemappedIoapics;
    g_amd_ir_partial = !g_amd_ir_active;
    if (g_amd_ir_active)
    {
        arch::SerialWrite("[amdvi] intremap active: ioapics=");
        SerialWriteDec(covered);
        arch::SerialWrite(" (HPET raises no interrupts here)\n");
    }
    else
    {
        arch::SerialWrite("[amdvi] intremap partial: devid=");
        SerialWriteHex64(g_iommus[0].device_id);
        arch::SerialWrite(" ioapics covered=");
        SerialWriteDec(hook_ok ? covered : 0u);
        arch::SerialWrite("/");
        SerialWriteDec(static_cast<u32>(madt_n));
        arch::SerialWrite(" (ivrs special devices=");
        SerialWriteDec(n_specials);
        arch::SerialWrite(")\n");
    }
#else
    g_amd_ir_partial = !g_amd_ir_active;
#endif
    return {};
}

::duetos::core::Result<void> AmdViTranslateIoapicRte(AmdViIoapicRemap& st, u32 pin, u64 compat_rte, u64* out_rte)
{
    if (!st.active || st.table == nullptr || !st.table->Initialized() || out_rte == nullptr ||
        pin >= kAmdViIoapicMaxPins)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // Compatibility-format RTE fields (Intel 82093AA IOAPIC RTE layout).
    const u8 vector = static_cast<u8>(compat_rte & 0xFFULL);
    const u8 delivery = static_cast<u8>((compat_rte >> 8u) & 0x7ULL);
    const bool logical = ((compat_rte >> 11u) & 1ULL) != 0ULL;
    const u8 dest = static_cast<u8>((compat_rte >> 56u) & 0xFFULL);
    if (vector < 0x10u || static_cast<u32>(vector) >= st.table->Capacity())
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    AmdViIrteConfig cfg{};
    cfg.remap_en = true;
    if (delivery == 0u)
        cfg.int_type = AmdViIntType::Fixed;
    else if (delivery == 1u)
        cfg.int_type = AmdViIntType::Arbitrated;
    else
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    cfg.logical_dest = logical;
    cfg.dest_apic_id = dest;
    cfg.vector = vector;

    bool shared = false;
    for (u32 p = 0u; p < kAmdViIoapicMaxPins; ++p)
    {
        if (p != pin && st.pin_vector[p] == vector)
        {
            shared = true;
            break;
        }
    }

    if (shared)
    {
        // Another pin already routes through IRTE[vector]: identical routing
        // is fine, anything else would silently re-route that pin.
        auto cur = st.table->ReadSlot(vector);
        if (!cur.has_value())
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
        const AmdViIrteConfig& c = cur.value();
        if (!c.remap_en || c.int_type != cfg.int_type || c.logical_dest != cfg.logical_dest ||
            c.dest_apic_id != cfg.dest_apic_id || c.vector != cfg.vector || c.guest_mode || c.rq_eoi)
        {
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
        }
    }
    else
    {
        if (st.table->IsAllocated(vector))
        {
            // Allocated but not by any of our pins other than (possibly) this
            // one: owned by a non-IOAPIC allocation through the facade.
            if (st.pin_vector[pin] != vector)
                return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
        }
        else
        {
            auto res_r = st.table->ReserveSlot(vector);
            if (!res_r.has_value())
                return res_r;
        }
        auto prog_r = st.table->ProgramSlot(vector, cfg);
        if (!prog_r.has_value())
        {
            if (st.pin_vector[pin] != vector)
                (void)st.table->FreeSlot(vector);
            return prog_r;
        }
    }

    const u8 old = st.pin_vector[pin];
    st.pin_vector[pin] = vector;
    if (old != 0u && old != vector)
    {
        bool old_used = false;
        for (u32 p = 0u; p < kAmdViIoapicMaxPins; ++p)
        {
            if (st.pin_vector[p] == old)
            {
                old_used = true;
                break;
            }
        }
        if (!old_used)
            (void)st.table->FreeSlot(old);
    }

    // Index = data[10:0] = (delivery << 8) | vector: force delivery Fixed and
    // physical destination mode so the index is exactly `vector`.
    *out_rte = compat_rte & ~((0x7ULL << 8u) | (1ULL << 11u));
    return {};
}

u32 AmdViEnableIoapicRemapWithIds(const u8* ioapic_ids, u32 ioapic_count, const IvrsSpecialDevice* specials,
                                  u32 special_count, bool wait_hw_ready)
{
    if (ioapic_ids == nullptr || ioapic_count == 0u)
        return 0u;
    {
        AmdIoapicLockGuard guard(g_amd_ioapic_lock);
        g_amd_ioapic_wait_hw = wait_hw_ready;
    }
    u32 covered = 0u;
    for (u32 i = 0u; i < ioapic_count && i < kAmdViMaxRemappedIoapics; ++i)
    {
        u16 devid = 0u;
        if (!AmdViMatchSpecialDeviceId(specials, special_count, IvrsSpecialDeviceVariety::IoApic, ioapic_ids[i],
                                       &devid))
        {
            continue;
        }
        if (!AmdViEnableIntrRemapForDevice(devid, kAmdViDefaultIrteEntries, wait_hw_ready).has_value())
            continue;
        AmdViIntrRemapTable* tbl = nullptr;
        for (u32 t = 0u; t < LiveAmdIrTableCount(); ++t)
        {
            if (g_live_amd_ir_tables[t].Initialized() && g_live_amd_ir_tables[t].DeviceId() == devid)
            {
                tbl = &g_live_amd_ir_tables[t];
                break;
            }
        }
        if (tbl == nullptr)
            continue;

        {
            AmdIoapicLockGuard guard(g_amd_ioapic_lock);
            AmdViIoapicRemap* st = nullptr;
            for (u32 k = 0u; k < g_amd_ioapic_remap_count; ++k)
            {
                if (g_amd_ioapic_remap[k].active && g_amd_ioapic_remap[k].ioapic_id == ioapic_ids[i])
                    st = &g_amd_ioapic_remap[k];
            }
            if (st == nullptr)
            {
                if (g_amd_ioapic_remap_count >= kAmdViMaxRemappedIoapics)
                    continue;
                st = &g_amd_ioapic_remap[g_amd_ioapic_remap_count++];
                *st = AmdViIoapicRemap{};
            }
            st->active = true;
            st->ioapic_id = ioapic_ids[i];
            st->device_id = devid;
            st->table = tbl;
            ++covered;
        }
#if !defined(DUETOS_HOST_TEST)
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[amdvi] intremap ioapic id=");
            SerialWriteDec(ioapic_ids[i]);
            arch::SerialWrite(" devid=");
            SerialWriteHex64(devid);
            arch::SerialWrite("\n");
        }
#endif
    }
    return covered;
}

bool AmdViIoapicRteRemapHook(u8 ioapic_id, u32 pin, u64 compat_rte, u64* out_rte)
{
    if (out_rte == nullptr)
        return false;
    AmdIoapicLockGuard guard(g_amd_ioapic_lock);
    AmdViIoapicRemap* st = nullptr;
    for (u32 k = 0u; k < g_amd_ioapic_remap_count; ++k)
    {
        if (g_amd_ioapic_remap[k].active && g_amd_ioapic_remap[k].ioapic_id == ioapic_id)
        {
            st = &g_amd_ioapic_remap[k];
            break;
        }
    }
    if (st == nullptr)
    {
        // Not covered: DTE IV=0 forwards its interrupts unremapped.
        *out_rte = compat_rte;
        return true;
    }
    if (!AmdViTranslateIoapicRte(*st, pin, compat_rte, out_rte).has_value())
        return false;
    // The IRTE must be visible to every unit before the caller unmasks.
    bool flushed = true;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!g_iommus[i].enabled)
            continue;
        if (!AmdViInvalidateInterruptTable(g_iommus[i], st->device_id, g_amd_ioapic_wait_hw).has_value())
            flushed = false;
    }
    return flushed;
}

u32 AmdViRemappedIoapicCount()
{
    AmdIoapicLockGuard guard(g_amd_ioapic_lock);
    u32 n = 0u;
    for (u32 k = 0u; k < g_amd_ioapic_remap_count; ++k)
    {
        if (g_amd_ioapic_remap[k].active)
            ++n;
    }
    return n;
}

bool AmdViIntrRemapActive()
{
    return g_amd_ir_active;
}

bool AmdViIntrRemapPartial()
{
    return g_amd_ir_partial && !g_amd_ir_active;
}

u32 AmdViQuarantinedIrtFrameCount()
{
    return g_amd_irt_quarantined;
}

u32 AmdViLiveIntrRemapTableCount()
{
    return LiveAmdIrTableCount();
}

AmdViIntrRemapTable* AmdViLiveIntrRemapTableAt(u32 index)
{
    if (index >= LiveAmdIrTableCount() || !g_live_amd_ir_tables[index].Initialized())
        return nullptr;
    return &g_live_amd_ir_tables[index];
}

bool AmdViMatchSpecialDeviceId(const IvrsSpecialDevice* devices, u32 count, IvrsSpecialDeviceVariety variety, u8 handle,
                               u16* out_source_devid)
{
    if (devices == nullptr || count == 0u || variety == IvrsSpecialDeviceVariety::Unknown)
        return false;
    for (u32 i = 0u; i < count; ++i)
    {
        if (devices[i].variety == variety && devices[i].handle == handle)
        {
            if (out_source_devid != nullptr)
                *out_source_devid = devices[i].source_device_id;
            return true;
        }
    }
    return false;
}

void AmdViSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    using namespace amdvi;

    alignas(16) static u8 fake_mmio[kMmioWindowBytes];
    static AmdViCommandRing4K fake_cmd_ring;
    static AmdViEventRing4K fake_ev_ring;
    alignas(32) static AmdViDte fake_dtes[4];
    alignas(4096) static u64 fake_pml4[512];
    alignas(4096) static u64 fake_pdpt[512];
    static u64 fake_cw_word = 0ULL;

    for (u32 i = 0; i < sizeof(fake_mmio); ++i)
        fake_mmio[i] = 0u;
    for (u32 i = 0; i < kRing4KEntries; ++i)
    {
        fake_cmd_ring.entries[i] = AmdViCommand{};
        fake_ev_ring.entries[i] = AmdViRawEvent{};
    }
    for (u32 i = 0; i < 4u; ++i)
        fake_dtes[i] = AmdViDte{};
    for (u32 i = 0; i < 512u; ++i)
    {
        fake_pml4[i] = 0ULL;
        fake_pdpt[i] = MakeIoLeafPdpte1G(static_cast<u64>(i) * kGiB, true, true, false);
    }

    constexpr u64 kFakePml4Phys = 0x0000000010100000ULL;
    constexpr u64 kFakePdptPhys = 0x0000000010200000ULL;
    constexpr u64 kFakeDevTabPhys = 0x0000000010300000ULL;
    constexpr u64 kFakeCmdPhys = 0x0000000010400000ULL;
    constexpr u64 kFakeEvPhys = 0x0000000010500000ULL;
    constexpr u64 kFakeCwPhys = 0x0000000010600000ULL;

    fake_pml4[0] = MakeIoDirEntry(kFakePdptPhys, kPteNextLevelPdpt, true, true, false);

    // 1. MMIO EFR decode verification.
    const u64 fake_efr = kEfrPreFSup | kEfrPprSup | kEfrXtSup | kEfrNxSup | kEfrIaSup | (1ULL << kEfrHatsShift) |
                         (0x0FULL << kEfrPasMaxShift);
    WriteReg64(fake_mmio, kRegExtFeature, fake_efr);
    AmdViIommuInfo info{};
    info.register_base_phys = 0xFEB80000ULL;
    info.register_mmio = fake_mmio;
    info.cmd_buf_phys = kFakeCmdPhys;
    info.cmd_buf_virt = &fake_cmd_ring;
    info.event_log_phys = kFakeEvPhys;
    info.event_log_virt = &fake_ev_ring;
    info.completion_phys = kFakeCwPhys;
    info.completion_virt = &fake_cw_word;

    AmdViDecodeFromMmio(&info, fake_mmio);
    KASSERT(info.efr_raw == fake_efr, "drivers/iommu/amdvi", "EFR raw mismatch");
    KASSERT(info.pref_sup && info.ppr_sup && info.xt_sup && info.nx_sup && info.ia_sup, "drivers/iommu/amdvi",
            "EFR capability bit decode mismatch");
    KASSERT(!info.gt_sup && !info.ga_sup, "drivers/iommu/amdvi", "EFR false positive");
    KASSERT(info.hats == 1u && info.pas_max == 0x0Fu, "drivers/iommu/amdvi", "EFR HATS/PASmax decode mismatch");

    // 2. DTE encode/decode + 4-level & 3-level software walk verification.
    AmdViDteConfig dte4{};
    dte4.valid = true;
    dte4.tv = true;
    dte4.mode = kDteMode4Level;
    dte4.page_table_root = kFakePml4Phys;
    dte4.domain_id = 0x1234u;
    dte4.ir = true;
    dte4.iw = true;
    dte4.sys_mgt = 2u;
    dte4.iv = true;
    dte4.init_pass = true;
    dte4.ext_int_pass = true;
    dte4.nmi_pass = true;
    SetLintPass(dte4, true);
    fake_dtes[0] = EncodeDte(dte4);

    const AmdViDteConfig dec = DecodeDte(fake_dtes[0]);
    KASSERT(dec.valid && dec.tv && dec.mode == kDteMode4Level && dec.page_table_root == kFakePml4Phys &&
                dec.domain_id == 0x1234u && dec.ir && dec.iw && dec.sys_mgt == 2u && dec.iv && dec.init_pass &&
                dec.ext_int_pass && dec.nmi_pass && dec.lint0_pass && dec.lint1_pass,
            "drivers/iommu/amdvi", "DTE round-trip mismatch");

    AmdViDteConfig dte3 = dte4;
    dte3.mode = kDteMode3Level;
    dte3.page_table_root = kFakePdptPhys;
    fake_dtes[1] = EncodeDte(dte3);

    auto w4 =
        AmdViWalkTables(fake_dtes, 4u, fake_pml4, kFakePml4Phys, fake_pdpt, kFakePdptPhys, 0u, 0x40123456ULL, true);
    KASSERT(w4.has_value() && w4.value() == 0x40123456ULL, "drivers/iommu/amdvi", "4-level identity walk mismatch");
    auto w3 =
        AmdViWalkTables(fake_dtes, 4u, fake_pml4, kFakePml4Phys, fake_pdpt, kFakePdptPhys, 1u, 0x80ABCDEFULL, false);
    KASSERT(w3.has_value() && w3.value() == 0x80ABCDEFULL, "drivers/iommu/amdvi", "3-level identity walk mismatch");

    // 3. Synthetic MMIO program + Command Buffer verification (wait_hw_ready=false).
    AmdViPagingState fake_paging{};
    fake_paging.dev_table_phys = kFakeDevTabPhys;
    fake_paging.dev_table_bytes = 64u * 1024u;
    fake_paging.dev_table_entries = fake_paging.dev_table_bytes / kDteBytes;
    fake_paging.pml4_phys = kFakePml4Phys;
    fake_paging.pdpt_phys = kFakePdptPhys;
    fake_paging.pt_levels = 4u;

    auto prog_r = AmdViProgramOneMmio(info, fake_paging, /*wait_hw_ready=*/false);
    KASSERT(prog_r.has_value() && info.enabled, "drivers/iommu/amdvi", "synthetic MMIO program failed");
    KASSERT(ReadReg64(fake_mmio, kRegDeviceTableBase) == EncodeDeviceTableBase(kFakeDevTabPhys, 64u * 1024u),
            "drivers/iommu/amdvi", "DeviceTableBase mismatch");
    KASSERT(ReadReg64(fake_mmio, kRegCommandBufferBase) == EncodeRingBase(kFakeCmdPhys, kRingLen256),
            "drivers/iommu/amdvi", "CommandBufferBase mismatch");
    KASSERT(ReadReg64(fake_mmio, kRegEventLogBase) == EncodeRingBase(kFakeEvPhys, kRingLen256), "drivers/iommu/amdvi",
            "EventLogBase mismatch");
    KASSERT((ReadReg64(fake_mmio, kRegControl) & (kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn)) ==
                (kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn),
            "drivers/iommu/amdvi", "Control enable bits mismatch");
    KASSERT(CommandOpcode(fake_cmd_ring.entries[0]) == static_cast<u8>(AmdViCmdOpcode::InvalidateIommuAll),
            "drivers/iommu/amdvi", "Cmd[0] should be INVALIDATE_IOMMU_ALL");
    KASSERT(CommandOpcode(fake_cmd_ring.entries[1]) == static_cast<u8>(AmdViCmdOpcode::CompletionWait),
            "drivers/iommu/amdvi", "Cmd[1] should be COMPLETION_WAIT");
    KASSERT(ReadReg64(fake_mmio, kRegCmdTail) == 32ULL, "drivers/iommu/amdvi", "CmdTail should be 32 after 2 commands");

    // 4. Synthetic Event Log drain + EventHead advance + Status RW1C verification.
    fake_ev_ring.entries[0].qword[0] = (static_cast<u64>(AmdViEventCode::IoPageFault) << kEventCodeShift) |
                                       (static_cast<u64>(kEventFlagRw | kEventFlagPr) << 48) | (0x0001ULL << 32) |
                                       0x0018ULL;
    fake_ev_ring.entries[0].qword[1] = 0x00000000DEAD4000ULL;
    WriteReg64(fake_mmio, kRegEventHead, 0ULL);
    WriteReg64(fake_mmio, kRegEventTail, 16ULL);
    WriteReg64(fake_mmio, kRegStatus, kStatusEventLogInt | kStatusEventOverflow);

    AmdViEvent drained_ev{};
    bool overflow = false;
    const u32 drained = AmdViDrainEventsOnMmio(info, &drained_ev, &overflow, /*log_serial=*/false);
    KASSERT(drained == 1u && overflow && drained_ev.valid && drained_ev.code == AmdViEventCode::IoPageFault &&
                drained_ev.device_id == 0x0018u && drained_ev.domain_id == 1u &&
                drained_ev.address == 0x00000000DEAD4000ULL,
            "drivers/iommu/amdvi", "Event Log drain decode mismatch");
    KASSERT(ReadReg64(fake_mmio, kRegEventHead) == 16ULL, "drivers/iommu/amdvi", "EventHead did not advance");

    // 5. Verify AmdViPollEvents updates global stats while cleanly saving/restoring live state.
    const bool saved_init = g_initialized;
    const u32 saved_count = g_iommu_count;
    const AmdViIommuInfo saved_iommu0 = g_iommus[0];
    const u64 saved_drained = AtomicLoadU64(&g_events_drained_total);
    const u64 saved_ovf = AtomicLoadU64(&g_event_overflows_total);
    const AmdViEvent saved_last = LoadLastEvent();

    g_initialized = true;
    g_iommu_count = 1u;
    g_iommus[0] = info;
    fake_ev_ring.entries[1].qword[0] =
        (static_cast<u64>(AmdViEventCode::IllegalDevTableEntry) << kEventCodeShift) | 0x0020ULL;
    fake_ev_ring.entries[1].qword[1] = 0x00000000CAFE0000ULL;
    WriteReg64(fake_mmio, kRegEventHead, 16ULL);
    WriteReg64(fake_mmio, kRegEventTail, 32ULL);
    WriteReg64(fake_mmio, kRegStatus, kStatusEventLogInt);

    const u32 polled = AmdViPollEvents();
    const AmdViEventStats snap = AmdViEventStatsSnapshot();

    g_iommus[0] = saved_iommu0;
    g_iommu_count = saved_count;
    g_initialized = saved_init;
    AtomicStoreU64(&g_events_drained_total, saved_drained);
    AtomicStoreU64(&g_event_overflows_total, saved_ovf);
    StoreLastEvent(saved_last);

    KASSERT(polled == 1u && snap.events_drained == saved_drained + 1ULL &&
                snap.last_event.code == AmdViEventCode::IllegalDevTableEntry && snap.last_event.device_id == 0x0020u,
            "drivers/iommu/amdvi", "AmdViPollEvents stats mismatch");

    // 6. Quick 4B/16B IRTE round-trip sanity check.
    AmdViIrteConfig ir_cfg{};
    ir_cfg.remap_en = true;
    ir_cfg.rq_eoi = true;
    ir_cfg.dest_apic_id = 0x12345678u;
    ir_cfg.vector = 0x54u;
    const AmdViIrteConfig dec16 = DecodeAmdViIrte16B(EncodeAmdViIrte16B(ir_cfg));
    KASSERT(dec16.remap_en && dec16.rq_eoi && dec16.dest_apic_id == 0x12345678u && dec16.vector == 0x54u,
            "drivers/iommu/amdvi", "16B IRTE round-trip mismatch");

    arch::SerialWrite("[amdvi-selftest] PASS\n");
#endif
}

#if defined(DUETOS_HOST_TEST)
void AmdViResetForHostTest()
{
    for (u32 i = 0; i < kMaxAmdViIommus; ++i)
        g_iommus[i] = AmdViIommuInfo{};
    g_iommu_count = 0u;
    g_initialized = false;
    g_paging = AmdViPagingState{};
    g_paging_initialized = false;
    for (u32 i = 0u; i < kAmdViMaxLiveIrTables; ++i)
    {
        g_live_amd_ir_tables[i].Reset();
        for (u32 k = 0u; k < kAmdViDefaultIrteEntries; ++k)
            g_host_amd_irt_storage[i][k] = AmdViIrte16B{};
    }
    __atomic_store_n(&g_live_amd_ir_table_count, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_amd_ir_enable_busy, false, __ATOMIC_RELEASE);
    g_amd_ir_active = false;
    g_amd_ir_partial = false;
    {
        AmdIoapicLockGuard guard(g_amd_ioapic_lock);
        for (u32 k = 0u; k < kAmdViMaxRemappedIoapics; ++k)
            g_amd_ioapic_remap[k] = AmdViIoapicRemap{};
        g_amd_ioapic_remap_count = 0u;
        g_amd_ioapic_wait_hw = true;
    }
    g_amd_irt_quarantined = 0u;
    __atomic_store_n(&g_skipped_units, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_host_mmio_write_hook, nullptr, __ATOMIC_RELEASE);
    g_host_dte_table = nullptr;
    g_host_dte_entries = 0u;
    std::atomic_ref<u64>(g_events_drained_total).store(0ULL, std::memory_order_relaxed);
    std::atomic_ref<u64>(g_event_overflows_total).store(0ULL, std::memory_order_relaxed);
    StoreLastEvent(amdvi::AmdViEvent{});
}

void AmdViSetHostMmioWriteHookForHostTest(AmdViHostMmioWriteHook hook)
{
    __atomic_store_n(&g_host_mmio_write_hook, hook, __ATOMIC_RELEASE);
}

void AmdViSetSkippedUnitCountForHostTest(u32 count)
{
    __atomic_store_n(&g_skipped_units, count, __ATOMIC_RELEASE);
}

void AmdViEventIrqResetForHostTest()
{
    for (u32 i = 0u; i < kMaxAmdViIommus; ++i)
    {
        __atomic_store_n(&g_event_drain_busy[i], false, __ATOMIC_SEQ_CST);
        __atomic_store_n(&g_event_drain_pending[i], false, __ATOMIC_SEQ_CST);
    }
    __atomic_store_n(&g_event_irq_count, 0ULL, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_event_irq_fault_count, 0ULL, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_deferred_event_count, 0u, __ATOMIC_SEQ_CST);
    {
        CtrlLockGuard guard(g_ctrl_lock);
        for (u32 i = 0u; i < kMaxAmdViIommus; ++i)
        {
            __atomic_store_n(&g_event_irq_window[i], 0u, __ATOMIC_SEQ_CST);
            __atomic_store_n(&g_event_irq_throttled[i], false, __ATOMIC_SEQ_CST);
            g_event_irq_rearm[i] = false;
        }
    }
    __atomic_store_n(&g_event_irq_throttle_count, 0ULL, __ATOMIC_SEQ_CST);
}

u32 AmdViDeferredEventCountForHostTest()
{
    return __atomic_load_n(&g_deferred_event_count, __ATOMIC_ACQUIRE);
}

bool AmdViRegisterFakeIommuForHostTest(const AmdViIommuInfo& info)
{
    if (g_iommu_count >= kMaxAmdViIommus)
        return false;
    g_initialized = true;
    g_iommus[g_iommu_count++] = info;
    return true;
}

void AmdViAttachHostDteTableForHostTest(amdvi::AmdViDte* dte_table, u32 dte_entries)
{
    g_host_dte_table = dte_table;
    g_host_dte_entries = dte_entries;
}
#endif

} // namespace duetos::drivers::iommu
