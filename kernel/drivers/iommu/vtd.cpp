#include "drivers/iommu/vtd.h"

#include "drivers/iommu/vtd_regs.h"
#if !defined(DUETOS_HOST_TEST)
#include "acpi/acpi.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/vtd_paging.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "sync/spinlock.h"
#else
#include "drivers/iommu/iommu.h" // IrEnableGuard

#include <atomic>
#include <mutex>
#endif

namespace duetos::drivers::iommu
{

namespace
{

constexpr u32 kMaxIommus = 32;                  // matches dmar_rust's DMAR_MAX_DRHDS
constexpr u32 kVtdRegisterWindowBytes = 0x1000; // 4 KiB MMIO window per Intel VT-d spec
constexpr u8 kVtdIotlbDomainOnlyOrder = 0xFFu;

constinit VtdIommuInfo g_iommus[kMaxIommus]{};
constinit u32 g_iommu_count = 0;
constinit u32 g_skipped_units = 0;
constinit bool g_initialized = false;

// Per-unit invalidation-queue state. Owned by vtd.cpp; the frames are
// allocated once by VtdEnableIntrRemapAll and never freed (the hardware may
// hold IQA pointing at them). `live` is true while QI is enabled on THIS ring,
// which is the condition under which every context-cache / IOTLB / IEC
// invalidation for the unit must be queued instead of register-based.
// Mutated only under g_vtd_unit_locks[unit].
struct VtdQiRingState
{
    u64 iq_phys = 0;
    VtdQiDescriptor* iq_virt = nullptr;
    u64 status_phys = 0;
    volatile u32* status_virt = nullptr;
    bool live = false;
    u32 wait_seq = 0; // last wait-descriptor status cookie handed out
};

constinit VtdIntrRemapTable g_live_vtd_ir_table{};
constinit VtdQiRingState g_vtd_qi_rings[kMaxIommus]{};
// Published with a release store once the live IRT is fully programmed;
// read with acquire (VtdIntrRemapActive / VtdLiveIntrRemapTable).
constinit bool g_vtd_ir_active = false;
// Held (IrEnableGuard) for the whole of VtdEnableIntrRemapAll.
constinit bool g_vtd_ir_enable_busy = false;
// Writer serialisation for the interrupt-remap enable path: IrEnableGuard
// (iommu.h).

// Per-unit lock serialising every invalidation submission (QI ring tail,
// CCMD / IOTLB registers) and the GCMD sequences of interrupt-remapping
// enable / rollback for that unit. Kernel: IRQ-disabling ticket spinlock;
// the critical sections are bounded MMIO polls only (no allocation, no
// blocking). Never held together with another unit's lock.
#if defined(DUETOS_HOST_TEST)
std::mutex g_vtd_unit_locks[kMaxIommus];
using VtdUnitLockGuard = std::lock_guard<std::mutex>;
#else
constinit sync::SpinLock g_vtd_unit_locks[kMaxIommus]{};
using VtdUnitLockGuard = sync::SpinLockGuard;
#endif

constexpr u32 kQiWaitIters = 100000u;

#if defined(DUETOS_HOST_TEST)
constexpr u64 kHostVtdIrtFakePhys = 0x0000000024000000ULL;
constexpr u64 kHostVtdQiBaseFakePhys = 0x0000000024100000ULL;
alignas(4096) VtdIrte g_host_vtd_irt_storage[kVtdDefaultIrteEntries]{};
alignas(4096) VtdQiDescriptor g_host_vtd_qi_storage[kMaxIommus][kVtdQiRingEntries]{};
alignas(64) u32 g_host_vtd_qi_status[kMaxIommus]{};
VtdHostMmioWriteHook g_host_mmio_write_hook = nullptr;
#endif

// Fault-IRQ telemetry (updated lock-free from VtdHandleFaultIrq).
constinit u64 g_fault_irq_count = 0;
constinit u64 g_faults_drained_total = 0;
constinit u64 g_fault_overflows_total = 0;
constinit u64 g_fault_irq_serial_logs = 0;
constinit VtdFaultRecord g_last_fault_record = {};
#if defined(DUETOS_HOST_TEST)
std::mutex g_last_fault_lock;
#else
constinit sync::SpinLock g_last_fault_lock{};
#endif
constinit u8 g_fault_irq_vector = kVtdFaultIrqVector;
constinit bool g_fault_irq_installed = false;
constinit bool g_fault_irq_armed = false;

constexpr u64 kMaxIrqSerialFaultLogs = 8;

// Fault-IRQ rate limit (same rule as the AMD-Vi event-log IRQ). The fault
// event MSI is pinned to the BSP; a device that keeps faulting gets
// kVtdFaultIrqBurstPerPoll record-carrying IRQ drains per unit per poll
// interval. Past that the handler sets FECTL.IM and stops draining the unit;
// the next VtdFaultPoll (heartbeat, 5 s) unmasks and drains it.
// window: lock-free counter. masked / unmask: written under g_fectl_lock
// (IRQ-disabling in the kernel; register/MMIO access only, lock order
// g_fectl_lock -> g_vtd_unit_locks[unit] in VtdArmFaultIrqOnMmio;
// g_vtd_unit_locks never takes g_fectl_lock); masked is also read lock-free
// by the handler.
constinit u32 g_fault_irq_window[kMaxIommus]{};
constinit bool g_fault_irq_masked[kMaxIommus]{};
constinit bool g_fault_irq_unmask[kMaxIommus]{}; // FECTL.IM was clear when throttled
constinit u64 g_fault_irq_throttle_count = 0;
#if defined(DUETOS_HOST_TEST)
std::mutex g_fectl_lock;
using FectlLockGuard = std::lock_guard<std::mutex>;
#else
constinit sync::SpinLock g_fectl_lock{};
using FectlLockGuard = sync::SpinLockGuard;
constexpr u32 kFaultIrqThrottleLogBurst = 4u;    // throttle lines per boot
constinit u64 g_fault_irq_throttle_reported = 0; // process context only
constinit u32 g_fault_irq_throttle_lines = 0u;   // process context only
#endif

// IRQ-safe snapshot synchronization for g_last_fault_record (zero logging while held).
// Fault sink (iommu.cpp's lock-free ring). Read with an acquire load from
// the IRQ path; written once at enable time.
constinit VtdFaultSink g_vtd_fault_sink = nullptr;

void StoreLastFaultRecord(const VtdFaultRecord& rec)
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_last_fault_lock);
    g_last_fault_record = rec;
#else
    sync::SpinLockGuard guard(g_last_fault_lock);
    g_last_fault_record = rec;
#endif
}

VtdFaultRecord LoadLastFaultRecord()
{
#if defined(DUETOS_HOST_TEST)
    std::lock_guard<std::mutex> guard(g_last_fault_lock);
    return g_last_fault_record;
#else
    sync::SpinLockGuard guard(g_last_fault_lock);
    return g_last_fault_record;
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

// MMIO accessors. The register window is mapped uncached (MapMmio
// uses kKernelMmio attributes), so volatile reads / writes are
// sufficient — no fence needed on x86.
inline u32 ReadReg32(void* base, u32 offset)
{
    return *reinterpret_cast<volatile u32*>(reinterpret_cast<u8*>(base) + offset);
}

inline u64 ReadReg64(void* base, u32 offset)
{
    return *reinterpret_cast<volatile u64*>(reinterpret_cast<u8*>(base) + offset);
}

inline void WriteReg32(void* base, u32 offset, u32 value)
{
    *reinterpret_cast<volatile u32*>(reinterpret_cast<u8*>(base) + offset) = value;
#if defined(DUETOS_HOST_TEST)
    if (g_host_mmio_write_hook != nullptr)
        g_host_mmio_write_hook(base, offset, value, 4u);
#endif
}

inline void WriteReg64(void* base, u32 offset, u64 value)
{
    *reinterpret_cast<volatile u64*>(reinterpret_cast<u8*>(base) + offset) = value;
#if defined(DUETOS_HOST_TEST)
    if (g_host_mmio_write_hook != nullptr)
        g_host_mmio_write_hook(base, offset, value, 8u);
#endif
}

inline void MemoryFence()
{
#if defined(DUETOS_HOST_TEST)
    std::atomic_thread_fence(std::memory_order_seq_cst);
#else
    asm volatile("mfence" ::: "memory");
#endif
}

#if !defined(DUETOS_HOST_TEST)
void ZeroPage4K(u64 phys)
{
    auto* p = static_cast<volatile u64*>(mm::PhysToVirt(phys));
    for (u32 idx = 0u; idx < 512u; ++idx)
        p[idx] = 0ULL;
}
#endif

// Spin until ReadReg32(mmio, offset) & mask == expected, bounded
// by `iter_cap`. The spec recommends ~1 ms for SRTP/TES status
// changes — 100k iterations of plain register reads is generous
// even on emulation. Returns true on success, false on timeout.
bool SpinUntilReg32(void* mmio, u32 offset, u32 mask, u32 expected, u32 iter_cap = 100000)
{
    for (u32 i = 0; i < iter_cap; ++i)
    {
        if ((ReadReg32(mmio, offset) & mask) == expected)
            return true;
    }
    return false;
}

bool SpinUntilReg64Clear(void* mmio, u32 offset, u64 mask, u32 iter_cap = 100000)
{
    for (u32 i = 0; i < iter_cap; ++i)
    {
        if ((ReadReg64(mmio, offset) & mask) == 0)
            return true;
    }
    return false;
}

#if !defined(DUETOS_HOST_TEST)
void SerialWriteHex64(u64 v)
{
    char buf[19] = {'0', 'x'};
    for (int i = 0; i < 16; ++i)
    {
        const u8 nibble = static_cast<u8>((v >> ((15 - i) * 4)) & 0xF);
        buf[2 + i] = nibble < 10 ? static_cast<char>('0' + nibble) : static_cast<char>('A' + nibble - 10);
    }
    buf[18] = 0;
    arch::SerialWrite(buf);
}

void SerialWriteDec(u32 v)
{
    char buf[12] = {0};
    if (v == 0)
    {
        buf[0] = '0';
        arch::SerialWrite(buf);
        return;
    }
    char rev[12];
    int rl = 0;
    while (v)
    {
        rev[rl++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    int bi = 0;
    while (rl > 0)
        buf[bi++] = rev[--rl];
    arch::SerialWrite(buf);
}

// Decode the Version / CAP / ECAP registers into the typed
// VtdIommuInfo. Pure; no side effects beyond writing `*info`.
void DecodeFromMmio(VtdIommuInfo* info, void* mmio)
{
    using namespace vtd;

    const u32 ver = ReadReg32(mmio, kRegVer);
    info->version_major = static_cast<u8>((ver & kVerMaxMajor) >> 4);
    info->version_minor = static_cast<u8>(ver & kVerMaxMinor);

    const u64 cap = ReadReg64(mmio, kRegCap);
    const u64 ecap = ReadReg64(mmio, kRegEcap);
    info->cap_raw = cap;
    info->ecap_raw = ecap;

    info->sagaw_mask = static_cast<u8>((cap & kCapSagawMask) >> kCapSagawShift);
    info->max_gaw_minus_1 = static_cast<u8>((cap & kCapMgawMask) >> kCapMgawShift);
    info->num_fault_records = static_cast<u8>(((cap & kCapNfrMask) >> kCapNfrShift) + 1ULL);
    info->fault_record_offset = static_cast<u32>(((cap & kCapFroMask) >> kCapFroShift) * 16ULL);
    info->caching_mode = (cap & kCapCm) != 0;
    info->plmr_supported = (cap & kCapPlmr) != 0;
    info->phmr_supported = (cap & kCapPhmr) != 0;
    info->sllps_2m_supported = (cap & kCapSllps2M) != 0;
    info->sllps_1g_supported = (cap & kCapSllps1G) != 0;
    info->fl5lp_supported = (cap & kCapFl5lp) != 0;

    info->coherency = (ecap & kEcapC) != 0;
    info->queued_invalidation = (ecap & kEcapQi) != 0;
    info->device_tlb = (ecap & kEcapDt) != 0;
    info->intr_remap = (ecap & kEcapIr) != 0;
    info->extended_intr_mode = (ecap & kEcapEim) != 0;
    info->pass_through = (ecap & kEcapPt) != 0;
    info->snoop_control = (ecap & kEcapSc) != 0;
    info->iotlb_register_offset = static_cast<u32>(((ecap & kEcapIroMask) >> kEcapIroShift) * 16ULL);
}

void LogIommuSummary(u32 idx, const VtdIommuInfo& info)
{
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[vtd] iommu[");
        SerialWriteDec(idx);
        arch::SerialWrite("] base=");
        SerialWriteHex64(info.register_base_phys);
        arch::SerialWrite(" ver=");
        SerialWriteDec(info.version_major);
        arch::SerialWrite(".");
        SerialWriteDec(info.version_minor);
        arch::SerialWrite(" mgaw=");
        SerialWriteDec(static_cast<u32>(info.max_gaw_minus_1) + 1u);
        arch::SerialWrite(" sagaw=");
        SerialWriteHex64(info.sagaw_mask);
        arch::SerialWrite(" cap=");
        SerialWriteHex64(info.cap_raw);
        arch::SerialWrite(" ecap=");
        SerialWriteHex64(info.ecap_raw);
        arch::SerialWrite(" features=");
        if (info.intr_remap)
            arch::SerialWrite("IR+");
        if (info.queued_invalidation)
            arch::SerialWrite("QI+");
        if (info.pass_through)
            arch::SerialWrite("PT+");
        if (info.snoop_control)
            arch::SerialWrite("SC+");
        if (info.sllps_2m_supported)
            arch::SerialWrite("2M+");
        if (info.sllps_1g_supported)
            arch::SerialWrite("1G+");
        if (info.caching_mode)
            arch::SerialWrite("CM+");
        arch::SerialWrite("\n");
    }
}
#endif

u32 FindUnitIndex(const VtdIommuInfo& info);

// Fault IRQ context: unit `idx` used up its burst.
void ThrottleFaultIrq(u32 idx)
{
    using namespace vtd;
    FectlLockGuard guard(g_fectl_lock);
    if (g_fault_irq_masked[idx])
        return;
    void* mmio = g_iommus[idx].register_mmio;
    const bool was_unmasked = (ReadReg32(mmio, kRegFectl) & kFectlIm) == 0u;
    if (was_unmasked)
        WriteReg32(mmio, kRegFectl, kFectlIm);
    g_fault_irq_unmask[idx] = was_unmasked;
    __atomic_store_n(&g_fault_irq_masked[idx], true, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_fault_irq_throttle_count, 1ULL, __ATOMIC_RELAXED);
}

// Process context (VtdFaultPoll), before the unit is drained: open a new
// burst window and unmask a unit the rate limit masked.
void RearmFaultIrq(u32 idx)
{
    using namespace vtd;
    __atomic_store_n(&g_fault_irq_window[idx], 0u, __ATOMIC_RELEASE);
    if (!__atomic_load_n(&g_fault_irq_masked[idx], __ATOMIC_ACQUIRE))
        return;
    FectlLockGuard guard(g_fectl_lock);
    if (!g_fault_irq_masked[idx])
        return;
    __atomic_store_n(&g_fault_irq_window[idx], 0u, __ATOMIC_RELEASE);
    void* mmio = g_iommus[idx].register_mmio;
    if (g_fault_irq_unmask[idx] && mmio != nullptr)
        WriteReg32(mmio, kRegFectl, 0u);
    g_fault_irq_unmask[idx] = false;
    __atomic_store_n(&g_fault_irq_masked[idx], false, __ATOMIC_RELEASE);
}

void TryServiceQueueErrors(u32 unit);

// Read FSTS + the fault-record buffer, log + clear any pending DMA
// fault. Translation already confined the bad DMA; this reports it.
// Queue-error bits (IQE/ICE/ITE) go through the unit-locked QI recovery.
void LogAndClearFaults(const VtdIommuInfo& info, bool report_clean)
{
    VtdFaultRecord last{};
    bool overflow = false;
    const u32 drained = VtdDrainFaultsOnMmio(info, &last, &overflow, /*log_serial=*/true);
    if (const u32 unit = FindUnitIndex(info); unit < kMaxIommus)
        TryServiceQueueErrors(unit);
    if (drained > 0)
    {
        AtomicAddU64(&g_faults_drained_total, drained);
        StoreLastFaultRecord(last);
    }
    if (overflow)
    {
        AtomicAddU64(&g_fault_overflows_total, 1);
    }
#if !defined(DUETOS_HOST_TEST)
    if (drained == 0 && !overflow && report_clean)
    {
        arch::SerialWrite("[vtd] no DMA faults pending\n");
    }
#else
    (void)report_clean;
#endif
}

// Index of `info` inside g_iommus (by identity or by MMIO window), or
// kMaxIommus when it is not a registered unit (e.g. a self-test window).
u32 FindUnitIndex(const VtdIommuInfo& info)
{
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (&g_iommus[i] == &info || (info.register_mmio != nullptr && g_iommus[i].register_mmio == info.register_mmio))
            return i;
    }
    return kMaxIommus;
}

inline u32 QiTailBytes(void* mmio)
{
    return static_cast<u32>(ReadReg64(mmio, kVtdRegIqt) & kVtdIqPtrMask) & (kVtdQiRingBytes - 1u);
}

inline u32 QiHeadBytes(void* mmio)
{
    return static_cast<u32>(ReadReg64(mmio, kVtdRegIqh) & kVtdIqPtrMask) & (kVtdQiRingBytes - 1u);
}

// Free bytes in the ring; one 16-byte slot always stays empty so that
// head == tail unambiguously means "empty". Unsigned wrap is intended.
inline u32 QiFreeBytes(u32 head, u32 tail)
{
    return (head - tail - 16u) & (kVtdQiRingBytes - 1u);
}

// Next non-zero wait-descriptor status cookie for `ring`. Never returns 0
// (the "cleared" value) or kVtdQiWaitMagic (used by the activation path),
// so a late status write from an earlier, timed-out wait descriptor can
// never satisfy a newer wait.
u32 NextWaitCookie(VtdQiRingState& ring)
{
    u32 seq = ring.wait_seq + 1u;
    if (seq == 0u)
        seq = 1u;
    if (seq == kVtdQiWaitMagic)
        ++seq;
    ring.wait_seq = seq;
    return seq;
}

// FSTS.IQE recovery (caller holds the unit lock, ring is live). VT-d rev 4.1
// Sec. 6.5.2.10: on IQE the head register "references the descriptor
// associated with the queue error", no descriptor is fetched until IQE is
// cleared, and software must correct the error first. Which correction is
// possible depends on IQERCD.IQEI (Sec. 11.4.9.9):
//   0 (no info), 3 (invalid type), 4 (reserved field): the descriptor at IQH
//     is the culprit. Replace it with a no-op Invalidation Wait (SW=0, IF=0,
//     FN=1: Linux qi_drain_remaining_descs() uses the same nop_desc,
//     drivers/iommu/intel/dmar.c) and RW1C IQE so hardware resumes. Unlike
//     Linux, the later descriptors of the submission are left in place: they
//     are valid invalidations and running them can only drop more stale
//     translations.
//   2 (fetch error): the descriptor memory could not be read; its contents
//     are not known to be bad, so RW1C IQE to retry the fetch unchanged.
//   1, 5, 6, 7: tail / IQA / RTADDR programming errors that no descriptor
//     rewrite can fix. Leave IQE set: the queue stays halted and every later
//     submission fails (IoError) instead of silently dropping a valid
//     descriptor.
void RecoverIqeLocked(u32 unit)
{
    using namespace vtd;
    VtdQiRingState& ring = g_vtd_qi_rings[unit];
    void* mmio = g_iommus[unit].register_mmio;
    const u64 iqei = ReadReg64(mmio, kVtdRegIqercd) & kVtdIqercdIqeiMask;
    if (iqei == kVtdIqeiNotAvailable || iqei == kVtdIqeiInvalidType || iqei == kVtdIqeiReservedField)
    {
        const u32 head = QiHeadBytes(mmio);
        ring.iq_virt[head / 16u] = VtdMakeQiWaitDesc(0ULL, 0u, /*status_write=*/false,
                                                     /*interrupt_flag=*/false, /*fence=*/true);
        MemoryFence();
        WriteReg32(mmio, kRegFsts, kFstsIqe);
    }
    else if (iqei == kVtdIqeiFetchError)
    {
        WriteReg32(mmio, kRegFsts, kFstsIqe);
    }
}

// Queue-error check for a live ring (caller holds the unit lock). Mirrors
// Linux qi_check_fault() (drivers/iommu/intel/dmar.c) against VT-d rev 4.1
// Sec. 6.5.2.10:
//   IQE -> RecoverIqeLocked; the pending submission failed: IoError.
//   ITE -> hardware aborted every pending wait descriptor and stopped
//          fetching; RW1C ITE so it resumes at IQH. Our wait will never
//          write its cookie: Timeout. (This driver never queues Device-TLB
//          invalidations, the only ITE source, so this is defensive.)
//   ICE -> RW1C; hardware keeps processing the queue as normal: Ok.
// Returns Ok when no queue-halting error is pending. One FSTS read.
::duetos::core::ErrorCode QiCheckErrorsLocked(u32 unit)
{
    using namespace vtd;
    void* mmio = g_iommus[unit].register_mmio;
    const u32 qerr = ReadReg32(mmio, kRegFsts) & kFstsQueueErrMask;
    if (qerr == 0u)
        return ::duetos::core::ErrorCode::Ok;
    if ((qerr & kFstsIqe) != 0u)
    {
        RecoverIqeLocked(unit);
        return ::duetos::core::ErrorCode::IoError;
    }
    if ((qerr & kFstsIte) != 0u)
    {
        WriteReg32(mmio, kRegFsts, kFstsIte | (qerr & kFstsIce));
        return ::duetos::core::ErrorCode::Timeout;
    }
    WriteReg32(mmio, kRegFsts, kFstsIce);
    return ::duetos::core::ErrorCode::Ok;
}

// Queue-error bits seen outside a submission (fault IRQ, fault logging, IRQ
// arming). Caller holds the unit lock. Our live ring gets the full recovery;
// with QI disabled nothing is fetching, so stale bits are simply RW1C'd; a
// foreign ring (QIES=1, not ours) is left alone -- clearing IQE without
// fixing its descriptor would only re-fault on the same entry.
void ServiceQueueErrorsLocked(u32 unit)
{
    using namespace vtd;
    void* mmio = g_iommus[unit].register_mmio;
    if (mmio == nullptr)
        return;
    const u32 qerr = ReadReg32(mmio, kRegFsts) & kFstsQueueErrMask;
    if (qerr == 0u)
        return;
    if (g_vtd_qi_rings[unit].live && g_vtd_qi_rings[unit].iq_virt != nullptr)
    {
        (void)QiCheckErrorsLocked(unit);
        return;
    }
    if ((ReadReg32(mmio, kRegGsts) & kGstsQies) == 0u)
        WriteReg32(mmio, kRegFsts, qerr);
}

// Non-blocking variant for the fault IRQ: an IRQ must not spin behind a QI
// poll, and a lock holder is either polling FSTS itself (and will recover)
// or about to. Kernel: SpinLockTryGuard; host: std::unique_lock try_to_lock.
void TryServiceQueueErrors(u32 unit)
{
#if defined(DUETOS_HOST_TEST)
    std::unique_lock<std::mutex> guard(g_vtd_unit_locks[unit], std::try_to_lock);
    if (!guard.owns_lock())
        return;
#else
    sync::SpinLockTryGuard guard(g_vtd_unit_locks[unit]);
    if (!guard.held())
        return;
#endif
    ServiceQueueErrorsLocked(unit);
}

// Queue `descs[0..count)` plus a trailing Invalidation Wait descriptor
// (status write + fence) on unit `unit`'s ring and ring IQT. With
// `wait_hw_ready`, waits (bounded) for ring space and then for the wait
// descriptor's status cookie. Caller holds g_vtd_unit_locks[unit] and has
// checked ring.live. Hot path: no allocation; at most two bounded MMIO poll
// loops; descriptors are written to WB memory and published by one fence +
// one IQT store.
::duetos::core::Result<void> QiSubmitLocked(u32 unit, const VtdQiDescriptor* descs, u32 count, bool wait_hw_ready)
{
    using namespace vtd;
    VtdQiRingState& ring = g_vtd_qi_rings[unit];
    void* mmio = g_iommus[unit].register_mmio;
    if (mmio == nullptr || ring.iq_virt == nullptr || ring.status_virt == nullptr || ring.status_phys == 0ULL ||
        descs == nullptr || count == 0u || count + 1u >= kVtdQiRingEntries)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    const u32 needed = (count + 1u) * 16u;
    const u32 tail = QiTailBytes(mmio);
    bool have_space = QiFreeBytes(QiHeadBytes(mmio), tail) >= needed;
    if (!have_space)
    {
        if (!wait_hw_ready)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
        for (u32 iter = 0u; iter < kQiWaitIters && !have_space; ++iter)
        {
            // An ITE while waiting for space only aborted older waits; once
            // cleared the queue drains again, so keep waiting.
            const ::duetos::core::ErrorCode qerr = QiCheckErrorsLocked(unit);
            if (qerr == ::duetos::core::ErrorCode::IoError)
                return ::duetos::core::Err{qerr};
            have_space = QiFreeBytes(QiHeadBytes(mmio), tail) >= needed;
        }
        if (!have_space)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    const u32 cookie = NextWaitCookie(ring);
    u32 pos = tail;
    for (u32 k = 0u; k < count; ++k)
    {
        ring.iq_virt[pos / 16u] = descs[k];
        pos = (pos + 16u) & (kVtdQiRingBytes - 1u);
    }
    ring.iq_virt[pos / 16u] = VtdMakeQiWaitDesc(ring.status_phys, cookie, /*status_write=*/true,
                                                /*interrupt_flag=*/false, /*fence=*/true);
    pos = (pos + 16u) & (kVtdQiRingBytes - 1u);
    *ring.status_virt = 0u;

    MemoryFence();
    WriteReg64(mmio, kVtdRegIqt, static_cast<u64>(pos));

    if (!wait_hw_ready)
        return {};

    for (u32 iter = 0u; iter < kQiWaitIters; ++iter)
    {
        // Cookie first: once our wait descriptor completed, nothing of ours is
        // pending, so the result is success. Still service any queue-error
        // bit (a non-fatal ICE in particular): while any of IQE/ICE/ITE stays
        // set, hardware generates no further fault event (VT-d rev 4.1
        // Sec. 7.3, fault event interrupt generation).
        if (*ring.status_virt == cookie)
        {
            (void)QiCheckErrorsLocked(unit);
            return {};
        }
        const ::duetos::core::ErrorCode qerr = QiCheckErrorsLocked(unit);
        if (qerr != ::duetos::core::ErrorCode::Ok)
            return ::duetos::core::Err{qerr};
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
}

// Context-cache (optional) + IOTLB invalidation for one unit. Routed through
// the invalidation queue when QI is live on our ring for `unit`, through the
// CCMD / IOTLB registers when QI is off, and refused (BadState) when QI is
// enabled on a ring this driver does not own. Caller holds
// g_vtd_unit_locks[unit] when `unit` < kMaxIommus. Granularity: global when
// `global` (or CAP.CM for the context cache), else domain-selective.
::duetos::core::Result<void> InvalidateUnitLocked(const VtdIommuInfo& info, u32 unit, bool inv_context, u16 domain_id,
                                                  bool global, bool wait_hw_ready)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const bool ctx_global = global || info.caching_mode;
    const bool qi_ours = unit < kMaxIommus && g_vtd_qi_rings[unit].live;
    if (qi_ours)
    {
        VtdQiDescriptor descs[2]{};
        u32 n = 0u;
        if (inv_context)
        {
            descs[n++] = VtdMakeContextCacheInvalidateDesc(
                ctx_global ? VtdQiGranularity::Global : VtdQiGranularity::Domain, domain_id);
        }
        descs[n++] = VtdMakeIotlbInvalidateDesc(global ? VtdQiGranularity::Global : VtdQiGranularity::Domain, domain_id,
                                                (info.cap_raw & kCapDrd) != 0ULL, (info.cap_raw & kCapDwd) != 0ULL);
        return QiSubmitLocked(unit, descs, n, wait_hw_ready);
    }

    // Register-based path. VtdInvalidate*OnMmio refuse (BadState) when
    // GSTS.QIES is set on a foreign ring.
    if (inv_context)
    {
        auto ctx_r = VtdInvalidateContextCacheOnMmio(info, domain_id, ctx_global, wait_hw_ready);
        if (!ctx_r.has_value())
            return ctx_r;
    }
    return VtdInvalidateIotlbOnMmio(info, domain_id, 0ULL, kVtdIotlbDomainOnlyOrder, global, wait_hw_ready);
}

// Drain (bounded, best effort) and disable Queued Invalidation on one MMIO
// window. `keep_sticky` carries sticky GCMD bits known to be asserted that a
// passive GSTS may not reflect; `drop_sticky` lists sticky bits that must NOT
// be re-asserted even if GSTS still shows them (e.g. IRE whose disable has not
// been acknowledged yet); QIE is always removed. Returns Timeout only when
// GSTS.QIES fails to clear.
::duetos::core::Result<void> DisableQiOnMmio(void* mmio, u32 keep_sticky, u32 drop_sticky, bool wait_hw_ready)
{
    using namespace vtd;
    if (wait_hw_ready)
    {
        // VT-d requires the queue to be idle (IQH == IQT) before QIE drops.
        for (u32 iter = 0u; iter < kQiWaitIters; ++iter)
        {
            if (QiHeadBytes(mmio) == QiTailBytes(mmio))
                break;
            if ((ReadReg32(mmio, kRegFsts) & kFstsIqe) != 0u)
                break;
        }
    }
    const u32 sticky = ((ReadReg32(mmio, kRegGsts) & kGcmdStickyMask) | keep_sticky) & ~(kGcmdQie | drop_sticky);
    WriteReg32(mmio, kRegGcmd, sticky);
    if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsQies, 0u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return {};
}

} // namespace

void VtdInit()
{
#if !defined(DUETOS_HOST_TEST)
    if (g_initialized)
        return;
    g_initialized = true;

    if (!DmarPresent())
    {
        // QEMU-default / VirtualBox path. DmarInit's log already
        // recorded the absence; nothing more to do here.
        return;
    }

    const u32 n = DmarDrhdCount();
    for (u32 i = 0; i < n; ++i)
    {
        const auto* drhd = DmarDrhd(i);
        if (drhd == nullptr || drhd->register_base == 0)
        {
            ++g_skipped_units;
            continue;
        }
        if (g_iommu_count >= kMaxIommus)
        {
            arch::SerialWrite("[vtd] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] skipped (exceeds kMaxIommus, base=");
            SerialWriteHex64(drhd->register_base);
            arch::SerialWrite(")\n");
            ++g_skipped_units;
            continue;
        }

        void* mmio = mm::MapMmio(drhd->register_base, kVtdRegisterWindowBytes);
        if (mmio == nullptr)
        {
            arch::SerialWrite("[vtd] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] map failed (base=");
            SerialWriteHex64(drhd->register_base);
            arch::SerialWrite(")\n");
            ++g_skipped_units;
            continue;
        }

        VtdIommuInfo* info = &g_iommus[g_iommu_count];
        *info = VtdIommuInfo{};
        info->register_base_phys = drhd->register_base;
        info->register_mmio = mmio;
        info->segment = drhd->segment;
        info->drhd_flags = drhd->flags;
        DecodeFromMmio(info, mmio);
        LogIommuSummary(g_iommu_count, *info);
        ++g_iommu_count;
    }
#endif
}

u32 VtdSkippedUnitCount()
{
    return __atomic_load_n(&g_skipped_units, __ATOMIC_ACQUIRE);
}

bool VtdAvailable()
{
    return g_initialized && g_iommu_count > 0;
}

u32 VtdIommuCount()
{
    return g_iommu_count;
}

const VtdIommuInfo* VtdGetIommu(u32 index)
{
    if (!VtdAvailable() || index >= g_iommu_count)
        return nullptr;
    return &g_iommus[index];
}

bool VtdAllIommusSupportPassthrough()
{
    if (!VtdAvailable())
        return false;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!g_iommus[i].pass_through)
            return false;
    }
    return true;
}

u8 VtdCommonSagawMask()
{
    if (!VtdAvailable())
        return 0u;
    u8 mask = g_iommus[0].sagaw_mask;
    for (u32 i = 1u; i < g_iommu_count; ++i)
        mask = static_cast<u8>(mask & g_iommus[i].sagaw_mask);
    return mask;
}

bool VtdAllIommusSupport1G()
{
    if (!VtdAvailable())
        return false;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!g_iommus[i].sllps_1g_supported)
            return false;
    }
    return true;
}

bool VtdAllIommusSupport2M()
{
    if (!VtdAvailable())
        return false;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!g_iommus[i].sllps_2m_supported)
            return false;
    }
    return true;
}

void VtdSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    alignas(8) static u8 fake_window[kVtdRegisterWindowBytes];
    for (u32 i = 0; i < sizeof(fake_window); ++i)
        fake_window[i] = 0;

    // Version 1.0 — what every shipping VT-d implementation reports.
    *reinterpret_cast<volatile u32*>(fake_window + vtd::kRegVer) = (1u << 4) | 0u;

    // CAP — set fields with distinct, identifiable values.
    u64 cap = 0;
    cap |= 4ULL;                            // ND
    cap |= vtd::kCapCm;                     // CM
    cap |= (0x6ULL << vtd::kCapSagawShift); // SAGAW = bits 1+2
    cap |= (46ULL << vtd::kCapMgawShift);   // MGAW = 46
    cap |= (0x40ULL << vtd::kCapFroShift);  // FRO = 0x40 (16-byte units)
    cap |= vtd::kCapSllps2M;
    cap |= vtd::kCapSllps1G;
    cap |= (15ULL << vtd::kCapNfrShift); // NFR = 15
    *reinterpret_cast<volatile u64*>(fake_window + vtd::kRegCap) = cap;

    // ECAP — IR + QI + EIM + PT + SC + IRO=0x80 (=> offset 0x800).
    u64 ecap = 0;
    ecap |= vtd::kEcapQi;
    ecap |= vtd::kEcapIr;
    ecap |= vtd::kEcapEim;
    ecap |= vtd::kEcapPt;
    ecap |= vtd::kEcapSc;
    ecap |= (0x80ULL << vtd::kEcapIroShift);
    *reinterpret_cast<volatile u64*>(fake_window + vtd::kRegEcap) = ecap;

    VtdIommuInfo info{};
    DecodeFromMmio(&info, fake_window);

    KASSERT(info.version_major == 1, "drivers/iommu/vtd", "version major decode wrong");
    KASSERT(info.version_minor == 0, "drivers/iommu/vtd", "version minor decode wrong");
    KASSERT(info.cap_raw == cap, "drivers/iommu/vtd", "cap raw not preserved");
    KASSERT(info.ecap_raw == ecap, "drivers/iommu/vtd", "ecap raw not preserved");
    KASSERT(info.sagaw_mask == 0x6, "drivers/iommu/vtd", "SAGAW field decode wrong");
    KASSERT(info.max_gaw_minus_1 == 46, "drivers/iommu/vtd", "MGAW field decode wrong");
    KASSERT(info.num_fault_records == 16, "drivers/iommu/vtd", "NFR field decode wrong (off-by-one?)");
    KASSERT(info.fault_record_offset == 0x400, "drivers/iommu/vtd", "FRO scale wrong (should be *16)");
    KASSERT(info.caching_mode, "drivers/iommu/vtd", "CM bit decode wrong");
    KASSERT(info.sllps_2m_supported, "drivers/iommu/vtd", "SLLPS_2M decode wrong");
    KASSERT(info.sllps_1g_supported, "drivers/iommu/vtd", "SLLPS_1G decode wrong");
    KASSERT(!info.plmr_supported, "drivers/iommu/vtd", "PLMR false-positive");
    KASSERT(info.queued_invalidation, "drivers/iommu/vtd", "QI decode wrong");
    KASSERT(info.intr_remap, "drivers/iommu/vtd", "IR decode wrong");
    KASSERT(info.extended_intr_mode, "drivers/iommu/vtd", "EIM decode wrong");
    KASSERT(info.pass_through, "drivers/iommu/vtd", "PT decode wrong");
    KASSERT(info.snoop_control, "drivers/iommu/vtd", "SC decode wrong");
    KASSERT(!info.device_tlb, "drivers/iommu/vtd", "DT false-positive");
    KASSERT(info.iotlb_register_offset == 0x800, "drivers/iommu/vtd", "IRO scale wrong (should be *16)");

    KASSERT(vtd::SagawBitToAgawBits(1) == 39, "drivers/iommu/vtd", "SAGAW bit 1 should map to AGAW 39");
    KASSERT(vtd::SagawBitToAgawBits(2) == 48, "drivers/iommu/vtd", "SAGAW bit 2 should map to AGAW 48");
    KASSERT(vtd::SagawBitToAgawBits(0) == 30, "drivers/iommu/vtd", "SAGAW bit 0 should map to AGAW 30");
    KASSERT(vtd::SagawBitToAgawBits(5) == 0, "drivers/iommu/vtd", "SAGAW bit 5 should be invalid");

    // Quick IR readiness + IRTA_REG sanity check on the synthetic unit.
    KASSERT(VtdInterruptRemapReady(info, kVtdDmarFlagIntrRemap, /*require_x2apic=*/true), "drivers/iommu/vtd",
            "IR readiness check failed");
    auto irta = VtdComputeIrtaReg(0x0000000020000000ULL, 256u, true);
    KASSERT(irta.has_value() && irta.value() == (0x0000000020000000ULL | kVtdIrtaEime | 7ULL), "drivers/iommu/vtd",
            "IRTA_REG encoding mismatch");

    arch::SerialWrite("[vtd-selftest] PASS\n");
#endif
}

bool VtdEnableRequested()
{
#if defined(DUETOS_IOMMU_ENABLE) && DUETOS_IOMMU_ENABLE
    return true;
#else
    return false;
#endif
}

::duetos::core::Result<void> VtdDisableTranslationOnMmio(const VtdIommuInfo& info, bool wait_hw_ready)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 gsts = ReadReg32(mmio, kRegGsts);
    if ((gsts & kGstsTes) == 0u)
        return {};

    // Intel VT-d §10.4.4: flush internal write buffers when CAP.RWBF is set.
    if ((info.cap_raw & kCapRwbf) != 0ULL)
    {
        const u32 sticky_wbf = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;
        WriteReg32(mmio, kRegGcmd, sticky_wbf | kGcmdWbf);
        if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsWbfs, 0u))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    const u32 sticky_disable = (ReadReg32(mmio, kRegGsts) & kGcmdStickyMask) & ~kGcmdTe;
    WriteReg32(mmio, kRegGcmd, sticky_disable);
    if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsTes, 0u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    return {};
}

::duetos::core::Result<void> VtdInvalidateContextCacheOnMmio(const VtdIommuInfo& info, u16 domain_id, bool global,
                                                             bool wait_hw_ready)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    // Register-based invalidation is illegal once QI is enabled (VT-d Sec. 6.5.2).
    if ((ReadReg32(mmio, kRegGsts) & kGstsQies) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    const u64 req = global ? (kCcmdIcc | kCcmdCirgGlobal)
                           : (kCcmdIcc | kVtdCcmdCirgDomain | (static_cast<u64>(domain_id) & kVtdCcmdDidMask));
    WriteReg64(mmio, kRegCcmd, req);
    if (wait_hw_ready && !SpinUntilReg64Clear(mmio, kRegCcmd, kCcmdIcc))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    return {};
}

::duetos::core::Result<void> VtdInvalidateContextCacheDeviceOnMmio(const VtdIommuInfo& info, u16 domain_id,
                                                                   u16 source_id, u8 function_mask, bool wait_hw_ready)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((ReadReg32(mmio, kRegGsts) & kGstsQies) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    // CIRG=11b device-selective; DID 15:0, SID 31:16, FM 33:32.
    const u64 req = kCcmdIcc | kCcmdCirgMask | (static_cast<u64>(domain_id) & kVtdCcmdDidMask) |
                    (static_cast<u64>(source_id) << 16u) | ((static_cast<u64>(function_mask) & 0x3ULL) << 32u);
    WriteReg64(mmio, kRegCcmd, req);
    if (wait_hw_ready && !SpinUntilReg64Clear(mmio, kRegCcmd, kCcmdIcc))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return {};
}

::duetos::core::Result<void> VtdInvalidateIotlbOnMmio(const VtdIommuInfo& info, u16 domain_id, u64 iova,
                                                      u8 addr_mask_order, bool global, bool wait_hw_ready)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 iva_off = info.iotlb_register_offset + kRegIvaOffset;
    const u32 iotlb_off = info.iotlb_register_offset + kRegIotlbOffset;
    if (iotlb_off + 8u > kVtdRegisterWindowBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    // Register-based invalidation is illegal once QI is enabled (VT-d Sec. 6.5.2).
    if ((ReadReg32(mmio, kRegGsts) & kGstsQies) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    u64 drain_bits = 0ULL;
    if ((info.cap_raw & kCapDrd) != 0ULL)
        drain_bits |= kVtdIotlbDr;
    if ((info.cap_raw & kCapDwd) != 0ULL)
        drain_bits |= kVtdIotlbDw;

    u64 req = kIotlbIvt | drain_bits;
    if (global)
    {
        req |= kIotlbIirgGlobal;
    }
    else if (addr_mask_order == kVtdIotlbDomainOnlyOrder)
    {
        req |= kVtdIotlbIirgDomain | (static_cast<u64>(domain_id) << kVtdIotlbDidShift);
    }
    else
    {
        const u64 iva = (iova & ~0xFFFULL) | static_cast<u64>(addr_mask_order & 0x3Fu);
        WriteReg64(mmio, iva_off, iva);
        req |= kVtdIotlbIirgPage | (static_cast<u64>(domain_id) << kVtdIotlbDidShift);
    }

    WriteReg64(mmio, iotlb_off, req);
    if (wait_hw_ready && !SpinUntilReg64Clear(mmio, iotlb_off, kIotlbIvt))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    return {};
}

::duetos::core::Result<void> VtdFlushAllIommusDomain(u16 domain_id, bool inv_context, bool wait_hw_ready)
{
    if (!VtdAvailable())
        return {};

    ::duetos::core::Result<void> first_err{};
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        void* mmio = g_iommus[i].register_mmio;
        if (mmio == nullptr)
            continue;
        if ((ReadReg32(mmio, vtd::kRegGsts) & vtd::kGstsTes) == 0u)
            continue;
        ::duetos::core::Result<void> r{};
        {
            VtdUnitLockGuard guard(g_vtd_unit_locks[i]);
            r = InvalidateUnitLocked(g_iommus[i], i, inv_context, domain_id, /*global=*/g_iommus[i].caching_mode,
                                     wait_hw_ready);
        }
        // Keep flushing the remaining units; report the first failure.
        if (!r.has_value() && first_err.has_value())
            first_err = r;
    }
    return first_err;
}

::duetos::core::Result<void> VtdFlushContextChangeAllIommus(const VtdContextChange& change, bool wait_hw_ready)
{
    if (!VtdAvailable())
        return {};

    ::duetos::core::Result<void> first_err{};
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        const VtdIommuInfo& info = g_iommus[i];
        void* mmio = info.register_mmio;
        if (mmio == nullptr)
            continue;
        if ((ReadReg32(mmio, vtd::kRegGsts) & vtd::kGstsTes) == 0u)
            continue;

        VtdQiDescriptor descs[4]{};
        const u32 n = VtdBuildContextChangeDescs(change, info.caching_mode, (info.cap_raw & vtd::kCapDrd) != 0ULL,
                                                 (info.cap_raw & vtd::kCapDwd) != 0ULL, descs, 4u);
        ::duetos::core::Result<void> r{};
        {
            VtdUnitLockGuard guard(g_vtd_unit_locks[i]);
            if (g_vtd_qi_rings[i].live)
            {
                r = QiSubmitLocked(i, descs, n, wait_hw_ready);
            }
            else
            {
                // Register interface: replay the same sequence in order.
                for (u32 k = 0u; k < n && r.has_value(); ++k)
                {
                    const u64 lo = descs[k].lo;
                    const auto gran = static_cast<VtdQiGranularity>((lo & kVtdQiGranMask) >> kVtdQiGranShift);
                    const u16 did = static_cast<u16>((lo >> kVtdQiDidShift) & 0xFFFFULL);
                    if ((lo & kVtdQiTypeMask) == kVtdQiTypeContextCache)
                    {
                        if (gran == VtdQiGranularity::DeviceOrPage)
                        {
                            r = VtdInvalidateContextCacheDeviceOnMmio(
                                info, did, static_cast<u16>((lo >> 32u) & 0xFFFFULL),
                                static_cast<u8>((lo >> 48u) & 0x3ULL), wait_hw_ready);
                        }
                        else
                        {
                            r = VtdInvalidateContextCacheOnMmio(info, did, gran == VtdQiGranularity::Global,
                                                                wait_hw_ready);
                        }
                    }
                    else
                    {
                        r = VtdInvalidateIotlbOnMmio(info, did, 0ULL, kVtdIotlbDomainOnlyOrder,
                                                     gran == VtdQiGranularity::Global, wait_hw_ready);
                    }
                }
            }
        }
        if (!r.has_value() && first_err.has_value())
            first_err = r;
    }
    return first_err;
}

::duetos::core::Result<void> VtdInvalidateIecAll(u16 index, u8 index_mask, bool wait_hw_ready)
{
    if (!VtdAvailable())
        return {};

    ::duetos::core::Result<void> first_err{};
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (g_iommus[i].register_mmio == nullptr)
            continue;
        ::duetos::core::Result<void> r{};
        {
            VtdUnitLockGuard guard(g_vtd_unit_locks[i]);
            // IR (and therefore the IEC) can only be active where QI runs on our ring.
            if (!g_vtd_qi_rings[i].live)
                continue;
            const VtdQiDescriptor iec = VtdMakeIecInvalidateDesc(/*global=*/false, index, index_mask);
            r = QiSubmitLocked(i, &iec, 1u, wait_hw_ready);
        }
        if (!r.has_value() && first_err.has_value())
            first_err = r;
    }
    return first_err;
}

::duetos::core::Result<void> VtdProgramOneMmio(const VtdIommuInfo& info, u64 root_table_phys, u32 bsp_apic_id,
                                               u8 fault_vector, bool wait_hw_ready, bool* disabled_preenabled_out)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (disabled_preenabled_out != nullptr)
        *disabled_preenabled_out = false;
    if (mmio == nullptr || root_table_phys == 0ULL || (root_table_phys & 0xFFFULL) != 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 gsts = ReadReg32(mmio, kRegGsts);
    if ((gsts & kGstsTes) != 0u)
    {
        const u64 cur_rtaddr = ReadReg64(mmio, kRegRtaddr) & ~0xFFFULL;
        if (cur_rtaddr == (root_table_phys & ~0xFFFULL))
        {
            // Already enabled with OUR root table — idempotent.
            VtdArmFaultIrqOnMmio(info, bsp_apic_id, fault_vector);
            return {};
        }

        // BIOS/UEFI pre-boot DMA protection left translation enabled with a
        // foreign root table. Cleanly disable translation before reprogramming.
        auto dis_r = VtdDisableTranslationOnMmio(info, wait_hw_ready);
        if (!dis_r.has_value())
            return dis_r;
        if (disabled_preenabled_out != nullptr)
            *disabled_preenabled_out = true;
    }

    // 1. RTADDR write. Bit 11 = 0 selects legacy root format.
    WriteReg64(mmio, kRegRtaddr, root_table_phys);

    // 2. GCMD = (current sticky bits) | SRTP; poll GSTS.RTPS until set.
    const u32 sticky_before = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;
    WriteReg32(mmio, kRegGcmd, sticky_before | kGcmdSrtp);
    if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsRtps, kGstsRtps))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    // 2b. Optional write-buffer flush if CAP.RWBF is set.
    if ((info.cap_raw & kCapRwbf) != 0ULL)
    {
        const u32 sticky_wbf = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;
        WriteReg32(mmio, kRegGcmd, sticky_wbf | kGcmdWbf);
        if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsWbfs, 0u))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    // 3+4. Global context-cache + IOTLB invalidation. Once QI is enabled the
    //      register interface is illegal: use our queue if it is live on this
    //      unit; if firmware left QI enabled on a foreign ring, drain and
    //      disable it first so the register interface becomes legal again.
    {
        const u32 unit = FindUnitIndex(info);
        const bool qi_ours = unit < kMaxIommus && g_vtd_qi_rings[unit].live;
        if (!qi_ours && (ReadReg32(mmio, kRegGsts) & kGstsQies) != 0u)
        {
            auto dis_qi_r = DisableQiOnMmio(mmio, 0u, 0u, wait_hw_ready);
            if (!dis_qi_r.has_value())
                return dis_qi_r;
        }
        ::duetos::core::Result<void> inv_r{};
        if (unit < kMaxIommus)
        {
            VtdUnitLockGuard guard(g_vtd_unit_locks[unit]);
            inv_r = InvalidateUnitLocked(info, unit, /*inv_context=*/true, 0u, /*global=*/true, wait_hw_ready);
        }
        else
        {
            inv_r = InvalidateUnitLocked(info, kMaxIommus, /*inv_context=*/true, 0u, /*global=*/true, wait_hw_ready);
        }
        if (!inv_r.has_value())
            return inv_r;
    }

    // 5. Translation Enable.
    const u32 sticky_now = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;
    WriteReg32(mmio, kRegGcmd, sticky_now | kGcmdTe);
    if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsTes, kGstsTes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    // 6. Arm primary fault event interrupt.
    VtdArmFaultIrqOnMmio(info, bsp_apic_id, fault_vector);
    return {};
}

VtdIrte EncodeVtdIrte(const VtdIrteConfig& cfg)
{
    VtdIrte irte{};
    u64 lo = 0ULL;
    if (cfg.present)
        lo |= (1ULL << 0u);
    if (cfg.fpd)
        lo |= (1ULL << 1u);
    if (cfg.logical_dest)
        lo |= (1ULL << 2u);
    if (cfg.redir_hint)
        lo |= (1ULL << 3u);
    if (cfg.level_trigger)
        lo |= (1ULL << 4u);
    lo |= (static_cast<u64>(static_cast<u8>(cfg.delivery_mode) & 0x7u) << 5u);
    lo |= (static_cast<u64>(cfg.vector) << 16u);
    if (cfg.x2apic)
        lo |= (static_cast<u64>(cfg.dest_apic_id) << 32u);
    else
        lo |= ((static_cast<u64>(cfg.dest_apic_id) & 0xFFULL) << 40u);

    u64 hi = static_cast<u64>(cfg.source_id);
    hi |= (static_cast<u64>(cfg.sq & 0x3u) << 16u);
    hi |= (static_cast<u64>(static_cast<u8>(cfg.svt) & 0x3u) << 18u);

    irte.lo = lo;
    irte.hi = hi;
    return irte;
}

VtdIrteConfig DecodeVtdIrte(const VtdIrte& irte, bool x2apic)
{
    VtdIrteConfig cfg{};
    cfg.present = (irte.lo & (1ULL << 0u)) != 0ULL;
    cfg.fpd = (irte.lo & (1ULL << 1u)) != 0ULL;
    cfg.logical_dest = (irte.lo & (1ULL << 2u)) != 0ULL;
    cfg.redir_hint = (irte.lo & (1ULL << 3u)) != 0ULL;
    cfg.level_trigger = (irte.lo & (1ULL << 4u)) != 0ULL;
    cfg.delivery_mode = static_cast<VtdIrteDeliveryMode>((irte.lo >> 5u) & 0x7ULL);
    cfg.vector = static_cast<u8>((irte.lo >> 16u) & 0xFFULL);
    cfg.x2apic = x2apic;
    if (x2apic)
        cfg.dest_apic_id = static_cast<u32>((irte.lo >> 32u) & 0xFFFFFFFFULL);
    else
        cfg.dest_apic_id = static_cast<u32>((irte.lo >> 40u) & 0xFFULL);

    cfg.source_id = static_cast<u16>(irte.hi & 0xFFFFULL);
    cfg.sq = static_cast<u8>((irte.hi >> 16u) & 0x3ULL);
    cfg.svt = static_cast<VtdIrteSvt>((irte.hi >> 18u) & 0x3ULL);
    return cfg;
}

::duetos::core::Result<u64> VtdComputeIrtaReg(u64 table_phys, u32 num_entries, bool enable_x2apic_eime)
{
    if (table_phys == 0ULL || (table_phys & 0xFFFULL) != 0ULL || table_phys >= (1ULL << 52))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (num_entries < 2u || num_entries > 65536u || (num_entries & (num_entries - 1u)) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    u32 size_exp = 0u;
    u32 n = num_entries >> 1u;
    while (n > 1u)
    {
        n >>= 1u;
        ++size_exp;
    }

    const u64 reg = (table_phys & kVtdIrtaPhysMask) | (enable_x2apic_eime ? kVtdIrtaEime : 0ULL) |
                    (static_cast<u64>(size_exp) & kVtdIrtaSizeMask);
    return reg;
}

bool VtdInterruptRemapReady(const VtdIommuInfo& info, u8 dmar_header_flags, bool require_x2apic)
{
    // Intel VT-d requires both ECAP.IR and ECAP.QI (Queued Invalidation) for IRTE flushes.
    if (!info.intr_remap || !info.queued_invalidation)
        return false;
    if ((dmar_header_flags & kVtdDmarFlagIntrRemap) == 0u)
        return false;
    if (require_x2apic)
    {
        if (!info.extended_intr_mode)
            return false;
        if ((dmar_header_flags & kVtdDmarFlagX2ApicOptOut) != 0u)
            return false;
    }
    return true;
}

::duetos::core::Result<void> VtdProgramIrtaOnMmio(const VtdIommuInfo& info, u64 table_phys, u32 num_entries,
                                                  bool enable_x2apic_eime, bool wait_hw_ready)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto irta_r = VtdComputeIrtaReg(table_phys, num_entries, enable_x2apic_eime);
    if (!irta_r.has_value())
        return ::duetos::core::Err{irta_r.error()};

    WriteReg64(mmio, kVtdRegIrta, irta_r.value());
    const u32 sticky = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;
    WriteReg32(mmio, kRegGcmd, sticky | kGcmdSirtp);
    if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsIrtps, kGstsIrtps))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    return {};
}

::duetos::core::Result<void> VtdProgramIntrRemapOnMmio(const VtdIommuInfo& info, const VtdIntrRemapHwConfig& cfg,
                                                       bool wait_hw_ready)
{
    using namespace vtd;

    // 0. Fail closed with ZERO MMIO writes if ECAP.IR or ECAP.QI is absent,
    //    or if x2APIC EIME is requested without ECAP.EIM.
    if (!info.intr_remap || !info.queued_invalidation)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    if (cfg.enable_x2apic_eime && !info.extended_intr_mode)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    void* mmio = info.register_mmio;
    if (mmio == nullptr || cfg.iq_virt == nullptr || cfg.iq_phys == 0ULL || (cfg.iq_phys & 0xFFFULL) != 0ULL ||
        cfg.iq_phys >= (1ULL << 52))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }
    if (cfg.qi_status_virt != nullptr &&
        (cfg.qi_status_phys == 0ULL || (cfg.qi_status_phys & 0x3ULL) != 0ULL || cfg.qi_status_phys >= (1ULL << 52)))
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    auto irta_r = VtdComputeIrtaReg(cfg.irt_phys, cfg.irt_entries, cfg.enable_x2apic_eime);
    if (!irta_r.has_value())
        return ::duetos::core::Err{irta_r.error()};

    // Track sticky GCMD bits we assert so passive fake-MMIO tests without an
    // async hardware responder still observe preserved TE|QIE|IRE|CFI bits.
    u32 known_sticky = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;

    // 0. Firmware (or a previous kernel) may hand over with IR live on a
    //    foreign table. Latching a new IRTA while IRES=1 switches tables
    //    under in-flight interrupts, and re-asserting the sticky IRE bit with
    //    SIRTP would keep it live. Linux intel_setup_irq_remapping() disables
    //    IR first (iommu_disable_irq_remapping) unless it is a kdump kernel
    //    copying the old table; do the same unless the live table is ours.
    if ((ReadReg32(mmio, kRegGsts) & kGstsIres) != 0u && ReadReg64(mmio, kVtdRegIrta) != irta_r.value())
    {
        known_sticky &= ~(kGcmdIre | kGcmdCfi);
        WriteReg32(mmio, kRegGcmd, (ReadReg32(mmio, kRegGsts) & kGcmdStickyMask & ~(kGcmdIre | kGcmdCfi)));
        if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsIres, 0u))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    // 1. Program IRTA_REG and assert GCMD.SIRTP; poll GSTS.IRTPS (bounded).
    WriteReg64(mmio, kVtdRegIrta, irta_r.value());
    WriteReg32(mmio, kRegGcmd, known_sticky | kGcmdSirtp);
    if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsIrtps, kGstsIrtps))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    // 2. Ensure Queued Invalidation (QI) is enabled on our 4 KiB 256-entry ring.
    const u64 desired_iqa = (cfg.iq_phys & kVtdIqaPhysMask) | kVtdIqaQs4K;
    const u32 gsts_qi = ReadReg32(mmio, kRegGsts);
    const bool qi_already_on = (gsts_qi & kGstsQies) != 0u;
    const bool qi_matches_ours =
        qi_already_on && ((ReadReg64(mmio, kVtdRegIqa) & kVtdIqaPhysMask) == (desired_iqa & kVtdIqaPhysMask));

    if (qi_already_on && !qi_matches_ours)
    {
        // BIOS pre-enabled QI on a foreign ring -- drain + disable QI before
        // updating IQA_REG.
        auto dis_qi_r = DisableQiOnMmio(mmio, known_sticky, 0u, wait_hw_ready);
        if (!dis_qi_r.has_value())
            return dis_qi_r;
        known_sticky &= ~kGcmdQie;
    }

    if (!qi_matches_ours)
    {
        WriteReg64(mmio, kVtdRegIqt, 0ULL);
        WriteReg64(mmio, kVtdRegIqa, desired_iqa);
        const u32 sticky_qie = (ReadReg32(mmio, kRegGsts) & kGcmdStickyMask) | known_sticky;
        WriteReg32(mmio, kRegGcmd, sticky_qie | kGcmdQie);
        if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsQies, kGstsQies))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
        known_sticky |= kGcmdQie;
    }

    // 3. Issue a global IEC invalidation (+ Invalidation Wait descriptor) via QI.
    if ((ReadReg32(mmio, kRegFsts) & kFstsIqe) != 0u)
    {
        WriteReg32(mmio, kRegFsts, kFstsIqe);
    }

    u32 tail = static_cast<u32>(ReadReg64(mmio, kVtdRegIqt) & kVtdIqPtrMask) & (kVtdQiRingBytes - 1u);
    const u32 iec_slot = tail / 16u;
    cfg.iq_virt[iec_slot] = VtdMakeIecInvalidateDesc(/*global=*/true, 0u, 0u);
    tail = (tail + 16u) & (kVtdQiRingBytes - 1u);

    const bool use_wait_sw = (cfg.qi_status_virt != nullptr && cfg.qi_status_phys != 0ULL);
    if (use_wait_sw)
    {
        *cfg.qi_status_virt = 0u;
        const u32 wait_slot = tail / 16u;
        cfg.iq_virt[wait_slot] = VtdMakeQiWaitDesc(cfg.qi_status_phys, kVtdQiWaitMagic, /*status_write=*/true,
                                                   /*interrupt_flag=*/false, /*fence=*/true);
        tail = (tail + 16u) & (kVtdQiRingBytes - 1u);
    }

    MemoryFence();
    WriteReg64(mmio, kVtdRegIqt, static_cast<u64>(tail));

    if (wait_hw_ready)
    {
        bool completed = false;
        for (u32 iter = 0u; iter < 100000u; ++iter)
        {
            if ((ReadReg32(mmio, kRegFsts) & kFstsIqe) != 0u)
                return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
            const u64 iqh = ReadReg64(mmio, kVtdRegIqh) & kVtdIqPtrMask;
            const bool head_done = (iqh == static_cast<u64>(tail));
            const bool wait_done = !use_wait_sw || (*cfg.qi_status_virt == kVtdQiWaitMagic);
            if (head_done && wait_done)
            {
                completed = true;
                break;
            }
        }
        if (!completed)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }

    // 4. Assert GCMD.IRE and poll GSTS.IRES (bounded).
    const u32 sticky_ire = (ReadReg32(mmio, kRegGsts) & kGcmdStickyMask) | known_sticky;
    WriteReg32(mmio, kRegGcmd, sticky_ire | kGcmdIre);
    if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsIres, kGstsIres))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    known_sticky |= kGcmdIre;

    // 5. In xAPIC IR mode (EIME=0), optionally assert GCMD.CFI so unconverted
    //    compatibility-format interrupts remain deliverable during boot.
    //    Note: GCMD.IRE is already active in hardware (GSTS.IRES == 1 verified
    //    above). Real VT-d silicon reflects GCMD.CFI in GSTS.CFIS immediately,
    //    whereas some vIOMMUs (including QEMU intel-iommu) permit compat-format
    //    interrupts in xAPIC mode without implementing GCMD.CFI/GSTS.CFIS.
    //    Do a short bounded poll for CFIS but never report activation failure
    //    once GSTS.IRES == 1 is already live (which would desync software state
    //    from active hardware IR).
    if (cfg.allow_compat_format && !cfg.enable_x2apic_eime)
    {
        constexpr u32 kCfiAckPollIters = 1024u;
        const u32 sticky_cfi = (ReadReg32(mmio, kRegGsts) & kGcmdStickyMask) | known_sticky;
        WriteReg32(mmio, kRegGcmd, sticky_cfi | kGcmdCfi);
        if (wait_hw_ready)
        {
            (void)SpinUntilReg32(mmio, kRegGsts, kGstsCfis, kGstsCfis, kCfiAckPollIters);
        }
    }

    return {};
}

namespace
{

// Pre-activation register snapshot used to roll a unit back to the state it
// was in before VtdEnableIntrRemapAll touched it.
struct VtdIrUnitSnapshot
{
    u32 gsts = 0u;
    u64 irta = 0ULL;
};

// Undo a (possibly partial) VtdProgramIntrRemapOnMmio on unit `unit`.
// Caller holds g_vtd_unit_locks[unit]. Steps, each bounded and attempted
// even if an earlier one times out:
//   1. Clear GCMD.IRE and GCMD.CFI (IRE may have been requested without
//      GSTS.IRES ever acknowledging) and wait for IRES to drop.
//   2. Restore IRTA_REG to its pre-call value and latch it with SIRTP.
//   3. Restore QIE to its pre-call state: QI that was off is drained and
//      disabled; QI that was on stays on when IQA holds our ring (and is
//      re-enabled on it if step 2 of activation had disabled it). A foreign
//      firmware ring that activation already displaced is NOT resurrected --
//      it would block register-based invalidation with nothing to drive it.
// `ring.live` ends up true exactly when QI is enabled on our ring.
void RollbackIntrRemapUnitLocked(u32 unit, const VtdIrUnitSnapshot& snap, bool wait_hw_ready)
{
    using namespace vtd;
    void* mmio = g_iommus[unit].register_mmio;
    VtdQiRingState& ring = g_vtd_qi_rings[unit];
    if (mmio == nullptr)
        return;

    const u32 ire_cfi = kGcmdIre | kGcmdCfi;
    u32 sticky = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask & ~ire_cfi;
    WriteReg32(mmio, kRegGcmd, sticky);
    if (wait_hw_ready)
        (void)SpinUntilReg32(mmio, kRegGsts, kGstsIres, 0u);

    if (ReadReg64(mmio, kVtdRegIrta) != snap.irta)
    {
        WriteReg64(mmio, kVtdRegIrta, snap.irta);
        sticky = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask & ~ire_cfi;
        WriteReg32(mmio, kRegGcmd, sticky | kGcmdSirtp);
        if (wait_hw_ready)
            (void)SpinUntilReg32(mmio, kRegGsts, kGstsIrtps, kGstsIrtps);
    }

    const bool qi_was_on = (snap.gsts & kGstsQies) != 0u;
    const bool iqa_is_ours =
        ring.iq_phys != 0ULL && (ReadReg64(mmio, kVtdRegIqa) & kVtdIqaPhysMask) == (ring.iq_phys & kVtdIqaPhysMask);
    if (qi_was_on && iqa_is_ours)
    {
        if ((ReadReg32(mmio, kRegGsts) & kGstsQies) == 0u && !ring.live)
        {
            WriteReg64(mmio, kVtdRegIqt, 0ULL);
            sticky = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask & ~ire_cfi;
            WriteReg32(mmio, kRegGcmd, sticky | kGcmdQie);
            if (wait_hw_ready)
                (void)SpinUntilReg32(mmio, kRegGsts, kGstsQies, kGstsQies);
        }
        ring.live = true;
        return;
    }

    // QI was off before the call (or only ran a displaced foreign ring).
    (void)DisableQiOnMmio(mmio, 0u, ire_cfi, wait_hw_ready);
    ring.live = false;
}

} // namespace

#if !defined(DUETOS_HOST_TEST)
namespace
{

// Route every IOAPIC pin through the IRT (VtdIoapicRteRemapHook) when each
// MADT IOAPIC has a DRHD device scope naming its source-id; otherwise keep
// the compatibility format for all of them (a pin of an unscoped IOAPIC would
// otherwise stay masked forever) and say so.
// GAP: Compatibility Format Interrupts stay allowed (GCMD.CFI) because MSI /
// MSI-X are not routed through the IRT yet (PciMsixRouteSimple does not call
// IommuAllocIntrRemapEntry) — revisit when the PCI MSI path is converted.
void InstallVtdIoapicRemap()
{
    const u64 n = acpi::IoApicCount();
    for (u64 i = 0u; i < n; ++i)
    {
        u16 sid = 0u;
        const u8 id = acpi::IoApic(i).id;
        if (!DmarIoapicSourceId(id, &sid))
        {
            {
                arch::SerialLineGuard line;
                arch::SerialWrite("[vtd] intremap ioapic id=");
                SerialWriteDec(id);
                arch::SerialWrite(" has no DRHD scope: IOAPIC pins stay in compatibility format\n");
            }
            return;
        }
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[vtd] intremap ioapic id=");
            SerialWriteDec(id);
            arch::SerialWrite(" sid=");
            SerialWriteHex64(sid);
            arch::SerialWrite("\n");
        }
    }
    if (n == 0u)
        return;
    if (!arch::IoApicSetRteRemapHook(&VtdIoapicRteRemapHook))
        arch::SerialWrite("[vtd] intremap: IOAPIC RTE hook refused an already-routed pin; RTEs restored\n");
}

} // namespace
#endif

::duetos::core::Result<void> VtdEnableIntrRemapAll(bool wait_hw_ready)
{
    if (!VtdAvailable())
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};
    IrEnableGuard enable_guard(&g_vtd_ir_enable_busy);
    if (!enable_guard.Owned())
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

#if !defined(DUETOS_HOST_TEST)
    const u8 dmar_flags = DmarPresent() ? DmarHeaderFlags() : 0u;
#else
    const u8 dmar_flags = kVtdDmarFlagIntrRemap;
#endif

    // Validate IR + QI capability on EVERY discovered VT-d unit BEFORE allocating
    // or writing any hardware register (strictly fail-closed on ECAP.IR == 0).
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        if (!VtdInterruptRemapReady(g_iommus[i], dmar_flags, /*require_x2apic=*/false))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
        if (g_iommus[i].register_mmio == nullptr)
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }

    // Allocate & initialize the shared 4 KiB 256-entry Interrupt Remapping Table.
    if (!g_live_vtd_ir_table.Initialized())
    {
#if !defined(DUETOS_HOST_TEST)
        auto irt_r = mm::AllocateFrame();
        if (!irt_r)
            return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
        const u64 irt_phys = irt_r.value();
        ZeroPage4K(irt_phys);
        auto* irt_virt = static_cast<VtdIrte*>(mm::PhysToVirt(irt_phys));
        auto init_r = g_live_vtd_ir_table.Init(irt_virt, irt_phys, kVtdDefaultIrteEntries, /*x2apic_eime=*/false);
        if (!init_r.has_value())
        {
            mm::FreeFrame(irt_phys);
            return init_r;
        }
#else
        auto init_r = g_live_vtd_ir_table.Init(g_host_vtd_irt_storage, kHostVtdIrtFakePhys, kVtdDefaultIrteEntries,
                                               /*x2apic_eime=*/false);
        if (!init_r.has_value())
            return init_r;
#endif
    }

    // Pre-allocate all per-unit QI ring + status frames BEFORE programming any
    // hardware register so an OOM on unit i >= 1 cannot leave units 0..i-1 live.
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        VtdQiRingState& ring = g_vtd_qi_rings[i];
        if (ring.iq_virt == nullptr)
        {
#if !defined(DUETOS_HOST_TEST)
            auto iq_r = mm::AllocateFrame();
            if (!iq_r)
                return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
            auto st_r = mm::AllocateFrame();
            if (!st_r)
            {
                mm::FreeFrame(iq_r.value());
                return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
            }
            ZeroPage4K(iq_r.value());
            ZeroPage4K(st_r.value());
            ring.iq_phys = iq_r.value();
            ring.iq_virt = static_cast<VtdQiDescriptor*>(mm::PhysToVirt(iq_r.value()));
            ring.status_phys = st_r.value();
            ring.status_virt = static_cast<volatile u32*>(mm::PhysToVirt(st_r.value()));
#else
            for (u32 slot = 0u; slot < kVtdQiRingEntries; ++slot)
                g_host_vtd_qi_storage[i][slot] = VtdQiDescriptor{};
            g_host_vtd_qi_status[i] = 0u;
            ring.iq_phys = kHostVtdQiBaseFakePhys + static_cast<u64>(i) * 0x2000ULL;
            ring.iq_virt = g_host_vtd_qi_storage[i];
            ring.status_phys = ring.iq_phys + 0x1000ULL;
            ring.status_virt = &g_host_vtd_qi_status[i];
#endif
        }
    }

    // Snapshot every unit BEFORE the first register write so a failure on unit
    // i can restore units 0..i (including i itself) to their pre-call state.
    VtdIrUnitSnapshot snaps[kMaxIommus]{};
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        snaps[i].gsts = ReadReg32(g_iommus[i].register_mmio, vtd::kRegGsts);
        snaps[i].irta = ReadReg64(g_iommus[i].register_mmio, kVtdRegIrta);
    }

    bool all_cfi_acked = true;
    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        VtdQiRingState& ring = g_vtd_qi_rings[i];
        VtdIntrRemapHwConfig hw_cfg{};
        hw_cfg.irt_phys = g_live_vtd_ir_table.TablePhys();
        hw_cfg.irt_entries = g_live_vtd_ir_table.Capacity();
        hw_cfg.enable_x2apic_eime = g_live_vtd_ir_table.IsX2Apic();
        hw_cfg.allow_compat_format = true;
        hw_cfg.iq_phys = ring.iq_phys;
        hw_cfg.iq_virt = ring.iq_virt;
        hw_cfg.qi_status_phys = ring.status_phys;
        hw_cfg.qi_status_virt = ring.status_virt;

        ::duetos::core::Result<void> prog_r{};
        {
            VtdUnitLockGuard guard(g_vtd_unit_locks[i]);
            prog_r = VtdProgramIntrRemapOnMmio(g_iommus[i], hw_cfg, wait_hw_ready);
            if (prog_r.has_value())
                ring.live = true; // QI now runs on our ring: invalidations must be queued.
        }
        if (!prog_r.has_value())
        {
#if !defined(DUETOS_HOST_TEST)
            // Capture the failing unit's status before rollback rewrites it.
            const u32 gsts = ReadReg32(g_iommus[i].register_mmio, vtd::kRegGsts);
            const u32 fsts = ReadReg32(g_iommus[i].register_mmio, vtd::kRegFsts);
#endif
            // All-or-nothing: roll back the failing unit AND every earlier one.
            for (u32 u = 0u; u <= i; ++u)
            {
                VtdUnitLockGuard guard(g_vtd_unit_locks[u]);
                RollbackIntrRemapUnitLocked(u, snaps[u], wait_hw_ready);
            }
            __atomic_store_n(&g_vtd_ir_active, false, __ATOMIC_RELEASE);
#if !defined(DUETOS_HOST_TEST)
            arch::SerialWrite("[vtd] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] intremap FAILED gsts=");
            SerialWriteHex64(gsts);
            arch::SerialWrite(" fsts=");
            SerialWriteHex64(fsts);
            arch::SerialWrite(" (units 0..");
            SerialWriteDec(i);
            arch::SerialWrite(" rolled back)\n");
#endif
            return prog_r;
        }
        if ((ReadReg32(g_iommus[i].register_mmio, vtd::kRegGsts) & vtd::kGstsCfis) == 0u)
            all_cfi_acked = false;
    }

    __atomic_store_n(&g_vtd_ir_active, true, __ATOMIC_RELEASE);
#if !defined(DUETOS_HOST_TEST)
    IommuAttachVtdIntrRemapTable(&g_live_vtd_ir_table);
    arch::SerialWrite("[vtd] intremap enabled irta=");
    SerialWriteHex64(g_live_vtd_ir_table.IrtaReg());
    arch::SerialWrite(" entries=");
    SerialWriteDec(g_live_vtd_ir_table.Capacity());
    arch::SerialWrite(" units=");
    SerialWriteDec(g_iommu_count);
    arch::SerialWrite(" cfi=");
    arch::SerialWrite(all_cfi_acked ? "acked\n" : "unacked\n");
    InstallVtdIoapicRemap();
#else
    (void)all_cfi_acked;
#endif
    return {};
}

bool VtdIntrRemapActive()
{
    return __atomic_load_n(&g_vtd_ir_active, __ATOMIC_ACQUIRE);
}

VtdIntrRemapTable* VtdLiveIntrRemapTable()
{
    return (__atomic_load_n(&g_vtd_ir_active, __ATOMIC_ACQUIRE) && g_live_vtd_ir_table.Initialized())
               ? &g_live_vtd_ir_table
               : nullptr;
}

u32 VtdEncodeRemappableMsiAddress(u16 handle, bool shv)
{
    const u32 lo15 = static_cast<u32>(handle) & kVtdMsiRemapHandleLoMask;
    const u32 hi1 = (static_cast<u32>(handle) >> 15u) & 1u;
    u32 addr = kVtdMsiRemapBase | (lo15 << kVtdMsiRemapHandleLoShift) | kVtdMsiRemapFormatBit;
    if (shv)
        addr |= kVtdMsiRemapShvBit;
    if (hi1 != 0u)
        addr |= kVtdMsiRemapHandleHiBit;
    return addr;
}

u32 VtdEncodeRemappableMsiData(u16 subhandle)
{
    return static_cast<u32>(subhandle);
}

bool VtdDecodeRemappableMsiAddress(u32 addr_lo, u16* out_handle, bool* out_shv)
{
    if ((addr_lo & kVtdMsiRemapBaseMask) != kVtdMsiRemapBase)
        return false;
    if ((addr_lo & kVtdMsiRemapFormatBit) == 0u)
        return false;
    if ((addr_lo & 0x3u) != 0u)
        return false;

    const u32 lo15 = (addr_lo >> kVtdMsiRemapHandleLoShift) & kVtdMsiRemapHandleLoMask;
    const u32 hi1 = ((addr_lo & kVtdMsiRemapHandleHiBit) != 0u) ? 1u : 0u;
    if (out_handle != nullptr)
        *out_handle = static_cast<u16>(lo15 | (hi1 << 15u));
    if (out_shv != nullptr)
        *out_shv = (addr_lo & kVtdMsiRemapShvBit) != 0u;
    return true;
}

u64 VtdEncodeRemappableIoapicRte(u16 handle, u8 vector, bool level_trigger, bool active_low, bool masked)
{
    const u64 lo15 = static_cast<u64>(handle) & kVtdIoapicRteHandleLoMask;
    const u64 hi1 = (static_cast<u64>(handle) >> 15u) & 1ULL;
    u64 rte = static_cast<u64>(vector);
    if (hi1 != 0ULL)
        rte |= kVtdIoapicRteHandleHiBit;
    if (active_low)
        rte |= kVtdIoapicRtePolarityLow;
    if (level_trigger)
        rte |= kVtdIoapicRteTriggerLevel;
    if (masked)
        rte |= kVtdIoapicRteMasked;
    rte |= kVtdIoapicRteRemapFormat;
    rte |= (lo15 << kVtdIoapicRteHandleLoShift);
    return rte;
}

bool VtdDecodeRemappableIoapicRte(u64 rte, u16* out_handle, u8* out_vector, bool* out_level_trigger,
                                  bool* out_active_low, bool* out_masked)
{
    if ((rte & kVtdIoapicRteRemapFormat) == 0ULL)
        return false;

    const u64 lo15 = (rte >> kVtdIoapicRteHandleLoShift) & kVtdIoapicRteHandleLoMask;
    const u64 hi1 = ((rte & kVtdIoapicRteHandleHiBit) != 0ULL) ? 1ULL : 0ULL;
    if (out_handle != nullptr)
        *out_handle = static_cast<u16>(lo15 | (hi1 << 15u));
    if (out_vector != nullptr)
        *out_vector = static_cast<u8>(rte & 0xFFULL);
    if (out_level_trigger != nullptr)
        *out_level_trigger = (rte & kVtdIoapicRteTriggerLevel) != 0ULL;
    if (out_active_low != nullptr)
        *out_active_low = (rte & kVtdIoapicRtePolarityLow) != 0ULL;
    if (out_masked != nullptr)
        *out_masked = (rte & kVtdIoapicRteMasked) != 0ULL;
    return true;
}

bool VtdValidateIrteSourceId(const VtdIrteConfig& cfg, u16 requester_sid)
{
    switch (cfg.svt)
    {
    case VtdIrteSvt::None:
        return true;
    case VtdIrteSvt::ExactSid:
    {
        u16 mask = 0xFFFFu;
        switch (cfg.sq & 0x3u)
        {
        case kVtdSqVerifyAll16:
            mask = 0xFFFFu;
            break;
        case kVtdSqIgnoreBit2:
            mask = 0xFFFBu;
            break;
        case kVtdSqIgnoreBits2To1:
            mask = 0xFFF9u;
            break;
        case kVtdSqIgnoreBits2To0:
            mask = 0xFFF8u;
            break;
        default:
            return false;
        }
        return (requester_sid & mask) == (cfg.source_id & mask);
    }
    case VtdIrteSvt::BusRange:
    {
        const u8 start_bus = static_cast<u8>((cfg.source_id >> 8u) & 0xFFu);
        const u8 end_bus = static_cast<u8>(cfg.source_id & 0xFFu);
        const u8 req_bus = static_cast<u8>((requester_sid >> 8u) & 0xFFu);
        return start_bus <= end_bus && req_bus >= start_bus && req_bus <= end_bus;
    }
    }
    return false;
}

VtdQiDescriptor VtdMakeIecInvalidateDesc(bool global, u16 index, u8 index_mask)
{
    VtdQiDescriptor d{};
    if (global)
    {
        d.lo = kVtdQiTypeIecInvalidate;
    }
    else
    {
        d.lo = kVtdQiTypeIecInvalidate | kVtdQiIecGranIndex |
               ((static_cast<u64>(index_mask) & kVtdQiIecImMask) << kVtdQiIecImShift) |
               (static_cast<u64>(index) << kVtdQiIecIidxShift);
    }
    d.hi = 0ULL;
    return d;
}

VtdQiDescriptor VtdMakeQiWaitDesc(u64 status_addr_phys, u32 status_data, bool status_write, bool interrupt_flag,
                                  bool fence)
{
    VtdQiDescriptor d{};
    u64 lo = kVtdQiTypeWait;
    if (interrupt_flag)
        lo |= kVtdQiWaitIf;
    if (status_write)
        lo |= kVtdQiWaitSw;
    if (fence)
        lo |= kVtdQiWaitFn;
    lo |= (static_cast<u64>(status_data) << 32u);
    d.lo = lo;
    d.hi = status_write ? (status_addr_phys & ~0x3ULL) : 0ULL;
    return d;
}

VtdQiDescriptor VtdMakeContextCacheInvalidateDesc(VtdQiGranularity gran, u16 domain_id, u16 source_id, u8 function_mask)
{
    VtdQiDescriptor d{};
    u64 lo = kVtdQiTypeContextCache | ((static_cast<u64>(gran) & 0x3ULL) << kVtdQiGranShift);
    if (gran != VtdQiGranularity::Global)
        lo |= static_cast<u64>(domain_id) << kVtdQiDidShift;
    if (gran == VtdQiGranularity::DeviceOrPage)
        lo |= (static_cast<u64>(source_id) << 32u) | ((static_cast<u64>(function_mask) & 0x3ULL) << 48u);
    d.lo = lo;
    d.hi = 0ULL;
    return d;
}

VtdQiDescriptor VtdMakeIotlbInvalidateDesc(VtdQiGranularity gran, u16 domain_id, bool drain_reads, bool drain_writes,
                                           u64 iova, u8 addr_mask_order)
{
    VtdQiDescriptor d{};
    u64 lo = kVtdQiTypeIotlb | ((static_cast<u64>(gran) & 0x3ULL) << kVtdQiGranShift);
    if (drain_writes)
        lo |= kVtdQiIotlbDw;
    if (drain_reads)
        lo |= kVtdQiIotlbDr;
    if (gran != VtdQiGranularity::Global)
        lo |= static_cast<u64>(domain_id) << kVtdQiDidShift;
    d.lo = lo;
    d.hi = (gran == VtdQiGranularity::DeviceOrPage)
               ? ((iova & ~0xFFFULL) | (static_cast<u64>(addr_mask_order) & kVtdQiIotlbAmMask))
               : 0ULL;
    return d;
}

u32 VtdBuildContextChangeDescs(const VtdContextChange& change, bool caching_mode, bool drain_reads, bool drain_writes,
                               VtdQiDescriptor* out, u32 cap)
{
    if (out == nullptr || cap < 4u)
        return 0u;
    if (change.root_entry_changed || caching_mode)
    {
        out[0] = VtdMakeContextCacheInvalidateDesc(VtdQiGranularity::Global, 0u);
        out[1] = VtdMakeIotlbInvalidateDesc(VtdQiGranularity::Global, 0u, drain_reads, drain_writes);
        return 2u;
    }

    const bool did_changes = !change.old_present || change.old_domain_id != change.new_domain_id;
    u32 n = 0u;
    if (change.old_present)
    {
        out[n++] = VtdMakeContextCacheInvalidateDesc(VtdQiGranularity::DeviceOrPage, change.old_domain_id,
                                                     change.source_id, /*function_mask=*/0u);
    }
    if (did_changes)
        out[n++] = VtdMakeContextCacheInvalidateDesc(VtdQiGranularity::Domain, change.new_domain_id);
    if (change.old_present)
    {
        out[n++] =
            VtdMakeIotlbInvalidateDesc(VtdQiGranularity::Domain, change.old_domain_id, drain_reads, drain_writes);
    }
    if (did_changes)
    {
        out[n++] =
            VtdMakeIotlbInvalidateDesc(VtdQiGranularity::Domain, change.new_domain_id, drain_reads, drain_writes);
    }
    return n;
}

::duetos::core::Result<void> VtdIntrRemapTable::Init(VtdIrte* entries_virt, u64 table_phys, u32 num_entries,
                                                     bool x2apic_eime)
{
    if (entries_virt == nullptr || num_entries == 0u || num_entries > kVtdMaxManagedIrteEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto irta_r = VtdComputeIrtaReg(table_phys, num_entries, x2apic_eime);
    if (!irta_r.has_value())
        return ::duetos::core::Err{irta_r.error()};

    for (u32 i = 0u; i < num_entries; ++i)
        entries_virt[i] = VtdIrte{};
    for (u32 w = 0u; w < kBitmapWords; ++w)
        alloc_bitmap_[w] = 0ULL;

    entries_ = entries_virt;
    table_phys_ = table_phys;
    irta_reg_ = irta_r.value();
    capacity_ = num_entries;
    allocated_count_ = 0u;
    x2apic_eime_ = x2apic_eime;
    initialized_ = true;
    return {};
}

void VtdIntrRemapTable::Reset()
{
    if (entries_ != nullptr)
    {
        for (u32 i = 0u; i < capacity_; ++i)
            entries_[i] = VtdIrte{};
    }
    for (u32 w = 0u; w < kBitmapWords; ++w)
        alloc_bitmap_[w] = 0ULL;
    entries_ = nullptr;
    table_phys_ = 0ULL;
    irta_reg_ = 0ULL;
    capacity_ = 0u;
    allocated_count_ = 0u;
    x2apic_eime_ = false;
    initialized_ = false;
}

bool VtdIntrRemapTable::IsAllocated(u16 handle) const
{
    if (!initialized_ || static_cast<u32>(handle) >= capacity_)
        return false;
    const u32 word = static_cast<u32>(handle) / 64u;
    const u32 bit = static_cast<u32>(handle) % 64u;
    return (alloc_bitmap_[word] & (1ULL << bit)) != 0ULL;
}

::duetos::core::Result<u16> VtdIntrRemapTable::AllocSlot()
{
    return AllocContiguous(1u);
}

::duetos::core::Result<u16> VtdIntrRemapTable::AllocContiguous(u32 count)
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
                entries_[idx] = VtdIrte{};
            }
            allocated_count_ += count;
            return static_cast<u16>(base);
        }
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
}

::duetos::core::Result<void> VtdIntrRemapTable::ProgramSlot(u16 handle, const VtdIrteConfig& cfg)
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (static_cast<u32>(handle) >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!IsAllocated(handle))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    if (!x2apic_eime_ && cfg.dest_apic_id > 0xFFu)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    VtdIrteConfig effective = cfg;
    effective.x2apic = x2apic_eime_;
    entries_[handle] = EncodeVtdIrte(effective);
    return {};
}

::duetos::core::Result<u16> VtdIntrRemapTable::AllocAndProgram(const VtdIrteConfig& cfg)
{
    auto slot_r = AllocSlot();
    if (!slot_r.has_value())
        return slot_r;
    const u16 handle = slot_r.value();
    auto prog_r = ProgramSlot(handle, cfg);
    if (!prog_r.has_value())
    {
        (void)FreeSlot(handle);
        return ::duetos::core::Err{prog_r.error()};
    }
    return handle;
}

::duetos::core::Result<void> VtdIntrRemapTable::FreeSlot(u16 handle)
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (static_cast<u32>(handle) >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!IsAllocated(handle))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};

    entries_[handle] = VtdIrte{};
    const u32 word = static_cast<u32>(handle) / 64u;
    const u32 bit = static_cast<u32>(handle) % 64u;
    alloc_bitmap_[word] &= ~(1ULL << bit);
    if (allocated_count_ > 0u)
        --allocated_count_;
    return {};
}

::duetos::core::Result<VtdIrteConfig> VtdIntrRemapTable::ReadSlot(u16 handle) const
{
    if (!initialized_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    if (static_cast<u32>(handle) >= capacity_)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!IsAllocated(handle))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotFound};
    return DecodeVtdIrte(entries_[handle], x2apic_eime_);
}

VtdQiDescriptor VtdIntrRemapTable::MakeSlotInvalidateDesc(u16 handle, u8 index_mask) const
{
    return VtdMakeIecInvalidateDesc(/*global=*/false, handle, index_mask);
}

VtdQiDescriptor VtdIntrRemapTable::MakeGlobalInvalidateDesc() const
{
    return VtdMakeIecInvalidateDesc(/*global=*/true, 0u, 0u);
}

void VtdArmFaultIrqOnMmio(const VtdIommuInfo& info, u32 bsp_apic_id, u8 vector)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return;

    // Hold g_fectl_lock for the entire arm sequence so a concurrent
    // VtdFaultPoll -> RearmFaultIrq cannot unmask FECTL.IM between step 1
    // and step 4 while FEADDR/FEUADDR/FEDATA are being programmed or stale
    // faults are being drained (FL-l18-vtd-arm-fectl-window).
    // Lock order: g_fectl_lock -> g_vtd_unit_locks[unit].
    FectlLockGuard fectl_guard(g_fectl_lock);
    const u32 unit = FindUnitIndex(info);

    // 1. Mask fault interrupts while reprogramming MSI address/data.
    WriteReg32(mmio, kRegFectl, kFectlIm);

    // 2. Program MSI destination (BSP LAPIC) and IDT vector.
    WriteReg32(mmio, kRegFeaddr, MakeFeaddr(bsp_apic_id));
    WriteReg32(mmio, kRegFeuaddr, MakeFeuaddr(bsp_apic_id));
    WriteReg32(mmio, kRegFedata, MakeFedata(vector));

    // 3. Clear any pre-existing fault records and sticky FSTS status bits
    //    so unmasking FECTL.IM does not fire a stale interrupt. Queue-error
    //    bits go through the unit-locked QI path (recovered on our live
    //    ring, RW1C'd only while QI is off); a window that is not a
    //    registered unit (self-test) owns no ring, so the same rule applies
    //    without a lock. Not called from IRQ context: blocking lock is fine.
    (void)VtdDrainFaultsOnMmio(info, nullptr, nullptr, /*log_serial=*/false);
    if (unit < kMaxIommus)
    {
        VtdUnitLockGuard guard(g_vtd_unit_locks[unit]);
        ServiceQueueErrorsLocked(unit);
    }
    else if ((ReadReg32(mmio, kRegGsts) & kGstsQies) == 0u)
    {
        const u32 qerr = ReadReg32(mmio, kRegFsts) & kFstsQueueErrMask;
        if (qerr != 0u)
            WriteReg32(mmio, kRegFsts, qerr);
    }

    // 4. Unmask primary fault event interrupt (IM bit 31 = 0). A rate-limit
    //    mask taken before this re-arm is void: the unit starts a new window.
    if (unit < kMaxIommus)
    {
        g_fault_irq_unmask[unit] = false;
        __atomic_store_n(&g_fault_irq_masked[unit], false, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fault_irq_window[unit], 0u, __ATOMIC_RELEASE);
    }
    WriteReg32(mmio, kRegFectl, 0u);
}

u32 VtdDrainFaultsOnMmio(const VtdIommuInfo& info, VtdFaultRecord* last_out, bool* overflow_out, bool log_serial)
{
    using namespace vtd;
    void* mmio = info.register_mmio;
    if (mmio == nullptr)
        return 0;

    const u32 fsts = ReadReg32(mmio, kRegFsts);
    const bool has_overflow = (fsts & kFstsPfo) != 0u;
    if (overflow_out != nullptr)
    {
        *overflow_out = has_overflow;
    }
    if ((fsts & (kFstsPpf | kFstsFaultClearMask)) == 0u)
    {
        return 0;
    }

    u32 drained = 0;
    for (u32 i = 0; i < info.num_fault_records; ++i)
    {
        const u32 off = info.fault_record_offset + i * 16u;
        if (off + 16u > kVtdRegisterWindowBytes)
        {
            break;
        }
        const u64 low = ReadReg64(mmio, off);
        const u64 high = ReadReg64(mmio, off + 8u);
        const VtdFaultRecord rec = VtdDecodeFault(low, high);
        if (!rec.valid)
            continue;

        // RW1C the F bit (bit 63 of high word) to release the hardware slot.
        WriteReg64(mmio, off + 8u, kFrcdFaultBit);
        ++drained;
        if (const VtdFaultSink sink = __atomic_load_n(&g_vtd_fault_sink, __ATOMIC_ACQUIRE); sink != nullptr)
            sink(rec.sid, rec.addr, rec.reason, rec.write);
        if (last_out != nullptr)
        {
            *last_out = rec;
        }
#if !defined(DUETOS_HOST_TEST)
        if (log_serial)
        {
            arch::SerialWrite("[vtd] DMA FAULT reason=");
            SerialWriteHex64(rec.reason);
            arch::SerialWrite(" sid=");
            SerialWriteHex64(rec.sid);
            arch::SerialWrite(" addr=");
            SerialWriteHex64(rec.addr);
            arch::SerialWrite("\n");
        }
#else
        (void)log_serial;
#endif
    }

    // RW1C sticky overflow status bits. IQE/ICE/ITE are deliberately NOT
    // touched here: this runs lock-free (fault IRQ) and clearing IQE without
    // first neutralising the descriptor at IQH would race the QI path under
    // g_vtd_unit_locks (see ServiceQueueErrorsLocked / QiCheckErrorsLocked).
    const u32 clear_bits = fsts & kFstsFaultClearMask;
    if (clear_bits != 0u)
    {
        WriteReg32(mmio, kRegFsts, clear_bits);
    }
    return drained;
}

void VtdInstallFaultIrqHandler(u8 vector)
{
    g_fault_irq_vector = vector;
#if !defined(DUETOS_HOST_TEST)
    arch::IrqInstall(vector, &VtdHandleFaultIrq);
#endif
    g_fault_irq_installed = true;
}

void VtdHandleFaultIrq()
{
    AtomicAddU64(&g_fault_irq_count, 1);
    if (!VtdAvailable())
        return;

    for (u32 i = 0; i < g_iommu_count; ++i)
    {
        VtdFaultRecord last{};
        bool overflow = false;
        const bool may_log = AtomicLoadU64(&g_fault_irq_serial_logs) < kMaxIrqSerialFaultLogs;
        // A rate-limited unit waits for the next VtdFaultPoll (no drain).
        const bool masked = __atomic_load_n(&g_fault_irq_masked[i], __ATOMIC_ACQUIRE);
        const u32 drained = masked ? 0u : VtdDrainFaultsOnMmio(g_iommus[i], &last, &overflow, /*log_serial=*/may_log);
        TryServiceQueueErrors(i);
        if (drained > 0 && __atomic_add_fetch(&g_fault_irq_window[i], 1u, __ATOMIC_ACQ_REL) > kVtdFaultIrqBurstPerPoll)
            ThrottleFaultIrq(i);
        if (drained > 0)
        {
            AtomicAddU64(&g_faults_drained_total, drained);
            if (may_log)
            {
                AtomicAddU64(&g_fault_irq_serial_logs, drained);
            }
            StoreLastFaultRecord(last);
        }
        if (overflow)
        {
            AtomicAddU64(&g_fault_overflows_total, 1);
        }
    }
}

VtdFaultStats VtdFaultStatsSnapshot()
{
    VtdFaultStats s{};
    s.irq_count = AtomicLoadU64(&g_fault_irq_count);
    s.faults_drained = AtomicLoadU64(&g_faults_drained_total);
    s.overflows = AtomicLoadU64(&g_fault_overflows_total);
    s.last_fault = LoadLastFaultRecord();
    s.vector = g_fault_irq_vector;
    s.irq_armed = g_fault_irq_armed;
    return s;
}

::duetos::core::Result<void> VtdProgramAndEnable()
{
#if !defined(DUETOS_HOST_TEST)
    if (!VtdAvailable())
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    auto paging = vtd_paging::VtdPagingGet();
    if (!paging.has_value())
        return ::duetos::core::Err{paging.error()};
    const u64 root_phys = paging.value().root_table_phys;

    // Install IDT vector handler before unmasking FECTL.IM on any IOMMU.
    if (!g_fault_irq_installed)
    {
        VtdInstallFaultIrqHandler(g_fault_irq_vector);
    }
    const u32 bsp_apic_id = arch::LapicCurrentId();

    for (u32 i = 0; i < g_iommu_count; ++i)
    {
        bool disabled_preenabled = false;
        auto r = VtdProgramOneMmio(g_iommus[i], root_phys, bsp_apic_id, g_fault_irq_vector, /*wait_hw_ready=*/true,
                                   &disabled_preenabled);
        if (!r.has_value())
        {
            arch::SerialWrite("[vtd] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] program FAILED — leaving translation off\n");
            for (u32 j = 0u; j < i; ++j)
                (void)VtdDisableTranslationOnMmio(g_iommus[j], /*wait_hw_ready=*/true);
            return r;
        }
        if (disabled_preenabled)
        {
            arch::SerialWrite("[vtd] iommu[base=");
            SerialWriteHex64(g_iommus[i].register_base_phys);
            arch::SerialWrite("] disabled BIOS pre-enabled translation before re-init\n");
        }
        arch::SerialWrite("[vtd] iommu[base=");
        SerialWriteHex64(g_iommus[i].register_base_phys);
        arch::SerialWrite("] translation ENABLED (root=");
        SerialWriteHex64(root_phys);
        arch::SerialWrite(" fault_vec=");
        SerialWriteHex64(g_fault_irq_vector);
        arch::SerialWrite(")\n");
    }
    g_fault_irq_armed = true;
    return {};
#else
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
#endif
}

VtdFaultRecord VtdDecodeFault(u64 low, u64 high)
{
    VtdFaultRecord r{};
    r.valid = ((high >> 63) & 1ULL) != 0; // F bit
    r.reason = static_cast<u8>((high >> 32) & 0xFFULL);
    r.sid = static_cast<u16>(high & 0xFFFFULL);
    r.addr = low & ~0xFFFULL; // page-aligned faulting address
    // T (FRCD bit 126 = high bit 62): 0 = write request, 1 = read request.
    r.write = ((high >> 62) & 1ULL) == 0;
    return r;
}

void VtdSetFaultSink(VtdFaultSink sink)
{
    __atomic_store_n(&g_vtd_fault_sink, sink, __ATOMIC_RELEASE);
}

void VtdFaultPoll()
{
    if (!VtdAvailable())
        return;
    for (u32 i = 0; i < g_iommu_count; ++i)
    {
        // Unmask before the drain: a fault recorded in between is either
        // drained right here or raises the interrupt again.
        RearmFaultIrq(i);
        LogAndClearFaults(g_iommus[i], /*report_clean=*/false);
    }
#if !defined(DUETOS_HOST_TEST)
    const u64 throttles = __atomic_load_n(&g_fault_irq_throttle_count, __ATOMIC_RELAXED);
    if (throttles != g_fault_irq_throttle_reported && g_fault_irq_throttle_lines < kFaultIrqThrottleLogBurst)
    {
        g_fault_irq_throttle_reported = throttles;
        ++g_fault_irq_throttle_lines;
        arch::SerialLineGuard line;
        arch::SerialWrite("[vtd] fault irq storm: interrupt masked until this poll, re-armed (throttles=");
        SerialWriteDec(static_cast<u32>(throttles));
        arch::SerialWrite(")\n");
    }
#endif
}

u64 VtdFaultIrqThrottleCount()
{
    return __atomic_load_n(&g_fault_irq_throttle_count, __ATOMIC_RELAXED);
}

void VtdFaultSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    using ::duetos::core::PanicWithValue;
    const u64 high = (1ULL << 63) | (0x05ULL << 32) | 0x0010ULL;
    const u64 low = 0x0000000012345678ULL;
    const VtdFaultRecord r = VtdDecodeFault(low, high);
    if (!r.valid)
        PanicWithValue("drivers/iommu", "fault F-bit not decoded", 0);
    if (r.reason != 0x05)
        PanicWithValue("drivers/iommu", "fault reason decode wrong", r.reason);
    if (r.sid != 0x0010)
        PanicWithValue("drivers/iommu", "fault SID decode wrong", r.sid);
    if (r.addr != 0x0000000012345000ULL)
        PanicWithValue("drivers/iommu", "fault addr decode wrong", r.addr);
    if (VtdDecodeFault(low, 0x05ULL << 32).valid)
        PanicWithValue("drivers/iommu", "F=0 decoded as valid", 1);
    arch::SerialWrite("[vtd-fault-selftest] PASS (FRCD reason/SID/addr decode)\n");
#endif
}

void VtdFaultIrqSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    using ::duetos::core::PanicWithValue;
    using namespace vtd;

    alignas(8) static u8 fake_window[kVtdRegisterWindowBytes];
    for (u32 i = 0; i < sizeof(fake_window); ++i)
        fake_window[i] = 0;

    VtdIommuInfo info{};
    info.register_mmio = fake_window;
    info.fault_record_offset = 0x400;
    info.num_fault_records = 4;

    WriteReg32(fake_window, kRegFectl, kFectlIm);
    WriteReg32(fake_window, kRegFsts, kFstsPfo | kFstsPpf);
    WriteReg64(fake_window, 0x400, 0x00000000DEAD0000ULL);
    WriteReg64(fake_window, 0x408, kFrcdFaultBit | (0x06ULL << 32) | 0x0028ULL);

    VtdArmFaultIrqOnMmio(info, 0x03u, kVtdFaultIrqVector);

    if (ReadReg32(fake_window, kRegFeaddr) != MakeFeaddr(0x03u))
        PanicWithValue("drivers/iommu", "FEADDR mismatch", ReadReg32(fake_window, kRegFeaddr));
    if (ReadReg32(fake_window, kRegFeuaddr) != 0u)
        PanicWithValue("drivers/iommu", "FEUADDR mismatch", ReadReg32(fake_window, kRegFeuaddr));
    if (ReadReg32(fake_window, kRegFedata) != MakeFedata(kVtdFaultIrqVector))
        PanicWithValue("drivers/iommu", "FEDATA mismatch", ReadReg32(fake_window, kRegFedata));
    if ((ReadReg32(fake_window, kRegFectl) & kFectlIm) != 0u)
        PanicWithValue("drivers/iommu", "FECTL.IM still masked after arm", ReadReg32(fake_window, kRegFectl));
    if (ReadReg64(fake_window, 0x408) != kFrcdFaultBit)
        PanicWithValue("drivers/iommu", "pre-arm FRCD RW1C clear missing", ReadReg64(fake_window, 0x408));
    if (ReadReg32(fake_window, kRegFsts) != kFstsPfo)
        PanicWithValue("drivers/iommu", "pre-arm FSTS RW1C clear mismatch", ReadReg32(fake_window, kRegFsts));

    WriteReg32(fake_window, kRegFsts, kFstsPpf | kFstsPfo);
    WriteReg64(fake_window, 0x400, 0x00000000BEEF1234ULL);
    WriteReg64(fake_window, 0x408, kFrcdFaultBit | (0x07ULL << 32) | 0x0108ULL);
    WriteReg64(fake_window, 0x418, 0ULL);
    WriteReg64(fake_window, 0x428, 0ULL);
    WriteReg64(fake_window, 0x438, 0ULL);

    VtdFaultRecord last{};
    bool overflow = false;
    const u32 drained = VtdDrainFaultsOnMmio(info, &last, &overflow, /*log_serial=*/false);
    if (drained != 1u || !overflow || !last.valid || last.reason != 0x07u || last.sid != 0x0108u ||
        last.addr != 0x00000000BEEF1000ULL)
    {
        PanicWithValue("drivers/iommu", "fault-IRQ drain decode mismatch", drained);
    }
    if (ReadReg64(fake_window, 0x408) != kFrcdFaultBit)
        PanicWithValue("drivers/iommu", "fault-IRQ FRCD RW1C clear missing", ReadReg64(fake_window, 0x408));

    const u64 saved_irqs = AtomicLoadU64(&g_fault_irq_count);
    const u64 saved_drained = AtomicLoadU64(&g_faults_drained_total);
    const u64 saved_ovf = AtomicLoadU64(&g_fault_overflows_total);
    const VtdFaultRecord saved_last = LoadLastFaultRecord();
    const bool saved_init = g_initialized;
    const u32 saved_count = g_iommu_count;
    const VtdIommuInfo saved_iommu0 = g_iommus[0];

    g_initialized = true;
    g_iommu_count = 1;
    g_iommus[0] = info;
    WriteReg32(fake_window, kRegFsts, kFstsPpf);
    WriteReg64(fake_window, 0x400, 0x00000000CAFE5000ULL);
    WriteReg64(fake_window, 0x408, kFrcdFaultBit | (0x09ULL << 32) | 0x0030ULL);
    VtdHandleFaultIrq();
    const VtdFaultStats after = VtdFaultStatsSnapshot();

    g_iommus[0] = saved_iommu0;
    g_iommu_count = saved_count;
    g_initialized = saved_init;
    StoreLastFaultRecord(saved_last);
    AtomicStoreU64(&g_fault_irq_count, saved_irqs);
    AtomicStoreU64(&g_faults_drained_total, saved_drained);
    AtomicStoreU64(&g_fault_overflows_total, saved_ovf);

    if (after.irq_count != saved_irqs + 1u || after.faults_drained != saved_drained + 1u ||
        after.last_fault.reason != 0x09u || after.last_fault.sid != 0x0030u ||
        after.last_fault.addr != 0x00000000CAFE5000ULL)
    {
        PanicWithValue("drivers/iommu", "VtdHandleFaultIrq counter/snapshot mismatch", after.irq_count);
    }

    arch::SerialWrite("[vtd-fault-irq-selftest] PASS (FEADDR/FEDATA/FECTL unmask + IRQ drain)\n");
#endif
}

#if defined(DUETOS_HOST_TEST)
void VtdResetForHostTest()
{
    for (u32 i = 0; i < kMaxIommus; ++i)
        g_iommus[i] = {};
    g_iommu_count = 0;
    g_initialized = false;
    std::atomic_ref<u64>(g_fault_irq_count).store(0ULL, std::memory_order_relaxed);
    std::atomic_ref<u64>(g_faults_drained_total).store(0ULL, std::memory_order_relaxed);
    std::atomic_ref<u64>(g_fault_overflows_total).store(0ULL, std::memory_order_relaxed);
    std::atomic_ref<u64>(g_fault_irq_serial_logs).store(0ULL, std::memory_order_relaxed);
    {
        FectlLockGuard guard(g_fectl_lock);
        for (u32 i = 0u; i < kMaxIommus; ++i)
        {
            __atomic_store_n(&g_fault_irq_window[i], 0u, __ATOMIC_SEQ_CST);
            __atomic_store_n(&g_fault_irq_masked[i], false, __ATOMIC_SEQ_CST);
            g_fault_irq_unmask[i] = false;
        }
    }
    __atomic_store_n(&g_fault_irq_throttle_count, 0ULL, __ATOMIC_SEQ_CST);
    StoreLastFaultRecord(VtdFaultRecord{});
    g_fault_irq_vector = kVtdFaultIrqVector;
    g_fault_irq_installed = false;
    g_fault_irq_armed = false;
    g_live_vtd_ir_table.Reset();
    for (u32 i = 0u; i < kMaxIommus; ++i)
    {
        g_vtd_qi_rings[i] = VtdQiRingState{};
        g_host_vtd_qi_status[i] = 0u;
        for (u32 j = 0u; j < kVtdQiRingEntries; ++j)
            g_host_vtd_qi_storage[i][j] = VtdQiDescriptor{};
    }
    for (u32 i = 0u; i < kVtdDefaultIrteEntries; ++i)
        g_host_vtd_irt_storage[i] = VtdIrte{};
    __atomic_store_n(&g_vtd_ir_active, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vtd_ir_enable_busy, false, __ATOMIC_RELEASE);
    __atomic_store_n(&g_skipped_units, 0u, __ATOMIC_RELEASE);
    g_host_mmio_write_hook = nullptr;
}

void VtdSetSkippedUnitCountForHostTest(u32 count)
{
    __atomic_store_n(&g_skipped_units, count, __ATOMIC_RELEASE);
}

bool VtdRegisterFakeIommuForHostTest(const VtdIommuInfo& info)
{
    if (g_iommu_count >= kMaxIommus)
        return false;
    g_initialized = true;
    g_iommus[g_iommu_count++] = info;
    return true;
}

void VtdSetHostMmioWriteHookForHostTest(VtdHostMmioWriteHook hook)
{
    g_host_mmio_write_hook = hook;
}

VtdQiDescriptor* VtdHostQiRingForHostTest(u32 unit)
{
    return unit < kMaxIommus ? g_host_vtd_qi_storage[unit] : nullptr;
}

volatile u32* VtdHostQiStatusForHostTest(u32 unit)
{
    return unit < kMaxIommus ? &g_host_vtd_qi_status[unit] : nullptr;
}

bool VtdHostQiLiveForHostTest(u32 unit)
{
    if (unit >= kMaxIommus)
        return false;
    VtdUnitLockGuard guard(g_vtd_unit_locks[unit]);
    return g_vtd_qi_rings[unit].live;
}

void VtdHostLockUnitForHostTest(u32 unit)
{
    if (unit < kMaxIommus)
        g_vtd_unit_locks[unit].lock();
}

void VtdHostUnlockUnitForHostTest(u32 unit)
{
    if (unit < kMaxIommus)
        g_vtd_unit_locks[unit].unlock();
}
#endif

} // namespace duetos::drivers::iommu
