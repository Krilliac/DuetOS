#include "drivers/iommu/vtd.h"

#include "drivers/iommu/vtd_regs.h"
#if !defined(DUETOS_HOST_TEST)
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
#include <atomic>
#include <mutex>
#endif

namespace duetos::drivers::iommu
{

namespace
{

constexpr u32 kMaxIommus = 16;                  // matches dmar_rust's DMAR_MAX_DRHDS
constexpr u32 kVtdRegisterWindowBytes = 0x1000; // 4 KiB MMIO window per Intel VT-d spec
constexpr u8 kVtdIotlbDomainOnlyOrder = 0xFFu;

constinit VtdIommuInfo g_iommus[kMaxIommus]{};
constinit u32 g_iommu_count = 0;
constinit bool g_initialized = false;

struct VtdQiRingState
{
    u64 iq_phys = 0;
    VtdQiDescriptor* iq_virt = nullptr;
    u64 status_phys = 0;
    volatile u32* status_virt = nullptr;
};

constinit VtdIntrRemapTable g_live_vtd_ir_table{};
constinit VtdQiRingState g_vtd_qi_rings[kMaxIommus]{};
constinit bool g_vtd_ir_active = false;

#if defined(DUETOS_HOST_TEST)
constexpr u64 kHostVtdIrtFakePhys = 0x0000000024000000ULL;
constexpr u64 kHostVtdQiBaseFakePhys = 0x0000000024100000ULL;
alignas(4096) VtdIrte g_host_vtd_irt_storage[kVtdDefaultIrteEntries]{};
alignas(4096) VtdQiDescriptor g_host_vtd_qi_storage[kMaxIommus][kVtdQiRingEntries]{};
alignas(64) u32 g_host_vtd_qi_status[kMaxIommus]{};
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

// IRQ-safe snapshot synchronization for g_last_fault_record (zero logging while held).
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
}

inline void WriteReg64(void* base, u32 offset, u64 value)
{
    *reinterpret_cast<volatile u64*>(reinterpret_cast<u8*>(base) + offset) = value;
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
#endif

// Read FSTS + the fault-record buffer, log + clear any pending DMA
// fault. Translation already confined the bad DMA; this reports it.
void LogAndClearFaults(const VtdIommuInfo& info, bool report_clean)
{
    VtdFaultRecord last{};
    bool overflow = false;
    const u32 drained = VtdDrainFaultsOnMmio(info, &last, &overflow, /*log_serial=*/true);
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
    for (u32 i = 0; i < n && g_iommu_count < kMaxIommus; ++i)
    {
        const auto* drhd = DmarDrhd(i);
        if (drhd == nullptr || drhd->register_base == 0)
            continue;

        void* mmio = mm::MapMmio(drhd->register_base, kVtdRegisterWindowBytes);
        if (mmio == nullptr)
        {
            arch::SerialWrite("[vtd] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] map failed (base=");
            SerialWriteHex64(drhd->register_base);
            arch::SerialWrite(")\n");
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

    const u64 req = global ? (kCcmdIcc | kCcmdCirgGlobal)
                           : (kCcmdIcc | kVtdCcmdCirgDomain | (static_cast<u64>(domain_id) & kVtdCcmdDidMask));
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

void VtdFlushAllIommusDomain(u16 domain_id, bool inv_context, bool wait_hw_ready)
{
    if (!VtdAvailable())
        return;

    for (u32 i = 0u; i < g_iommu_count; ++i)
    {
        void* mmio = g_iommus[i].register_mmio;
        if (mmio == nullptr)
            continue;
        if ((ReadReg32(mmio, vtd::kRegGsts) & vtd::kGstsTes) == 0u)
            continue;
        if (inv_context)
        {
            (void)VtdInvalidateContextCacheOnMmio(g_iommus[i], domain_id, /*global=*/g_iommus[i].caching_mode,
                                                  wait_hw_ready);
        }
        (void)VtdInvalidateIotlbOnMmio(g_iommus[i], domain_id, 0ULL, kVtdIotlbDomainOnlyOrder,
                                       /*global=*/g_iommus[i].caching_mode, wait_hw_ready);
    }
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

    // 3. Context-cache global invalidate.
    auto ctx_r = VtdInvalidateContextCacheOnMmio(info, 0u, /*global=*/true, wait_hw_ready);
    if (!ctx_r.has_value())
        return ctx_r;

    // 4. IOTLB global invalidate.
    auto iotlb_r = VtdInvalidateIotlbOnMmio(info, 0u, 0ULL, kVtdIotlbDomainOnlyOrder, /*global=*/true, wait_hw_ready);
    if (!iotlb_r.has_value())
        return iotlb_r;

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
        // BIOS pre-enabled QI on a foreign ring — disable QI before updating IQA_REG.
        const u32 sticky_dis_qi = ((gsts_qi & kGcmdStickyMask) | known_sticky) & ~kGcmdQie;
        WriteReg32(mmio, kRegGcmd, sticky_dis_qi);
        if (wait_hw_ready && !SpinUntilReg32(mmio, kRegGsts, kGstsQies, 0u))
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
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

::duetos::core::Result<void> VtdEnableIntrRemapAll(bool wait_hw_ready)
{
    if (!VtdAvailable())
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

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

        auto prog_r = VtdProgramIntrRemapOnMmio(g_iommus[i], hw_cfg, wait_hw_ready);
        if (!prog_r.has_value())
        {
            // Roll back any earlier units so multi-DRHD activation is all-or-nothing.
            for (u32 prev = 0u; prev < i; ++prev)
            {
                void* prev_mmio = g_iommus[prev].register_mmio;
                if (prev_mmio != nullptr)
                {
                    const u32 prev_sticky = ReadReg32(prev_mmio, vtd::kRegGsts) & vtd::kGcmdStickyMask;
                    WriteReg32(prev_mmio, vtd::kRegGcmd, prev_sticky & ~(vtd::kGcmdIre | vtd::kGcmdCfi));
                    if (wait_hw_ready)
                        (void)SpinUntilReg32(prev_mmio, vtd::kRegGsts, vtd::kGstsIres, 0u);
                }
            }
#if !defined(DUETOS_HOST_TEST)
            const u32 gsts = ReadReg32(g_iommus[i].register_mmio, vtd::kRegGsts);
            const u32 fsts = ReadReg32(g_iommus[i].register_mmio, vtd::kRegFsts);
            arch::SerialWrite("[vtd] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] intremap FAILED gsts=");
            SerialWriteHex64(gsts);
            arch::SerialWrite(" fsts=");
            SerialWriteHex64(fsts);
            arch::SerialWrite("\n");
#endif
            return prog_r;
        }
        if ((ReadReg32(g_iommus[i].register_mmio, vtd::kRegGsts) & vtd::kGstsCfis) == 0u)
            all_cfi_acked = false;
    }

    g_vtd_ir_active = true;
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
#else
    (void)all_cfi_acked;
#endif
    return {};
}

bool VtdIntrRemapActive()
{
    return g_vtd_ir_active;
}

VtdIntrRemapTable* VtdLiveIntrRemapTable()
{
    return (g_vtd_ir_active && g_live_vtd_ir_table.Initialized()) ? &g_live_vtd_ir_table : nullptr;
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

    // 1. Mask fault interrupts while reprogramming MSI address/data.
    WriteReg32(mmio, kRegFectl, kFectlIm);

    // 2. Program MSI destination (BSP LAPIC) and IDT vector.
    WriteReg32(mmio, kRegFeaddr, MakeFeaddr(bsp_apic_id));
    WriteReg32(mmio, kRegFeuaddr, MakeFeuaddr(bsp_apic_id));
    WriteReg32(mmio, kRegFedata, MakeFedata(vector));

    // 3. Clear any pre-existing fault records and sticky FSTS status bits
    //    so unmasking FECTL.IM does not fire a stale interrupt.
    (void)VtdDrainFaultsOnMmio(info, nullptr, nullptr, /*log_serial=*/false);

    // 4. Unmask primary fault event interrupt (IM bit 31 = 0).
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
    if ((fsts & (kFstsPpf | kFstsClearMask)) == 0u)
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

    // RW1C sticky overflow / error status bits.
    const u32 clear_bits = fsts & kFstsClearMask;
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
        const u32 drained = VtdDrainFaultsOnMmio(g_iommus[i], &last, &overflow, /*log_serial=*/may_log);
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
    return r;
}

void VtdFaultPoll()
{
    if (!VtdAvailable())
        return;
    for (u32 i = 0; i < g_iommu_count; ++i)
        LogAndClearFaults(g_iommus[i], /*report_clean=*/false);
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
    g_vtd_ir_active = false;
}

bool VtdRegisterFakeIommuForHostTest(const VtdIommuInfo& info)
{
    if (g_iommu_count >= kMaxIommus)
        return false;
    g_initialized = true;
    g_iommus[g_iommu_count++] = info;
    return true;
}
#endif

} // namespace duetos::drivers::iommu
