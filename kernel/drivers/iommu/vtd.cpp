#include "drivers/iommu/vtd.h"

#include "drivers/iommu/vtd_regs.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/vtd_paging.h"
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

constinit VtdIommuInfo g_iommus[kMaxIommus]{};
constinit u32 g_iommu_count = 0;
constinit bool g_initialized = false;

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
    auto* a = reinterpret_cast<std::atomic<u64>*>(ptr);
    return a->fetch_add(delta, std::memory_order_relaxed) + delta;
#else
    return __atomic_add_fetch(ptr, delta, __ATOMIC_RELAXED);
#endif
}

inline u64 AtomicLoadU64(const u64* ptr)
{
#if defined(DUETOS_HOST_TEST)
    const auto* a = reinterpret_cast<const std::atomic<u64>*>(ptr);
    return a->load(std::memory_order_relaxed);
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

#if !defined(DUETOS_HOST_TEST)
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
#endif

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
#endif

#if !defined(DUETOS_HOST_TEST)
// Decode the Version / CAP / ECAP registers into the typed
// VtdIommuInfo. Pure; no side effects beyond writing `*info`.
// Exposed as a free function so the self-test can hit it with a
// synthesised register window without going through MapMmio.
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
    info->num_fault_records = static_cast<u8>((cap & kCapNfrMask) >> kCapNfrShift) + 1;
    info->fault_record_offset = static_cast<u32>(((cap & kCapFroMask) >> kCapFroShift) * 16);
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
    info->iotlb_register_offset = static_cast<u32>(((ecap & kEcapIroMask) >> kEcapIroShift) * 16);
}
#endif

#if !defined(DUETOS_HOST_TEST)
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
    SerialWriteDec(info.max_gaw_minus_1 + 1);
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

void VtdSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    // Build a synthetic 4 KiB register window in stack memory, fill
    // the registers we decode with deterministic non-trivial values,
    // run the decode, and assert every field round-trips.
    //
    // alignas(8) is required: ReadReg64 dereferences a u64* at
    // offset kRegCap = 0x008 and kRegEcap = 0x010.

    alignas(8) static u8 fake_window[kVtdRegisterWindowBytes];
    for (u32 i = 0; i < sizeof(fake_window); ++i)
        fake_window[i] = 0;

    // Version 1.0 — what every shipping VT-d implementation reports.
    *reinterpret_cast<volatile u32*>(fake_window + vtd::kRegVer) = (1u << 4) | 0u;

    // CAP — set fields with distinct, identifiable values so a wrong
    // shift produces a visibly wrong decode:
    //   ND=4 (32 domains), CM=1, SAGAW=0x6 (39+48-bit AGAW),
    //   MGAW=46 (47-bit physical), FRO=0x40 (=> offset 0x400),
    //   SLLPS_2M=1, SLLPS_1G=1, NFR=15 (=> 16 records).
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

    // SAGAW bit → AGAW value lookup. SAGAW=0x6 means bits 1+2 set:
    // 39-bit AGAW (bit 1) and 48-bit AGAW (bit 2).
    KASSERT(vtd::SagawBitToAgawBits(1) == 39, "drivers/iommu/vtd", "SAGAW bit 1 should map to AGAW 39");
    KASSERT(vtd::SagawBitToAgawBits(2) == 48, "drivers/iommu/vtd", "SAGAW bit 2 should map to AGAW 48");
    KASSERT(vtd::SagawBitToAgawBits(0) == 30, "drivers/iommu/vtd", "SAGAW bit 0 should map to AGAW 30");
    KASSERT(vtd::SagawBitToAgawBits(5) == 0, "drivers/iommu/vtd", "SAGAW bit 5 should be invalid");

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

namespace
{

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

#if !defined(DUETOS_HOST_TEST)
::duetos::core::Result<void> ProgramOneIommu(const VtdIommuInfo& info, u64 root_table_phys, u32 bsp_apic_id,
                                             u8 fault_vector)
{
    using namespace vtd;
    void* mmio = info.register_mmio;

    // If translation is already on we're idempotent: ensure fault IRQ is armed
    // and leave translation untouched.
    if ((ReadReg32(mmio, kRegGsts) & kGstsTes) != 0)
    {
        VtdArmFaultIrqOnMmio(info, bsp_apic_id, fault_vector);
        arch::SerialWrite("[vtd] iommu[base=");
        SerialWriteHex64(info.register_base_phys);
        arch::SerialWrite("] already enabled — fault IRQ armed\n");
        return {};
    }

    // 1. RTADDR write. Bit 11 = 0 selects legacy root format.
    WriteReg64(mmio, kRegRtaddr, root_table_phys);

    // 2. GCMD = (current sticky bits) | SRTP. RMW pattern: read
    //    GSTS, mask to sticky bits, OR in the one-shot command,
    //    write to GCMD. Poll GSTS.RTPS until it flips to 1.
    const u32 sticky_before = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;
    WriteReg32(mmio, kRegGcmd, sticky_before | kGcmdSrtp);
    if (!SpinUntilReg32(mmio, kRegGsts, kGstsRtps, kGstsRtps))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    // 3. Context-cache global invalidate. Required by spec between
    //    SRTP and TE because the IOMMU may have stale entries from
    //    a prior root table.
    const u64 ccmd_request = kCcmdIcc | kCcmdCirgGlobal;
    WriteReg64(mmio, kRegCcmd, ccmd_request);
    if (!SpinUntilReg64Clear(mmio, kRegCcmd, kCcmdIcc))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    // 4. IOTLB global invalidate. The IOTLB register pair lives at
    //    register-base + IRO (offset cached during decode). Write
    //    IOTLB_REG with IVT + global granularity; poll IVT to clear.
    const u32 iotlb_off = info.iotlb_register_offset + kRegIotlbOffset;
    const u64 iotlb_request = kIotlbIvt | kIotlbIirgGlobal;
    WriteReg64(mmio, iotlb_off, iotlb_request);
    if (!SpinUntilReg64Clear(mmio, iotlb_off, kIotlbIvt))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    // 5. Translation Enable. Preserves any other sticky bits the
    //    firmware may have already set (rare but possible).
    const u32 sticky_now = ReadReg32(mmio, kRegGsts) & kGcmdStickyMask;
    WriteReg32(mmio, kRegGcmd, sticky_now | kGcmdTe);
    if (!SpinUntilReg32(mmio, kRegGsts, kGstsTes, kGstsTes))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    // 6. Program FEADDR/FEUADDR/FEDATA, clear sticky FSTS/FRCD faults, and
    //    unmask FECTL.IM so future DMA faults raise the IDT fault vector.
    VtdArmFaultIrqOnMmio(info, bsp_apic_id, fault_vector);

    arch::SerialWrite("[vtd] iommu[base=");
    SerialWriteHex64(info.register_base_phys);
    arch::SerialWrite("] translation ENABLED (root=");
    SerialWriteHex64(root_table_phys);
    arch::SerialWrite(" fault_vec=");
    SerialWriteHex64(fault_vector);
    arch::SerialWrite(")\n");
    return {};
}
#endif

} // namespace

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

    // RW1C sticky overflow / error status bits (PPF clears in hardware once
    // all valid FRCD entries are acknowledged above).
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
        auto r = ProgramOneIommu(g_iommus[i], root_phys, bsp_apic_id, g_fault_irq_vector);
        if (!r.has_value())
        {
            arch::SerialWrite("[vtd] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] program FAILED — leaving translation off\n");
            return r;
        }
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
    // Synthetic FRCD: F=1, reason=0x05, SID=0x0010 (00:02.0), addr bits.
    const u64 high = (1ULL << 63) | (0x05ULL << 32) | 0x0010ULL;
    const u64 low = 0x0000000012345678ULL; // low 12 bits dropped from addr
    const VtdFaultRecord r = VtdDecodeFault(low, high);
    if (!r.valid)
        PanicWithValue("drivers/iommu", "fault F-bit not decoded", 0);
    if (r.reason != 0x05)
        PanicWithValue("drivers/iommu", "fault reason decode wrong", r.reason);
    if (r.sid != 0x0010)
        PanicWithValue("drivers/iommu", "fault SID decode wrong", r.sid);
    if (r.addr != 0x0000000012345000ULL)
        PanicWithValue("drivers/iommu", "fault addr decode wrong", r.addr);
    // F=0 ⇒ not a valid record regardless of the other fields.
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

    // Seed masked FECTL + sticky overflow/fault before arming.
    WriteReg32(fake_window, kRegFectl, kFectlIm);
    WriteReg32(fake_window, kRegFsts, kFstsPfo | kFstsPpf);
    WriteReg64(fake_window, 0x400, 0x00000000DEAD0000ULL);
    WriteReg64(fake_window, 0x408, kFrcdFaultBit | (0x06ULL << 32) | 0x0028ULL);

    // Arm fault IRQ for BSP APIC ID 0x03 on kVtdFaultIrqVector (0x58).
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

    // Inject a runtime fault and drain via VtdDrainFaultsOnMmio (same path as VtdHandleFaultIrq).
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

    // Verify VtdHandleFaultIrq updates counters safely even with saved/restored live state.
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
    g_fault_irq_count = 0;
    g_faults_drained_total = 0;
    g_fault_overflows_total = 0;
    g_fault_irq_serial_logs = 0;
    StoreLastFaultRecord(VtdFaultRecord{});
    g_fault_irq_vector = kVtdFaultIrqVector;
    g_fault_irq_installed = false;
    g_fault_irq_armed = false;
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
