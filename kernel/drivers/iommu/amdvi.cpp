#include "drivers/iommu/amdvi.h"

#include "drivers/iommu/amdvi_regs.h"
#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/iommu/ivrs.h"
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

constexpr u32 kMaxAmdViIommus = 8u; // matches ivrs::kIvrsMaxIvhds
constexpr u64 kCompletionMagic = 0x5649434F4D504C31ULL;
#if !defined(DUETOS_HOST_TEST)
constexpr u32 kDevTableFullPages = 512u;    // 2 MiB = 65536 DTEs (full 16-bit PCI DeviceID space)
constexpr u32 kDevTableFallbackPages = 16u; // 64 KiB = 2048 DTEs (buses 0..7)
constexpr u32 kDteBytes = 32u;
constexpr u32 kPdptEntries = 512u;
#endif

constinit AmdViIommuInfo g_iommus[kMaxAmdViIommus]{};
constinit u32 g_iommu_count = 0u;
constinit bool g_initialized = false;

constinit AmdViPagingState g_paging{};
constinit bool g_paging_initialized = false;

constinit u64 g_events_drained_total = 0ULL;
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

    const u32 n = IvrsIvhdCount();
    for (u32 i = 0; i < n && g_iommu_count < kMaxAmdViIommus; ++i)
    {
        const auto* ivhd = IvrsIvhd(i);
        if (ivhd == nullptr || ivhd->iommu_base_address == 0ULL)
            continue;

        void* mmio = mm::MapMmio(ivhd->iommu_base_address, amdvi::kMmioWindowBytes);
        if (mmio == nullptr)
        {
            arch::SerialWrite("[amdvi] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] map failed (base=");
            SerialWriteHex64(ivhd->iommu_base_address);
            arch::SerialWrite(")\n");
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

::duetos::core::Result<AmdViPagingState> AmdViPagingInit()
{
#if !defined(DUETOS_HOST_TEST)
    using namespace amdvi;

    if (g_paging_initialized)
        return g_paging;

    // 1. Allocate the shared Device Table: prefer full 2 MiB (65536 DTEs) so
    //    every 16-bit PCI DeviceID has a valid entry; fall back to 64 KiB
    //    (buses 0..7) on memory-constrained boots.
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
    const u32 dte_entries = dte_bytes / kDteBytes;

    // 2. Allocate 4-level I/O PML4 + 3-level PDPT (512 x 1 GiB identity leaves).
    auto pml4_phys_r = mm::AllocateFrame();
    if (!pml4_phys_r)
    {
        mm::FreeContiguousFrames(dte_phys, dte_pages);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    const mm::PhysAddr pml4_phys = pml4_phys_r.value();

    auto pdpt_phys_r = mm::AllocateFrame();
    if (!pdpt_phys_r)
    {
        mm::FreeFrame(pml4_phys);
        mm::FreeContiguousFrames(dte_phys, dte_pages);
        return ::duetos::core::Err{::duetos::core::ErrorCode::OutOfMemory};
    }
    const mm::PhysAddr pdpt_phys = pdpt_phys_r.value();

    ZeroFrameBytes(dte_phys, dte_bytes);
    ZeroFrameBytes(pml4_phys, kPageBytes);
    ZeroFrameBytes(pdpt_phys, kPageBytes);

    // 3. Populate PDPT with 512 x 1 GiB identity leaves covering [0, 512 GiB).
    auto* pdpt = static_cast<volatile u64*>(mm::PhysToVirt(pdpt_phys));
    for (u32 i = 0; i < kPdptEntries; ++i)
    {
        pdpt[i] = MakeIoLeafPdpte1G(static_cast<u64>(i) * kGiB, /*ir=*/true, /*iw=*/true, /*fc=*/false);
    }

    // 4. Populate PML4[0] -> PDPT (NextLevel = 3).
    auto* pml4 = static_cast<volatile u64*>(mm::PhysToVirt(pml4_phys));
    pml4[0] = MakeIoDirEntry(pdpt_phys, kPteNextLevelPdpt, /*ir=*/true, /*iw=*/true, /*fc=*/false);

    // 5. Populate every Device Table Entry with 4-level identity translation
    //    in shared Domain 1 (Domain 0 is often reserved on some AMD BIOSes).
    AmdViDteConfig dte_cfg{};
    dte_cfg.valid = true;
    dte_cfg.tv = true;
    dte_cfg.mode = kDteMode4Level;
    dte_cfg.page_table_root = pml4_phys;
    dte_cfg.domain_id = 1u;
    dte_cfg.ir = true;
    dte_cfg.iw = true;
    dte_cfg.sys_mgt = 1u; // forward system management messages cleanly
    dte_cfg.init_pass = true;
    dte_cfg.ext_int_pass = true;
    dte_cfg.nmi_pass = true;
    SetLintPass(dte_cfg, true);

    const AmdViDte template_dte = EncodeDte(dte_cfg);
    auto* dte_table = static_cast<volatile u64*>(mm::PhysToVirt(dte_phys));
    for (u32 i = 0; i < dte_entries; ++i)
    {
        dte_table[i * 4u + 0u] = template_dte.qword[0];
        dte_table[i * 4u + 1u] = template_dte.qword[1];
        dte_table[i * 4u + 2u] = template_dte.qword[2];
        dte_table[i * 4u + 3u] = template_dte.qword[3];
    }

    // 6. Validate IVRS IVMD identity regions against our 512 GiB identity map.
    u32 valid_ivmds = 0u;
    constexpr u64 kIdentityLimit = 512ULL * kGiB;
    const u32 ivmd_n = IvrsIvmdCount();
    for (u32 i = 0; i < ivmd_n; ++i)
    {
        const auto* ivmd = IvrsIvmd(i);
        if (ivmd == nullptr)
            continue;
        const AmdViIvmdRange range = BuildIvmdIdentityRange(ivmd->block_type, ivmd->flags, ivmd->device_id_start,
                                                            ivmd->aux_data, ivmd->start_address, ivmd->memory_length);
        if (!range.valid)
            continue;
        ++valid_ivmds;
        if (range.phys_end > kIdentityLimit)
        {
            arch::SerialWrite("[amdvi] WARNING: IVMD region exceeds 512 GiB identity window end=");
            SerialWriteHex64(range.phys_end);
            arch::SerialWrite("\n");
        }
    }

    g_paging.dev_table_phys = dte_phys;
    g_paging.dev_table_bytes = dte_bytes;
    g_paging.dev_table_entries = dte_entries;
    g_paging.pml4_phys = pml4_phys;
    g_paging.pdpt_phys = pdpt_phys;
    g_paging.pt_levels = 4u;
    g_paging.ivmd_region_count = valid_ivmds;
    g_paging_initialized = true;

    arch::SerialWrite("[amdvi] paging ready devtab=");
    SerialWriteHex64(dte_phys);
    arch::SerialWrite(" entries=");
    SerialWriteDec(dte_entries);
    arch::SerialWrite(" pml4=");
    SerialWriteHex64(pml4_phys);
    arch::SerialWrite(" ivmds=");
    SerialWriteDec(valid_ivmds);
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
    using namespace amdvi;
    if (info.register_mmio == nullptr || info.cmd_buf_virt == nullptr)
        return false;

    const u32 head = static_cast<u32>(ReadReg64(info.register_mmio, kRegCmdHead) & kRingPtrMask);
    const u32 tail = info.cmd_tail_offset & static_cast<u32>(kRingPtrMask);
    const u32 next_tail = RingAdvanceOffset(tail, kRing4KBytes);
    if (next_tail == head)
    {
        // Command ring is full (head == next_tail).
        return false;
    }

    const u32 slot = tail / kRingEntryBytes;
    if (slot >= kRing4KEntries)
        return false;

    auto* ring = static_cast<volatile u64*>(info.cmd_buf_virt);
    ring[slot * 2u + 0u] = cmd.qword[0];
    ring[slot * 2u + 1u] = cmd.qword[1];

    info.cmd_tail_offset = next_tail;
    WriteReg64(info.register_mmio, kRegCmdTail, static_cast<u64>(next_tail));
    return true;
}

u32 AmdViDrainEventsOnMmio(AmdViIommuInfo& info, amdvi::AmdViEvent* last_out, bool* overflow_out, bool log_serial)
{
    using namespace amdvi;
    if (info.register_mmio == nullptr || info.event_log_virt == nullptr)
        return 0u;

    const u64 status = ReadReg64(info.register_mmio, kRegStatus);
    const bool has_overflow = (status & kStatusEventOverflow) != 0ULL;
    if (overflow_out != nullptr)
        *overflow_out = has_overflow;

    u32 head = static_cast<u32>(ReadReg64(info.register_mmio, kRegEventHead) & kRingPtrMask);
    const u32 tail = static_cast<u32>(ReadReg64(info.register_mmio, kRegEventTail) & kRingPtrMask);
    if (head >= kRing4KBytes)
        head = 0u;

    u32 drained = 0u;
    const auto* ring = static_cast<const volatile u64*>(info.event_log_virt);
    // Bound loop to kRing4KEntries so a hostile/corrupt tail register cannot spin forever.
    while (head != tail && drained < kRing4KEntries)
    {
        const u32 slot = head / kRingEntryBytes;
        const u64 q0 = ring[slot * 2u + 0u];
        const u64 q1 = ring[slot * 2u + 1u];
        const AmdViEvent ev = DecodeEvent(q0, q1);
        ++drained;
        if (last_out != nullptr)
            *last_out = ev;

#if !defined(DUETOS_HOST_TEST)
        if (log_serial)
        {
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
        head = RingAdvanceOffset(head, kRing4KBytes);
    }

    if (drained > 0u)
    {
        info.event_head_offset = head;
        WriteReg64(info.register_mmio, kRegEventHead, static_cast<u64>(head));
    }

    const u64 clear_bits = status & (kStatusEventOverflow | kStatusEventLogInt);
    if (clear_bits != 0ULL)
    {
        WriteReg64(info.register_mmio, kRegStatus, clear_bits);
    }

    return drained;
}

::duetos::core::Result<void> AmdViProgramOneMmio(AmdViIommuInfo& info, const AmdViPagingState& paging,
                                                 bool wait_hw_ready)
{
    using namespace amdvi;
    void* mmio = info.register_mmio;
    if (mmio == nullptr || info.cmd_buf_virt == nullptr || info.event_log_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Idempotent: if translation is already enabled, leave it intact.
    if ((ReadReg64(mmio, kRegControl) & kCtrlIommuEn) != 0ULL)
    {
        info.enabled = true;
        return {};
    }

    // 1. Ensure translation, command buffer, and event log are halted before reprogramming bases.
    u64 ctrl = ReadReg64(mmio, kRegControl);
    ctrl &= ~(kCtrlIommuEn | kCtrlCmdBufEn | kCtrlEventLogEn);
    WriteReg64(mmio, kRegControl, ctrl);

    // 2. Program Device Table, Command Buffer, and Event Log base registers.
    WriteReg64(mmio, kRegDeviceTableBase, EncodeDeviceTableBase(paging.dev_table_phys, paging.dev_table_bytes));
    WriteReg64(mmio, kRegCommandBufferBase, EncodeRingBase(info.cmd_buf_phys, kRingLen256));
    WriteReg64(mmio, kRegEventLogBase, EncodeRingBase(info.event_log_phys, kRingLen256));

    // 3. Reset ring head/tail pointers and clear sticky status bits.
    info.cmd_tail_offset = 0u;
    info.event_head_offset = 0u;
    WriteReg64(mmio, kRegCmdHead, 0ULL);
    WriteReg64(mmio, kRegCmdTail, 0ULL);
    WriteReg64(mmio, kRegEventHead, 0ULL);
    WriteReg64(mmio, kRegEventTail, 0ULL);
    WriteReg64(mmio, kRegStatus, kStatusEventOverflow | kStatusEventLogInt | kStatusComWaitInt);

    // 4. Enable Event Log and Command Buffer (coherent + posted-write pass).
    const u64 pre_enable_ctrl = ctrl | kCtrlEventLogEn | kCtrlCmdBufEn | kCtrlCoherent | kCtrlPassPw | kCtrlResPassPw;
    WriteReg64(mmio, kRegControl, pre_enable_ctrl);
    if (wait_hw_ready)
    {
        if (!SpinUntilReg64(mmio, kRegStatus, kStatusCmdBufRun | kStatusEventLogRun,
                            kStatusCmdBufRun | kStatusEventLogRun))
        {
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
        }
    }

    // 5. Submit global invalidation + COMPLETION_WAIT barrier before turning on IommuEn.
    if (info.ia_sup)
    {
        if (!AmdViEnqueueCommand(info, MakeCmdInvalidateIommuAll()))
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }
    else
    {
        // Legacy pre-IASup IOMMUs lack INVALIDATE_IOMMU_ALL; invalidate slot 0
        // + all pages here. Known limitation: real pre-IASup multi-device bringup
        // must iterate all populated DevTab BDFs with CompletionWait pacing.
        if (!AmdViEnqueueCommand(info, MakeCmdInvalidateDevtabEntry(0u)))
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
        if (!AmdViEnqueueCommand(info, MakeCmdInvalidateIommuPages(1u, kCmdInvPagesAllAddr, true, true)))
            return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
    }

    const bool use_store = (info.completion_virt != nullptr && info.completion_phys != 0ULL);
    if (use_store)
        *info.completion_virt = 0ULL;

    const AmdViCommand cw = MakeCmdCompletionWait(info.completion_phys, kCompletionMagic, use_store,
                                                  /*interrupt=*/true, /*flush_queue=*/true);
    if (!AmdViEnqueueCommand(info, cw))
        return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};

    if (wait_hw_ready)
    {
        bool completed = false;
        for (u32 i = 0; i < 100000u; ++i)
        {
            const bool store_done = use_store && (*info.completion_virt == kCompletionMagic);
            const bool int_done = (ReadReg64(mmio, kRegStatus) & kStatusComWaitInt) != 0ULL;
            if (store_done || int_done)
            {
                completed = true;
                break;
            }
        }
        if (!completed)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
        WriteReg64(mmio, kRegStatus, kStatusComWaitInt);
    }

    // 6. Enable IOMMU translation (Control.IommuEn = 1).
    const u64 final_ctrl = pre_enable_ctrl | kCtrlIommuEn;
    WriteReg64(mmio, kRegControl, final_ctrl);
    if ((ReadReg64(mmio, kRegControl) & kCtrlIommuEn) == 0ULL)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};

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

        auto r = AmdViProgramOneMmio(info, paging, /*wait_hw_ready=*/true);
        if (!r.has_value())
        {
            arch::SerialWrite("[amdvi] iommu[");
            SerialWriteDec(i);
            arch::SerialWrite("] program FAILED — leaving translation off\n");
            return r;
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
        amdvi::AmdViEvent last{};
        bool overflow = false;
        const u32 drained = AmdViDrainEventsOnMmio(g_iommus[i], &last, &overflow, /*log_serial=*/true);
        if (drained > 0u)
        {
            total += drained;
            AtomicAddU64(&g_events_drained_total, drained);
            StoreLastEvent(last);
        }
        if (overflow)
        {
            AtomicAddU64(&g_event_overflows_total, 1ULL);
        }
    }
    return total;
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

void AmdViSelfTest()
{
#if !defined(DUETOS_HOST_TEST)
    using namespace amdvi;

    // Static synthetic fixtures so the boot stack stays tiny and zero live
    // hardware state is touched.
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
    std::atomic_ref<u64>(g_events_drained_total).store(0ULL, std::memory_order_relaxed);
    std::atomic_ref<u64>(g_event_overflows_total).store(0ULL, std::memory_order_relaxed);
    StoreLastEvent(amdvi::AmdViEvent{});
}

bool AmdViRegisterFakeIommuForHostTest(const AmdViIommuInfo& info)
{
    if (g_iommu_count >= kMaxAmdViIommus)
        return false;
    g_initialized = true;
    g_iommus[g_iommu_count++] = info;
    return true;
}
#endif

} // namespace duetos::drivers::iommu
