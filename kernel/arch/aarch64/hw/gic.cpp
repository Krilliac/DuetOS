#include "arch/aarch64/hw/gic.h"

#include "arch/aarch64/gicv3.h"
#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/spinlock.h"

/*
 * DuetOS - AArch64 GICv2 / GICv3 driver (see gic.h).
 *
 * GICv2 register map: ARM IHI 0048B (GIC architecture v2), chapter 4.
 * GICv3 CPU interface: ARM IHI 0069H, chapter 12 (ICC_*_EL1).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

namespace v2
{
// Distributor.
constexpr u32 kDCtlr = 0x000;
constexpr u32 kDTyper = 0x004;
constexpr u32 kDIsenabler = 0x100;
constexpr u32 kDIcenabler = 0x180;
constexpr u32 kDIcpendr = 0x280;
constexpr u32 kDIcactiver = 0x380;
constexpr u32 kDIpriorityr = 0x400;
constexpr u32 kDItargetsr = 0x800;
constexpr u32 kDIcfgr = 0xC00;
constexpr u32 kDSgir = 0xF00;
// CPU interface.
constexpr u32 kCCtlr = 0x000;
constexpr u32 kCPmr = 0x004;
constexpr u32 kCBpr = 0x008;
constexpr u32 kCIar = 0x00C;
constexpr u32 kCEoir = 0x010;
constexpr u32 kIarIntIdMask = 0x3FF;
} // namespace v2

constexpr u8 kPriority = kGicDefaultPriority; // 0xA0
constexpr u32 kPriorityMask = 0xF0;           // accept anything more urgent than 0xF0

struct Slot
{
    IrqHandler fn;
    void* ctx;
};

GicVersion g_version = GicVersion::kNone;
u64 g_gicd_va = 0;
u64 g_gicc_va = 0; // v2 CPU interface
u32 g_max_intid = 0;
u64 g_unhandled = 0;
Slot g_slots[kGicMaxHandledIntId];
Slot g_lpi_slots[kGicMaxLpis];
GicV3State g_v3;               // distributor (SPIs) + the boot CPU's redistributor
GicV3State g_v3_cpu[kMaxCpus]; // per-CPU copy: own redistributor for SGIs/PPIs
u64 g_gicr_region_pa = 0;
u64 g_gicr_region_size = 0;
IrqSpinLock g_cfg_lock; // serialises GicEnableIrq / slot updates

u32 D32(u32 off)
{
    return MmioRead32(g_gicd_va + off);
}

void WD32(u32 off, u32 v)
{
    MmioWrite32(g_gicd_va + off, v);
}

void WC32(u32 off, u32 v)
{
    MmioWrite32(g_gicc_va + off, v);
}

// ---- GICv3 MMIO ops for GicV3State ----------------------------------------
u32 OpRead32(void* /*ctx*/, u64 base, u32 offset)
{
    return MmioRead32(base + offset);
}
void OpWrite32(void* /*ctx*/, u64 base, u32 offset, u32 value)
{
    MmioWrite32(base + offset, value);
}
u64 OpRead64(void* /*ctx*/, u64 base, u32 offset)
{
    return MmioRead64(base + offset);
}
void OpWrite64(void* /*ctx*/, u64 base, u32 offset, u64 value)
{
    MmioWrite64(base + offset, value);
}

bool InitV2(const PlatformInfo& info)
{
    g_gicd_va = reinterpret_cast<u64>(PhysToVirt(info.gicd_pa));
    g_gicc_va = reinterpret_cast<u64>(PhysToVirt(info.gic_cpu_pa));

    WD32(v2::kDCtlr, 0);
    const u32 lines = 32u * ((D32(v2::kDTyper) & 0x1Fu) + 1u);
    g_max_intid = (lines > 1020u ? 1020u : lines) - 1u;

    // SPIs: disabled, not pending/active, default priority, CPU0, level.
    for (u32 i = 32; i < lines; i += 32)
    {
        WD32(v2::kDIcenabler + i / 8u, 0xFFFFFFFFu);
        WD32(v2::kDIcpendr + i / 8u, 0xFFFFFFFFu);
        WD32(v2::kDIcactiver + i / 8u, 0xFFFFFFFFu);
    }
    const u32 prio_word = 0x01010101u * kPriority;
    for (u32 i = 32; i < lines; i += 4)
    {
        WD32(v2::kDIpriorityr + i, prio_word);
        WD32(v2::kDItargetsr + i, 0x01010101u);
    }
    for (u32 i = 32; i < lines; i += 16)
    {
        WD32(v2::kDIcfgr + i / 4u, 0);
    }
    // Banked SGI/PPI bank: PPIs disabled, default priority.
    WD32(v2::kDIcenabler, 0xFFFF0000u);
    WD32(v2::kDIcactiver, 0xFFFFFFFFu);
    for (u32 i = 0; i < 32; i += 4)
    {
        WD32(v2::kDIpriorityr + i, prio_word);
    }

    WD32(v2::kDCtlr, 1); // enable forwarding (group 0 == the only group without security extensions)
    return true;
}

// Banked SGI/PPI state + CPU interface of the calling CPU.
void InitV2ThisCpu()
{
    const u32 prio_word = 0x01010101u * kPriority;
    WD32(v2::kDIcenabler, 0xFFFF0000u);
    WD32(v2::kDIcactiver, 0xFFFFFFFFu);
    for (u32 i = 0; i < 32; i += 4)
    {
        WD32(v2::kDIpriorityr + i, prio_word);
    }
    // ITARGETSR0..7 are read-only and return this CPU's interface bit.
    ThisCpu()->gic_cpuif = static_cast<u8>(D32(v2::kDItargetsr) & 0xFFu);
    WC32(v2::kCPmr, kPriorityMask);
    WC32(v2::kCBpr, 0);
    WC32(v2::kCCtlr, 1);
}

bool FindRedistributor(u64* out_va)
{
    const u64 mpidr = DUETOS_A64_READ_SYSREG(mpidr_el1);
    const u64 want = ((mpidr >> 32) & 0xFFu) << 24 | (mpidr & 0xFFFFFFu);
    const u64 region_va = reinterpret_cast<u64>(PhysToVirt(g_gicr_region_pa));
    u64 off = 0;
    while (off + 0x20000u <= g_gicr_region_size)
    {
        const u64 typer = MmioRead64(region_va + off + gicr::kTyper);
        if ((typer >> 32) == want)
        {
            *out_va = region_va + off;
            return true;
        }
        if ((typer & gicr::kTyperLast) != 0)
        {
            break;
        }
        off += ((typer >> 1) & 1u) != 0 ? 0x40000u : 0x20000u; // VLPIS => 4 frames
    }
    return false;
}

bool InitV3ThisCpu(bool boot);

bool InitV3(const PlatformInfo& info)
{
    const GicRegOps ops{nullptr, &OpRead32, &OpWrite32, &OpRead64, &OpWrite64};
    g_gicd_va = reinterpret_cast<u64>(PhysToVirt(info.gicd_pa));
    if (g_v3.InitDistributor(ops, g_gicd_va) != GicStatus::kOk)
    {
        ConsoleWrite("[gic] v3 distributor init failed\n");
        return false;
    }
    // Single-security-state GICs (DS=1, e.g. QEMU without EL3) use the
    // non-secure layout where ARE is bit 4 rather than bit 5.
    const u32 ctlr = MmioRead32(g_gicd_va + gicd::kCtlr);
    if ((ctlr & gicd::kCtlrDs) != 0)
    {
        MmioWrite32(g_gicd_va + gicd::kCtlr, ctlr | gicd::kCtlrAreS | gicd::kCtlrEnableGrp1Ns);
        (void)g_v3.WaitDistributorRwp();
    }
    g_max_intid = g_v3.max_spi_intid;
    g_gicr_region_pa = info.gic_cpu_pa;
    g_gicr_region_size = info.gic_cpu_size;
    return InitV3ThisCpu(true);
}

// Redistributor (SGI/PPI frame) + ICC system-register interface of the
// calling CPU. `boot` also leaves the boot CPU's redistributor in g_v3.
bool InitV3ThisCpu(bool boot)
{
    CpuLocal* c = ThisCpu();
    u64 rd_va = 0;
    GicV3State& st = g_v3_cpu[c->index];
    st = g_v3;
    if (!FindRedistributor(&rd_va) || st.InitRedistributor(rd_va) != GicStatus::kOk)
    {
        ConsoleWrite("[gic] v3 redistributor for this CPU not found / not awake\n");
        return false;
    }
    if (boot)
    {
        g_v3 = st;
    }
    c->gicr_va = rd_va;

    // CPU interface via system registers.
    u64 sre = DUETOS_A64_READ_SYSREG(icc_sre_el1);
    DUETOS_A64_WRITE_SYSREG(icc_sre_el1, sre | 1u);
    Isb();
    sre = DUETOS_A64_READ_SYSREG(icc_sre_el1);
    if ((sre & 1u) == 0)
    {
        ConsoleWrite("[gic] ICC_SRE_EL1.SRE stuck at 0 (EL2/EL3 did not grant sysreg access)\n");
        return false;
    }
    DUETOS_A64_WRITE_SYSREG(icc_pmr_el1, kPriorityMask);
    DUETOS_A64_WRITE_SYSREG(icc_bpr1_el1, 0);
    DUETOS_A64_WRITE_SYSREG(icc_igrpen1_el1, 1);
    Isb();
    DsbSy();
    return true;
}

u32 Acknowledge()
{
    if (g_version == GicVersion::kV3)
    {
        const u64 iar = DUETOS_A64_READ_SYSREG(icc_iar1_el1);
        return static_cast<u32>(iar & 0xFFFFFFu);
    }
    return MmioRead32(g_gicc_va + v2::kCIar);
}

u32 IarToIntId(u32 iar)
{
    return (g_version == GicVersion::kV3) ? iar : (iar & v2::kIarIntIdMask);
}

void EndOfInterrupt(u32 iar)
{
    if (g_version == GicVersion::kV3)
    {
        DUETOS_A64_WRITE_SYSREG(icc_eoir1_el1, iar);
        Isb();
        return;
    }
    MmioWrite32(g_gicc_va + v2::kCEoir, iar);
}

} // namespace

bool GicInitThisCpu()
{
    if (g_version == GicVersion::kV3)
    {
        return InitV3ThisCpu(false);
    }
    if (g_version == GicVersion::kV2)
    {
        InitV2ThisCpu();
        return true;
    }
    return false;
}

void GicSendSgi(u32 cpu_index, u32 sgi)
{
    const CpuLocal* target = CpuByIndex(cpu_index);
    if (target == nullptr || sgi > kIntIdSgiMax)
    {
        return;
    }
    // Make the caller's prior stores (e.g. a run-queue insert) visible
    // before the target can take the interrupt.
    DsbIshSt();
    if (g_version == GicVersion::kV3)
    {
        Sgi1Request req{};
        req.intid = static_cast<u8>(sgi);
        const u64 aff = target->mpidr;
        req.target_list = static_cast<u16>(1u << (aff & 0xFu));
        req.aff1 = static_cast<u8>((aff >> 8) & 0xFFu);
        req.aff2 = static_cast<u8>((aff >> 16) & 0xFFu);
        req.aff3 = static_cast<u8>((aff >> 32) & 0xFFu);
        u64 reg = 0;
        if (EncodeSgi1r(req, &reg))
        {
            DUETOS_A64_WRITE_SYSREG(icc_sgi1r_el1, reg);
            Isb();
        }
        return;
    }
    if (g_version == GicVersion::kV2)
    {
        WD32(v2::kDSgir, (static_cast<u32>(target->gic_cpuif) << 16) | sgi);
    }
}

bool GicInit(const PlatformInfo& info)
{
    g_version = GicVersion::kNone;
    bool ok = false;
    if (info.gic_version == GicVersion::kV2)
    {
        ok = InitV2(info);
        if (ok)
        {
            InitV2ThisCpu();
        }
    }
    else if (info.gic_version == GicVersion::kV3)
    {
        ok = InitV3(info);
    }
    if (ok)
    {
        g_version = info.gic_version;
        // Pseudo-NMI: from here on IRQ masking goes through ICC_PMR_EL1
        // (hw.h). Boot CPU, IRQs masked by PSTATE.I, no secondary yet.
        __atomic_store_n(&g_irq_pmr_masking, info.gic_version == GicVersion::kV3, __ATOMIC_RELEASE);
    }
    return ok;
}

GicVersion GicActiveVersion()
{
    return g_version;
}

u32 GicMaxIntId()
{
    return g_max_intid;
}

bool g_irq_pmr_masking = false;

namespace
{

bool EnableIrqAt(u32 intid, bool edge_triggered, IrqHandler fn, void* ctx, u8 prio);

} // namespace

bool GicEnableIrq(u32 intid, bool edge_triggered, IrqHandler fn, void* ctx)
{
    return EnableIrqAt(intid, edge_triggered, fn, ctx, kPriority);
}

bool GicEnableNmi(u32 intid, bool edge_triggered, IrqHandler fn, void* ctx)
{
    return EnableIrqAt(intid, edge_triggered, fn, ctx, GicNmiAvailable() ? kGicNmiPriority : kPriority);
}

bool GicSetLpiHandler(u32 intid, IrqHandler fn, void* ctx)
{
    if (intid < kGicLpiBase || intid - kGicLpiBase >= kGicMaxLpis)
    {
        return false;
    }
    g_lpi_slots[intid - kGicLpiBase] = Slot{fn, ctx};
    DsbSy(); // visible before the ITS INV that enables the LPI
    return true;
}

bool GicNmiAvailable()
{
    return IrqPmrMasking();
}

namespace
{

bool EnableIrqAt(u32 intid, bool edge_triggered, IrqHandler fn, void* ctx, u8 prio)
{
    if (g_version == GicVersion::kNone || intid > g_max_intid || intid >= kGicMaxHandledIntId || fn == nullptr)
    {
        return false;
    }
    const u64 daif = g_cfg_lock.LockIrqSave();
    g_slots[intid] = Slot{fn, ctx};
    bool ok = true;
    if (g_version == GicVersion::kV3)
    {
        // SGIs/PPIs live in the calling CPU's redistributor.
        GicV3State& st = (intid < kIntIdSpiMin) ? g_v3_cpu[ThisCpu()->index] : g_v3;
        const TriggerMode tm = edge_triggered ? TriggerMode::kEdge : TriggerMode::kLevel;
        ok = st.ConfigureInt(intid, prio, tm) == GicStatus::kOk;
        if (ok && intid >= kIntIdSpiMin)
        {
            ok = st.SetSpiRoute(intid, DecodeMpidrAffinity(DUETOS_A64_READ_SYSREG(mpidr_el1))) == GicStatus::kOk;
        }
        ok = ok && st.SetEnabled(intid, true) == GicStatus::kOk;
    }
    else
    {
        // Priority byte (RMW of the containing word: word access is always legal).
        const u32 prio_off = v2::kDIpriorityr + (intid & ~3u);
        const u32 shift = (intid & 3u) * 8u;
        WD32(prio_off, (D32(prio_off) & ~(0xFFu << shift)) | (static_cast<u32>(prio) << shift));
        if (intid >= 32)
        {
            const u32 tgt_off = v2::kDItargetsr + (intid & ~3u);
            WD32(tgt_off, (D32(tgt_off) & ~(0xFFu << shift)) | (0x01u << shift));
            const u32 cfg_off = v2::kDIcfgr + (intid / 16u) * 4u;
            const u32 cfg_shift = (intid % 16u) * 2u + 1u;
            const u32 cfg = D32(cfg_off);
            WD32(cfg_off, edge_triggered ? (cfg | (1u << cfg_shift)) : (cfg & ~(1u << cfg_shift)));
        }
        WD32(v2::kDIsenabler + (intid / 32u) * 4u, 1u << (intid % 32u));
    }
    if (!ok)
    {
        g_slots[intid] = Slot{nullptr, nullptr};
    }
    g_cfg_lock.UnlockIrqRestore(daif);
    return ok;
}

} // namespace

bool GicSetSpiTarget(u32 intid, u32 cpu_index)
{
    const CpuLocal* target = CpuByIndex(cpu_index);
    if (g_version == GicVersion::kNone || target == nullptr || intid < kIntIdSpiMin || intid > g_max_intid)
    {
        return false;
    }
    IrqSpinGuard guard(g_cfg_lock);
    if (g_version == GicVersion::kV3)
    {
        return g_v3.SetSpiRoute(intid, DecodeMpidrAffinity(target->mpidr)) == GicStatus::kOk;
    }
    if (target->gic_cpuif == 0)
    {
        return false; // CPU interface not brought up yet
    }
    const u32 tgt_off = v2::kDItargetsr + (intid & ~3u);
    const u32 shift = (intid & 3u) * 8u;
    WD32(tgt_off, (D32(tgt_off) & ~(0xFFu << shift)) | (static_cast<u32>(target->gic_cpuif) << shift));
    return true;
}

u32 GicSpiTarget(u32 intid)
{
    if (g_version == GicVersion::kNone || intid < kIntIdSpiMin || intid > g_max_intid)
    {
        return kMaxCpus;
    }
    const u32 n = CpuCountConfigured();
    if (g_version == GicVersion::kV3)
    {
        bool irm = false;
        const CpuAffinity a = DecodeIrouter(MmioRead64(g_gicd_va + GicdIrouterOffset(intid)), &irm);
        for (u32 i = 0; i < n && !irm; ++i)
        {
            const CpuAffinity b = DecodeMpidrAffinity(CpuByIndex(i)->mpidr);
            if (a.aff0 == b.aff0 && a.aff1 == b.aff1 && a.aff2 == b.aff2 && a.aff3 == b.aff3)
            {
                return i;
            }
        }
        return kMaxCpus;
    }
    const u32 byte = (D32(v2::kDItargetsr + (intid & ~3u)) >> ((intid & 3u) * 8u)) & 0xFFu;
    for (u32 i = 0; i < n; ++i)
    {
        if (CpuByIndex(i)->gic_cpuif == byte)
        {
            return i;
        }
    }
    return kMaxCpus;
}

u32 GicHandlePendingIrqs()
{
    u32 handled = 0;
    if (g_version == GicVersion::kNone)
    {
        return 0;
    }
    // Pseudo-NMI: a normal IRQ entry (PSTATE.I set by the exception, PMR
    // open) runs each handler with the PMR masked and PSTATE.I clear, so an
    // NMI can nest. The acknowledge must see the open PMR (IAR only returns
    // interrupts above the mask). An NMI entry (PMR already masked) keeps
    // PSTATE.I set.
    const bool nest = IrqPmrMasking() && DUETOS_A64_READ_SYSREG(icc_pmr_el1) > kPmrIrqMasked;
    for (;;)
    {
        const u32 iar = Acknowledge();
        const u32 intid = IarToIntId(iar);
        if (intid >= kIntIdSpecialMin && intid <= kIntIdSpurious)
        {
            break; // 1020..1023: nothing (more) pending for us
        }
        const u64 pmr = nest ? NmiWindowOpen() : 0;
        if (intid < kGicMaxHandledIntId && g_slots[intid].fn != nullptr)
        {
            g_slots[intid].fn(g_slots[intid].ctx, intid);
        }
        else if (intid >= kGicLpiBase && intid - kGicLpiBase < kGicMaxLpis &&
                 g_lpi_slots[intid - kGicLpiBase].fn != nullptr)
        {
            g_lpi_slots[intid - kGicLpiBase].fn(g_lpi_slots[intid - kGicLpiBase].ctx, intid);
        }
        else
        {
            __atomic_fetch_add(&g_unhandled, 1u, __ATOMIC_RELAXED);
        }
        if (nest)
        {
            NmiWindowClose(pmr);
        }
        EndOfInterrupt(iar);
        ++handled;
    }
    return handled;
}

u64 GicUnhandledCount()
{
    return __atomic_load_n(&g_unhandled, __ATOMIC_RELAXED);
}

} // namespace duetos::arch::aarch64::hw
