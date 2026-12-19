#include "arch/aarch64/timer_arm64.h"

#include "arch/aarch64/gicv3.h"
#include "arch/aarch64/mmu_arm64.h"
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "util/compiler.h"

namespace duetos::arch::aarch64
{

namespace
{

inline constexpr u64 kU64Max = 0xFFFFFFFFFFFFFFFFULL;

struct U128
{
    u64 hi;
    u64 lo;
};

// The 32-bit limb carry (`mid << 32`) drops its high half into `hi` by design.
DUETOS_NO_SANITIZE_UWRAP U128 MulU64ToU128(u64 a, u64 b)
{
    const u64 a_lo = a & 0xFFFFFFFFULL;
    const u64 a_hi = a >> 32u;
    const u64 b_lo = b & 0xFFFFFFFFULL;
    const u64 b_hi = b >> 32u;

    const u64 p0 = a_lo * b_lo;
    const u64 p1 = a_lo * b_hi;
    const u64 p2 = a_hi * b_lo;
    const u64 p3 = a_hi * b_hi;

    const u64 mid = (p0 >> 32u) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    const u64 lo = (p0 & 0xFFFFFFFFULL) | (mid << 32u);
    const u64 hi = p3 + (p1 >> 32u) + (p2 >> 32u) + (mid >> 32u);
    return U128{hi, lo};
}

u64 SynthReadCntfrq(void* ctx)
{
    return static_cast<const SyntheticArm64TimerRegs*>(ctx)->cntfrq_el0;
}

u64 SynthReadCntpct(void* ctx)
{
    return static_cast<const SyntheticArm64TimerRegs*>(ctx)->cntpct_el0;
}

u32 SynthReadCntpCtl(void* ctx)
{
    return static_cast<const SyntheticArm64TimerRegs*>(ctx)->ReadCtlWithStatus();
}

void SynthWriteCntpCtl(void* ctx, u32 value)
{
    auto* regs = static_cast<SyntheticArm64TimerRegs*>(ctx);
    // ISTATUS (bit 2) is read-only hardware status; retain only writable ENABLE/IMASK bits.
    regs->cntp_ctl_el0 = value & (kCntpCtlEnable | kCntpCtlImask);
}

u64 SynthReadCntpCval(void* ctx)
{
    return static_cast<const SyntheticArm64TimerRegs*>(ctx)->cntp_cval_el0;
}

void SynthWriteCntpCval(void* ctx, u64 value)
{
    static_cast<SyntheticArm64TimerRegs*>(ctx)->cntp_cval_el0 = value;
}

i32 SynthReadCntpTval(void* ctx)
{
    const auto* regs = static_cast<const SyntheticArm64TimerRegs*>(ctx);
    const u64 diff = regs->cntp_cval_el0 - regs->cntpct_el0;
    return static_cast<i32>(static_cast<u32>(diff & 0xFFFFFFFFULL));
}

void SynthWriteCntpTval(void* ctx, i32 value)
{
    auto* regs = static_cast<SyntheticArm64TimerRegs*>(ctx);
    const i64 signed_delta = static_cast<i64>(value);
    regs->cntp_cval_el0 = regs->cntpct_el0 + static_cast<u64>(signed_delta);
}

bool HasRequiredTimerOps(const TimerRegOps& ops)
{
    return ops.read_cntfrq != nullptr && ops.read_cntpct != nullptr && ops.read_cntp_ctl != nullptr &&
           ops.write_cntp_ctl != nullptr && ops.read_cntp_cval != nullptr && ops.write_cntp_cval != nullptr;
}

// ---------------------------------------------------------------------------
// Self-test support (file-scope BSS so stack frames stay well below 2 KiB)
// ---------------------------------------------------------------------------

struct SelfTestGicMmio
{
    u64 dist_base;
    u64 redist_base;
    u32 gicd_ctlr;
    u32 gicd_typer;
    u32 gicd_rwp_polls;
    u32 gicd_igroupr[2];
    u32 gicd_isenabler[2];
    u32 gicd_icfgr[4];
    u32 gicd_ipriorityr[16];
    u64 gicd_irouter[64];

    u32 gicr_ctlr;
    u32 gicr_waker;
    u32 gicr_wake_polls;
    u32 gicr_igroupr0;
    u32 gicr_isenabler0;
    u32 gicr_icfgr1;
    u32 gicr_ipriorityr[8];
};

SelfTestGicMmio s_selftest_gic{};
Arm64MmuMapper s_selftest_mmu{};

u32 SelfTestGicRead32(void* ctx, u64 base, u32 off)
{
    auto* m = static_cast<SelfTestGicMmio*>(ctx);
    if (base == m->dist_base)
    {
        if (off == gicd::kCtlr)
        {
            if (m->gicd_rwp_polls > 0u)
            {
                --m->gicd_rwp_polls;
                return m->gicd_ctlr | gicd::kCtlrRwp;
            }
            return m->gicd_ctlr;
        }
        if (off == gicd::kTyper)
        {
            return m->gicd_typer;
        }
        if (off >= gicd::kIgrouprBase && off < gicd::kIgrouprBase + 8u)
        {
            return m->gicd_igroupr[(off - gicd::kIgrouprBase) / 4u];
        }
        if (off >= gicd::kIsenablerBase && off < gicd::kIsenablerBase + 8u)
        {
            return m->gicd_isenabler[(off - gicd::kIsenablerBase) / 4u];
        }
        if (off >= gicd::kIcfgrBase && off < gicd::kIcfgrBase + 16u)
        {
            return m->gicd_icfgr[(off - gicd::kIcfgrBase) / 4u];
        }
        if (off >= gicd::kIpriorityrBase && off < gicd::kIpriorityrBase + 64u)
        {
            return m->gicd_ipriorityr[(off - gicd::kIpriorityrBase) / 4u];
        }
        return 0u;
    }

    if (base == m->redist_base)
    {
        if (off == gicr::kCtlr)
        {
            return m->gicr_ctlr;
        }
        if (off == gicr::kWaker)
        {
            if ((m->gicr_waker & gicr::kWakerProcessorSleep) == 0u &&
                (m->gicr_waker & gicr::kWakerChildrenAsleep) != 0u)
            {
                if (m->gicr_wake_polls > 0u)
                {
                    --m->gicr_wake_polls;
                }
                if (m->gicr_wake_polls == 0u)
                {
                    m->gicr_waker &= ~gicr::kWakerChildrenAsleep;
                }
            }
            return m->gicr_waker;
        }
        if (off == gicr::kIgroupr0)
        {
            return m->gicr_igroupr0;
        }
        if (off == gicr::kIsenabler0)
        {
            return m->gicr_isenabler0;
        }
        if (off == gicr::kIcfgr1)
        {
            return m->gicr_icfgr1;
        }
        if (off >= gicr::kIpriorityrBase && off < gicr::kIpriorityrBase + 32u)
        {
            return m->gicr_ipriorityr[(off - gicr::kIpriorityrBase) / 4u];
        }
    }
    return 0u;
}

void SelfTestGicWrite32(void* ctx, u64 base, u32 off, u32 val)
{
    auto* m = static_cast<SelfTestGicMmio*>(ctx);
    if (base == m->dist_base)
    {
        if (off == gicd::kCtlr)
        {
            m->gicd_ctlr = val & ~gicd::kCtlrRwp;
            m->gicd_rwp_polls = 1u;
            return;
        }
        if (off >= gicd::kIgrouprBase && off < gicd::kIgrouprBase + 8u)
        {
            m->gicd_igroupr[(off - gicd::kIgrouprBase) / 4u] = val;
            return;
        }
        if (off >= gicd::kIsenablerBase && off < gicd::kIsenablerBase + 8u)
        {
            m->gicd_isenabler[(off - gicd::kIsenablerBase) / 4u] |= val;
            return;
        }
        if (off >= gicd::kIcenablerBase && off < gicd::kIcenablerBase + 8u)
        {
            m->gicd_isenabler[(off - gicd::kIcenablerBase) / 4u] &= ~val;
            return;
        }
        if (off >= gicd::kIcfgrBase && off < gicd::kIcfgrBase + 16u)
        {
            m->gicd_icfgr[(off - gicd::kIcfgrBase) / 4u] = val;
            return;
        }
        if (off >= gicd::kIpriorityrBase && off < gicd::kIpriorityrBase + 64u)
        {
            m->gicd_ipriorityr[(off - gicd::kIpriorityrBase) / 4u] = val;
            return;
        }
        return;
    }

    if (base == m->redist_base)
    {
        if (off == gicr::kWaker)
        {
            const u32 children = m->gicr_waker & gicr::kWakerChildrenAsleep;
            m->gicr_waker = (val & gicr::kWakerProcessorSleep) | children;
            return;
        }
        if (off == gicr::kIgroupr0)
        {
            m->gicr_igroupr0 = val;
            return;
        }
        if (off == gicr::kIsenabler0)
        {
            m->gicr_isenabler0 |= val;
            return;
        }
        if (off == gicr::kIcenabler0)
        {
            m->gicr_isenabler0 &= ~val;
            return;
        }
        if (off == gicr::kIcfgr1)
        {
            m->gicr_icfgr1 = val;
            return;
        }
        if (off >= gicr::kIpriorityrBase && off < gicr::kIpriorityrBase + 32u)
        {
            m->gicr_ipriorityr[(off - gicr::kIpriorityrBase) / 4u] = val;
            return;
        }
    }
}

u64 SelfTestGicRead64(void* ctx, u64 base, u32 off)
{
    auto* m = static_cast<SelfTestGicMmio*>(ctx);
    if (base == m->dist_base && off >= gicd::kIrouterBase)
    {
        const u32 idx = (off - gicd::kIrouterBase) / 8u;
        if (idx < 64u)
        {
            return m->gicd_irouter[idx];
        }
    }
    return 0u;
}

void SelfTestGicWrite64(void* ctx, u64 base, u32 off, u64 val)
{
    auto* m = static_cast<SelfTestGicMmio*>(ctx);
    if (base == m->dist_base && off >= gicd::kIrouterBase)
    {
        const u32 idx = (off - gicd::kIrouterBase) / 8u;
        if (idx < 64u)
        {
            m->gicd_irouter[idx] = val;
        }
    }
}

bool RunGicSelfTest()
{
    s_selftest_gic = SelfTestGicMmio{};
    s_selftest_gic.dist_base = 0x08000000ULL;
    s_selftest_gic.redist_base = 0x080A0000ULL;
    s_selftest_gic.gicd_typer = 1u; // ITLinesNumber=1 -> 64 INTIDs (SPIs 32..63).
    s_selftest_gic.gicr_waker = gicr::kWakerProcessorSleep | gicr::kWakerChildrenAsleep;
    s_selftest_gic.gicr_wake_polls = 2u;

    GicRegOps ops{};
    ops.ctx = &s_selftest_gic;
    ops.read32 = &SelfTestGicRead32;
    ops.write32 = &SelfTestGicWrite32;
    ops.read64 = &SelfTestGicRead64;
    ops.write64 = &SelfTestGicWrite64;

    GicV3State gic{};
    if (gic.InitDistributor(ops, s_selftest_gic.dist_base, 32u) != GicStatus::kOk)
    {
        return false;
    }
    if (gic.max_spi_intid != 63u)
    {
        return false;
    }
    if (gic.InitRedistributor(s_selftest_gic.redist_base) != GicStatus::kOk)
    {
        return false;
    }
    if ((s_selftest_gic.gicr_waker & (gicr::kWakerProcessorSleep | gicr::kWakerChildrenAsleep)) != 0u)
    {
        return false;
    }

    // Configure PPI 30 (EL1 physical timer) and SPI 40 with affinity route.
    if (gic.ConfigureInt(kEl1PhysTimerPpi, 0x40u, TriggerMode::kLevel, true) != GicStatus::kOk)
    {
        return false;
    }
    if (gic.SetEnabled(kEl1PhysTimerPpi, true) != GicStatus::kOk)
    {
        return false;
    }
    if (gic.ConfigureInt(40u, 0x60u, TriggerMode::kEdge, true) != GicStatus::kOk)
    {
        return false;
    }
    const CpuAffinity cpu_aff{1u, 2u, 3u, 4u};
    if (gic.SetSpiRoute(40u, cpu_aff, false) != GicStatus::kOk)
    {
        return false;
    }
    CpuAffinity read_aff{};
    bool read_irm = true;
    if (gic.ReadSpiRoute(40u, &read_aff, &read_irm) != GicStatus::kOk)
    {
        return false;
    }
    if (read_irm || read_aff.aff0 != static_cast<u8>(4u) || read_aff.aff1 != static_cast<u8>(3u) ||
        read_aff.aff2 != static_cast<u8>(2u) || read_aff.aff3 != static_cast<u8>(1u))
    {
        return false;
    }

    // Format SGI1R for SGI 5 targeting cpu_aff.
    u64 sgi1r = 0u;
    if (gic.BuildSgi(5u, cpu_aff, false, &sgi1r) != GicStatus::kOk)
    {
        return false;
    }
    const Sgi1Request decoded = DecodeSgi1r(sgi1r);
    if (decoded.intid != static_cast<u8>(5u) || decoded.target_list != static_cast<u16>(1u << 4u) ||
        decoded.aff1 != static_cast<u8>(3u) || decoded.aff2 != static_cast<u8>(2u) ||
        decoded.aff3 != static_cast<u8>(1u) || decoded.irm_all_other_pes)
    {
        return false;
    }
    return true;
}

bool RunMmuSelfTest()
{
    if (s_selftest_mmu.Init(0x0000000040000000ULL) != MmuStatus::kOk)
    {
        return false;
    }

    // Verify W^X refusal on writable + executable attributes.
    PageAttrs bad_wx{};
    bad_wx.ap = AccessPerm::kEl1RwEl0None;
    bad_wx.pxn = false;
    bad_wx.uxn = true;
    if (s_selftest_mmu.Map4K(0x0000000000100000ULL, 0x0000000050000000ULL, bad_wx) != MmuStatus::kWxViolation)
    {
        return false;
    }

    // Map 4 KiB user RO+X page in TTBR0 and 2 MiB kernel RW+NX block in TTBR1.
    PageAttrs user_rx{};
    user_rx.attr_idx = MairIndex::kNormalWbWa;
    user_rx.ap = AccessPerm::kEl1RoEl0Ro;
    user_rx.pxn = true;
    user_rx.uxn = false;
    if (s_selftest_mmu.Map4K(0x0000000000400000ULL, 0x0000000050100000ULL, user_rx) != MmuStatus::kOk)
    {
        return false;
    }

    PageAttrs kern_rw{};
    kern_rw.attr_idx = MairIndex::kNormalWbWa;
    kern_rw.ap = AccessPerm::kEl1RwEl0None;
    kern_rw.pxn = true;
    kern_rw.uxn = true;
    if (s_selftest_mmu.Map2M(0xFFFF000000200000ULL, 0x0000000080200000ULL, kern_rw) != MmuStatus::kOk)
    {
        return false;
    }

    const TranslateResult t0 = s_selftest_mmu.TranslateVa(0x0000000000400123ULL, AccessType::kExecute, ExecLevel::kEl0);
    if (t0.status != MmuStatus::kOk || t0.ttbr != TtbrSelect::kTtbr0 || t0.phys_addr != 0x0000000050100123ULL)
    {
        return false;
    }
    const TranslateResult t0_w = s_selftest_mmu.TranslateVa(0x0000000000400000ULL, AccessType::kWrite, ExecLevel::kEl0);
    if (t0_w.status != MmuStatus::kPermissionFault)
    {
        return false;
    }

    const TranslateResult t1 =
        s_selftest_mmu.TranslateVa(0xFFFF000000234568ULL, AccessType::kWrite, ExecLevel::kEl1, 8u);
    if (t1.status != MmuStatus::kOk || t1.ttbr != TtbrSelect::kTtbr1 || !t1.is_block_2m ||
        t1.phys_addr != 0x0000000080234568ULL)
    {
        return false;
    }
    const TranslateResult t1_el0 =
        s_selftest_mmu.TranslateVa(0xFFFF000000200000ULL, AccessType::kRead, ExecLevel::kEl0);
    if (t1_el0.status != MmuStatus::kPermissionFault)
    {
        return false;
    }

    if (s_selftest_mmu.Unmap4K(0x0000000000400000ULL) != MmuStatus::kOk)
    {
        return false;
    }
    const TranslateResult t0_unmapped =
        s_selftest_mmu.TranslateVa(0x0000000000400000ULL, AccessType::kRead, ExecLevel::kEl0);
    return t0_unmapped.status == MmuStatus::kTranslationFault;
}

bool RunTimerSelfTest()
{
    constexpr u64 kFreq = 62500000ULL; // 62.5 MHz (QEMU virt).
    // Overflow-safe check: 10^15 ns * 62.5 MHz > 2^64.
    const u64 big_ticks = NsToTicks(1000000000000000ULL, kFreq);
    if (big_ticks != 62500000000000ULL)
    {
        return false;
    }
    if (TicksToNs(big_ticks, kFreq) != 1000000000000000ULL)
    {
        return false;
    }

    SyntheticArm64TimerRegs regs{};
    regs.Reset(kFreq, 1000ULL);

    Arm64GenericTimer timer{};
    if (timer.Init(MakeSyntheticTimerOps(&regs)) != TimerStatus::kOk)
    {
        return false;
    }
    if (timer.ArmOneShotNs(1000000ULL) != TimerStatus::kOk) // 1 ms = 62,500 ticks.
    {
        return false;
    }
    if (timer.IsIrqPending() || timer.PollExpired())
    {
        return false;
    }

    regs.AdvanceTicks(62499ULL);
    if (timer.IsIrqPending())
    {
        return false;
    }

    regs.AdvanceTicks(1ULL);
    if (!timer.IsIrqPending() || !regs.IsIrqAsserted())
    {
        return false;
    }

    u64 fire_tick = 0u;
    if (!timer.HandleIrq(&fire_tick) || fire_tick != 63500ULL || timer.IrqCount() != 1ULL)
    {
        return false;
    }
    return !timer.IsIrqPending();
}

void EmitFail(const char* detail)
{
    arch::SerialWrite("[aarch64-core-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x200Du);
}

} // namespace

bool MulDivU64(u64 a, u64 b, u64 denom, u64* out_quot, u64* out_rem)
{
    if (out_quot == nullptr)
    {
        return false;
    }
    if (denom == 0u)
    {
        *out_quot = 0u;
        if (out_rem != nullptr)
        {
            *out_rem = 0u;
        }
        return false;
    }
    if (a == 0u || b == 0u)
    {
        *out_quot = 0u;
        if (out_rem != nullptr)
        {
            *out_rem = 0u;
        }
        return true;
    }

    const U128 prod = MulU64ToU128(a, b);
    if (prod.hi >= denom)
    {
        *out_quot = kU64Max;
        if (out_rem != nullptr)
        {
            *out_rem = 0u;
        }
        return false;
    }

    u64 rem = prod.hi;
    u64 quot = 0u;
    for (u32 bit = 0u; bit < 64u; ++bit)
    {
        const u32 shift = 63u - bit;
        const u64 msb = (prod.lo >> shift) & 1ULL;
        const bool carry = (rem >> 63u) != 0u;
        rem = (rem << 1u) | msb;
        if (carry || rem >= denom)
        {
            rem -= denom;
            quot |= (1ULL << shift);
        }
    }

    *out_quot = quot;
    if (out_rem != nullptr)
    {
        *out_rem = rem;
    }
    return true;
}

u64 NsToTicks(u64 ns, u64 cntfrq)
{
    if (cntfrq == 0u)
    {
        return 0u;
    }
    u64 ticks = 0u;
    (void)MulDivU64(ns, cntfrq, kNsPerSec, &ticks, nullptr);
    return ticks;
}

u64 TicksToNs(u64 ticks, u64 cntfrq)
{
    if (cntfrq == 0u)
    {
        return 0u;
    }
    u64 ns = 0u;
    (void)MulDivU64(ticks, kNsPerSec, cntfrq, &ns, nullptr);
    return ns;
}

void SyntheticArm64TimerRegs::Reset(u64 freq_hz, u64 initial_cnt)
{
    cntfrq_el0 = freq_hz;
    cntpct_el0 = initial_cnt;
    cntp_cval_el0 = 0u;
    cntp_ctl_el0 = 0u;
}

void SyntheticArm64TimerRegs::AdvanceTicks(u64 delta_ticks)
{
    if (delta_ticks > (kU64Max - cntpct_el0))
    {
        cntpct_el0 = kU64Max;
    }
    else
    {
        cntpct_el0 += delta_ticks;
    }
}

void SyntheticArm64TimerRegs::AdvanceNs(u64 delta_ns)
{
    AdvanceTicks(NsToTicks(delta_ns, cntfrq_el0));
}

bool SyntheticArm64TimerRegs::IsConditionMet() const
{
    return ((cntp_ctl_el0 & kCntpCtlEnable) != 0u) && (cntpct_el0 >= cntp_cval_el0);
}

bool SyntheticArm64TimerRegs::IsIrqAsserted() const
{
    return IsConditionMet() && ((cntp_ctl_el0 & kCntpCtlImask) == 0u);
}

u32 SyntheticArm64TimerRegs::ReadCtlWithStatus() const
{
    u32 ctl = cntp_ctl_el0 & (kCntpCtlEnable | kCntpCtlImask);
    if (IsConditionMet())
    {
        ctl |= kCntpCtlIstatus;
    }
    return ctl;
}

TimerRegOps MakeSyntheticTimerOps(SyntheticArm64TimerRegs* regs)
{
    TimerRegOps ops{};
    ops.ctx = regs;
    ops.read_cntfrq = &SynthReadCntfrq;
    ops.read_cntpct = &SynthReadCntpct;
    ops.read_cntp_ctl = &SynthReadCntpCtl;
    ops.write_cntp_ctl = &SynthWriteCntpCtl;
    ops.read_cntp_cval = &SynthReadCntpCval;
    ops.write_cntp_cval = &SynthWriteCntpCval;
    ops.read_cntp_tval = &SynthReadCntpTval;
    ops.write_cntp_tval = &SynthWriteCntpTval;
    return ops;
}

TimerStatus Arm64GenericTimer::Init(const TimerRegOps& reg_ops)
{
    if (!HasRequiredTimerOps(reg_ops))
    {
        return TimerStatus::kInvalidArg;
    }
    const u64 frq = reg_ops.read_cntfrq(reg_ops.ctx);
    if (frq == 0u)
    {
        return TimerStatus::kInvalidFrequency;
    }

    ops = reg_ops;
    freq_hz = frq;
    last_deadline_ticks = 0u;
    irq_count = 0u;
    initialized = true;

    // Start disabled and masked.
    ops.write_cntp_ctl(ops.ctx, kCntpCtlImask);
    return TimerStatus::kOk;
}

u64 Arm64GenericTimer::FrequencyHz() const
{
    return freq_hz;
}

u64 Arm64GenericTimer::NowTicks() const
{
    if (!initialized)
    {
        return 0u;
    }
    return ops.read_cntpct(ops.ctx);
}

u64 Arm64GenericTimer::NowNs() const
{
    if (!initialized)
    {
        return 0u;
    }
    return TicksToNs(ops.read_cntpct(ops.ctx), freq_hz);
}

TimerStatus Arm64GenericTimer::ArmOneShotTicks(u64 delta_ticks)
{
    if (!initialized)
    {
        return TimerStatus::kNotInitialized;
    }
    const u64 now = ops.read_cntpct(ops.ctx);
    if (delta_ticks > (kU64Max - now))
    {
        return TimerStatus::kDeadlineOverflow;
    }

    const u64 deadline = now + delta_ticks;
    last_deadline_ticks = deadline;
    ops.write_cntp_cval(ops.ctx, deadline);
    ops.write_cntp_ctl(ops.ctx, kCntpCtlEnable);
    return TimerStatus::kOk;
}

TimerStatus Arm64GenericTimer::ArmOneShotNs(u64 delta_ns)
{
    if (!initialized)
    {
        return TimerStatus::kNotInitialized;
    }
    u64 delta_ticks = 0u;
    if (!MulDivU64(delta_ns, freq_hz, kNsPerSec, &delta_ticks, nullptr))
    {
        return TimerStatus::kDeadlineOverflow;
    }
    if (delta_ns > 0u && delta_ticks == 0u)
    {
        // Sub-tick non-zero timeout rounds up to 1 tick so it does not fire prematurely.
        delta_ticks = 1u;
    }
    return ArmOneShotTicks(delta_ticks);
}

TimerStatus Arm64GenericTimer::ArmOneShotTval(i32 tval)
{
    if (!initialized)
    {
        return TimerStatus::kNotInitialized;
    }
    if (ops.write_cntp_tval != nullptr)
    {
        ops.write_cntp_tval(ops.ctx, tval);
        last_deadline_ticks = ops.read_cntp_cval(ops.ctx);
    }
    else
    {
        const u64 now = ops.read_cntpct(ops.ctx);
        const u64 deadline = now + static_cast<u64>(static_cast<i64>(tval));
        last_deadline_ticks = deadline;
        ops.write_cntp_cval(ops.ctx, deadline);
    }
    ops.write_cntp_ctl(ops.ctx, kCntpCtlEnable);
    return TimerStatus::kOk;
}

TimerStatus Arm64GenericTimer::Disarm()
{
    if (!initialized)
    {
        return TimerStatus::kNotInitialized;
    }
    ops.write_cntp_ctl(ops.ctx, kCntpCtlImask);
    return TimerStatus::kOk;
}

TimerStatus Arm64GenericTimer::MaskIrq(bool mask)
{
    if (!initialized)
    {
        return TimerStatus::kNotInitialized;
    }
    u32 ctl = ops.read_cntp_ctl(ops.ctx) & (kCntpCtlEnable | kCntpCtlImask);
    if (mask)
    {
        ctl |= kCntpCtlImask;
    }
    else
    {
        ctl &= ~kCntpCtlImask;
    }
    ops.write_cntp_ctl(ops.ctx, ctl);
    return TimerStatus::kOk;
}

bool Arm64GenericTimer::PollExpired() const
{
    if (!initialized)
    {
        return false;
    }
    return (ops.read_cntp_ctl(ops.ctx) & kCntpCtlIstatus) != 0u;
}

bool Arm64GenericTimer::IsIrqPending() const
{
    if (!initialized)
    {
        return false;
    }
    const u32 ctl = ops.read_cntp_ctl(ops.ctx);
    return ((ctl & kCntpCtlEnable) != 0u) && ((ctl & kCntpCtlImask) == 0u) && ((ctl & kCntpCtlIstatus) != 0u);
}

bool Arm64GenericTimer::HandleIrq(u64* out_now_ticks)
{
    if (!IsIrqPending())
    {
        return false;
    }
    const u64 now = ops.read_cntpct(ops.ctx);
    ops.write_cntp_ctl(ops.ctx, kCntpCtlImask);
    ++irq_count;
    if (out_now_ticks != nullptr)
    {
        *out_now_ticks = now;
    }
    return true;
}

u64 Arm64GenericTimer::IrqCount() const
{
    return irq_count;
}

void Aarch64CoreSelfTest()
{
    if (!RunGicSelfTest())
    {
        EmitFail("gicv3");
        return;
    }
    if (!RunMmuSelfTest())
    {
        EmitFail("mmu_arm64");
        return;
    }
    if (!RunTimerSelfTest())
    {
        EmitFail("timer_arm64");
        return;
    }

    arch::SerialWrite("[aarch64-core-selftest] PASS (gicv3 + mmu_arm64 + timer_arm64)\n");
}

} // namespace duetos::arch::aarch64
