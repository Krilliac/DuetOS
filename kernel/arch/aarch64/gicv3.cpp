#include "arch/aarch64/gicv3.h"

namespace duetos::arch::aarch64
{

namespace
{

u32 ReadReg32(const GicRegOps& ops, u64 base, u32 offset)
{
    return ops.read32(ops.ctx, base, offset);
}

void WriteReg32(const GicRegOps& ops, u64 base, u32 offset, u32 value)
{
    ops.write32(ops.ctx, base, offset, value);
}

u64 ReadReg64(const GicRegOps& ops, u64 base, u32 offset)
{
    if (ops.read64 != nullptr)
    {
        return ops.read64(ops.ctx, base, offset);
    }
    const u64 lo = static_cast<u64>(ops.read32(ops.ctx, base, offset));
    const u64 hi = static_cast<u64>(ops.read32(ops.ctx, base, offset + 4u));
    return lo | (hi << 32u);
}

void WriteReg64(const GicRegOps& ops, u64 base, u32 offset, u64 value)
{
    if (ops.write64 != nullptr)
    {
        ops.write64(ops.ctx, base, offset, value);
        return;
    }
    ops.write32(ops.ctx, base, offset, static_cast<u32>(value & 0xFFFFFFFFULL));
    ops.write32(ops.ctx, base, offset + 4u, static_cast<u32>(value >> 32u));
}

bool HasBasicOps(const GicRegOps& ops)
{
    return ops.read32 != nullptr && ops.write32 != nullptr;
}

} // namespace

IntIdClass ClassifyIntId(u32 intid)
{
    if (intid <= kIntIdSgiMax)
    {
        return IntIdClass::kSgi;
    }
    if (intid <= kIntIdPpiMax)
    {
        return IntIdClass::kPpi;
    }
    if (intid <= kIntIdSpiMax)
    {
        return IntIdClass::kSpi;
    }
    if (intid <= kIntIdSpurious)
    {
        return IntIdClass::kSpecial;
    }
    return IntIdClass::kInvalid;
}

bool IsValidInterruptIntId(u32 intid, u32 max_spi_intid)
{
    const IntIdClass cls = ClassifyIntId(intid);
    if (cls == IntIdClass::kSgi || cls == IntIdClass::kPpi)
    {
        return true;
    }
    if (cls == IntIdClass::kSpi)
    {
        const u32 capped = (max_spi_intid > kIntIdSpiMax) ? kIntIdSpiMax : max_spi_intid;
        return intid <= capped;
    }
    return false;
}

u32 ComputeMaxSpiIntId(u32 gicd_typer)
{
    const u32 it_lines = gicd_typer & gicd::kTyperItLinesMask;
    const u32 total = 32u * (it_lines + 1u);
    const u32 clamped = (total > (kIntIdSpiMax + 1u)) ? (kIntIdSpiMax + 1u) : total;
    return clamped - 1u;
}

u64 EncodeIrouter(CpuAffinity affinity, bool irm_1ofn)
{
    u64 reg = static_cast<u64>(affinity.aff0);
    reg |= static_cast<u64>(affinity.aff1) << 8u;
    reg |= static_cast<u64>(affinity.aff2) << 16u;
    reg |= static_cast<u64>(affinity.aff3) << 32u;
    if (irm_1ofn)
    {
        reg |= gicd::kIrouterIrm;
    }
    return reg;
}

CpuAffinity DecodeIrouter(u64 irouter, bool* out_irm)
{
    CpuAffinity aff{};
    aff.aff0 = static_cast<u8>(irouter & 0xFFULL);
    aff.aff1 = static_cast<u8>((irouter >> 8u) & 0xFFULL);
    aff.aff2 = static_cast<u8>((irouter >> 16u) & 0xFFULL);
    aff.aff3 = static_cast<u8>((irouter >> 32u) & 0xFFULL);
    if (out_irm != nullptr)
    {
        *out_irm = (irouter & gicd::kIrouterIrm) != 0u;
    }
    return aff;
}

CpuAffinity DecodeMpidrAffinity(u64 mpidr_el1)
{
    CpuAffinity aff{};
    aff.aff0 = static_cast<u8>(mpidr_el1 & 0xFFULL);
    aff.aff1 = static_cast<u8>((mpidr_el1 >> 8u) & 0xFFULL);
    aff.aff2 = static_cast<u8>((mpidr_el1 >> 16u) & 0xFFULL);
    aff.aff3 = static_cast<u8>((mpidr_el1 >> 32u) & 0xFFULL);
    return aff;
}

bool EncodeSgi1r(const Sgi1Request& req, u64* out_reg)
{
    if (out_reg == nullptr)
    {
        return false;
    }
    if (static_cast<u32>(req.intid) > kIntIdSgiMax || static_cast<u32>(req.rs) > 15u)
    {
        return false;
    }
    if (!req.irm_all_other_pes && static_cast<u32>(req.target_list) == 0u)
    {
        return false;
    }

    u64 reg = 0u;
    reg |= static_cast<u64>(static_cast<u32>(req.intid) & 0x0Fu) << 24u;
    if (req.irm_all_other_pes)
    {
        reg |= (1ULL << 40u);
    }
    else
    {
        reg |= static_cast<u64>(req.target_list);
        reg |= static_cast<u64>(req.aff1) << 16u;
        reg |= static_cast<u64>(req.aff2) << 32u;
        reg |= static_cast<u64>(static_cast<u32>(req.rs) & 0x0Fu) << 44u;
        reg |= static_cast<u64>(req.aff3) << 48u;
    }

    *out_reg = reg;
    return true;
}

Sgi1Request DecodeSgi1r(u64 reg)
{
    Sgi1Request req{};
    req.target_list = static_cast<u16>(reg & 0xFFFFULL);
    req.aff1 = static_cast<u8>((reg >> 16u) & 0xFFULL);
    req.intid = static_cast<u8>((reg >> 24u) & 0x0FULL);
    req.aff2 = static_cast<u8>((reg >> 32u) & 0xFFULL);
    req.irm_all_other_pes = ((reg >> 40u) & 1ULL) != 0u;
    req.rs = static_cast<u8>((reg >> 44u) & 0x0FULL);
    req.aff3 = static_cast<u8>((reg >> 48u) & 0xFFULL);
    return req;
}

GicStatus GicV3State::WaitDistributorRwp() const
{
    if (!HasBasicOps(ops))
    {
        return GicStatus::kNotInitialized;
    }
    const u32 budget = (poll_limit == 0u) ? 1u : poll_limit;
    for (u32 i = 0u; i < budget; ++i)
    {
        if ((ReadReg32(ops, gicd_base, gicd::kCtlr) & gicd::kCtlrRwp) == 0u)
        {
            return GicStatus::kOk;
        }
    }
    return GicStatus::kRwpTimeout;
}

GicStatus GicV3State::WaitRedistributorRwp() const
{
    if (!HasBasicOps(ops))
    {
        return GicStatus::kNotInitialized;
    }
    const u32 budget = (poll_limit == 0u) ? 1u : poll_limit;
    for (u32 i = 0u; i < budget; ++i)
    {
        if ((ReadReg32(ops, gicr_base, gicr::kCtlr) & gicr::kCtlrRwp) == 0u)
        {
            return GicStatus::kOk;
        }
    }
    return GicStatus::kRwpTimeout;
}

GicStatus GicV3State::InitDistributor(const GicRegOps& reg_ops, u64 dist_base, u32 max_polls)
{
    if (!HasBasicOps(reg_ops) || max_polls == 0u)
    {
        return GicStatus::kInvalidArg;
    }

    ops = reg_ops;
    gicd_base = dist_base;
    poll_limit = max_polls;
    dist_initialized = false;

    const u32 typer = ReadReg32(ops, gicd_base, gicd::kTyper);
    it_lines_number = typer & gicd::kTyperItLinesMask;
    max_spi_intid = ComputeMaxSpiIntId(typer);

    // Disable distributor before configuring SPI banks.
    WriteReg32(ops, gicd_base, gicd::kCtlr, 0u);
    GicStatus st = WaitDistributorRwp();
    if (st != GicStatus::kOk)
    {
        return st;
    }

    // Configure SPI banks (INTIDs 32..max_spi_intid) for Group 1 NS, disabled, level-sensitive.
    if (max_spi_intid >= kIntIdSpiMin)
    {
        const u32 max_bank = max_spi_intid / 32u;
        for (u32 bank = 1u; bank <= max_bank; ++bank)
        {
            const u32 bank_off = bank * 4u;
            WriteReg32(ops, gicd_base, gicd::kIcenablerBase + bank_off, 0xFFFFFFFFu);
            WriteReg32(ops, gicd_base, gicd::kIcpendrBase + bank_off, 0xFFFFFFFFu);
            WriteReg32(ops, gicd_base, gicd::kIcactiverBase + bank_off, 0xFFFFFFFFu);
            WriteReg32(ops, gicd_base, gicd::kIgrouprBase + bank_off, 0xFFFFFFFFu);
        }

        const u32 default_prio_word =
            static_cast<u32>(kGicDefaultPriority) | (static_cast<u32>(kGicDefaultPriority) << 8u) |
            (static_cast<u32>(kGicDefaultPriority) << 16u) | (static_cast<u32>(kGicDefaultPriority) << 24u);
        const u32 first_prio_word = kIntIdSpiMin / 4u;
        const u32 last_prio_word = max_spi_intid / 4u;
        for (u32 w = first_prio_word; w <= last_prio_word; ++w)
        {
            WriteReg32(ops, gicd_base, gicd::kIpriorityrBase + w * 4u, default_prio_word);
        }

        const u32 first_cfg_word = kIntIdSpiMin / 16u;
        const u32 last_cfg_word = max_spi_intid / 16u;
        for (u32 w = first_cfg_word; w <= last_cfg_word; ++w)
        {
            WriteReg32(ops, gicd_base, gicd::kIcfgrBase + w * 4u, 0u);
        }
    }

    st = WaitDistributorRwp();
    if (st != GicStatus::kOk)
    {
        return st;
    }

    // Enable Non-Secure Affinity Routing and Group 1 Non-Secure interrupts.
    WriteReg32(ops, gicd_base, gicd::kCtlr, gicd::kCtlrAreNs | gicd::kCtlrEnableGrp1Ns);
    st = WaitDistributorRwp();
    if (st != GicStatus::kOk)
    {
        return st;
    }

    dist_initialized = true;
    return GicStatus::kOk;
}

GicStatus GicV3State::InitRedistributor(u64 redist_base)
{
    if (!HasBasicOps(ops))
    {
        return GicStatus::kNotInitialized;
    }
    return InitRedistributor(ops, redist_base, poll_limit);
}

GicStatus GicV3State::InitRedistributor(const GicRegOps& reg_ops, u64 redist_base, u32 max_polls)
{
    if (!HasBasicOps(reg_ops) || max_polls == 0u)
    {
        return GicStatus::kInvalidArg;
    }

    ops = reg_ops;
    gicr_base = redist_base;
    poll_limit = max_polls;
    redist_initialized = false;

    // Wake the redistributor: clear ProcessorSleep and wait for ChildrenAsleep to drop.
    u32 waker = ReadReg32(ops, gicr_base, gicr::kWaker);
    waker &= ~gicr::kWakerProcessorSleep;
    WriteReg32(ops, gicr_base, gicr::kWaker, waker);

    bool awake = false;
    for (u32 i = 0u; i < poll_limit; ++i)
    {
        if ((ReadReg32(ops, gicr_base, gicr::kWaker) & gicr::kWakerChildrenAsleep) == 0u)
        {
            awake = true;
            break;
        }
    }
    if (!awake)
    {
        return GicStatus::kWakerTimeout;
    }

    // Configure SGI/PPI frame (INTIDs 0..31) for Group 1 NS, disabled, default priority.
    WriteReg32(ops, gicr_base, gicr::kIcenabler0, 0xFFFFFFFFu);
    WriteReg32(ops, gicr_base, gicr::kIcpendr0, 0xFFFFFFFFu);
    WriteReg32(ops, gicr_base, gicr::kIcactiver0, 0xFFFFFFFFu);
    WriteReg32(ops, gicr_base, gicr::kIgroupr0, 0xFFFFFFFFu);

    const u32 default_prio_word =
        static_cast<u32>(kGicDefaultPriority) | (static_cast<u32>(kGicDefaultPriority) << 8u) |
        (static_cast<u32>(kGicDefaultPriority) << 16u) | (static_cast<u32>(kGicDefaultPriority) << 24u);
    for (u32 w = 0u; w < 8u; ++w)
    {
        WriteReg32(ops, gicr_base, gicr::kIpriorityrBase + w * 4u, default_prio_word);
    }

    const GicStatus st = WaitRedistributorRwp();
    if (st != GicStatus::kOk)
    {
        return st;
    }

    redist_initialized = true;
    return GicStatus::kOk;
}

GicStatus GicV3State::ConfigureInt(u32 intid, u8 priority, TriggerMode trigger, bool group1_ns)
{
    const IntIdClass cls = ClassifyIntId(intid);
    if (cls == IntIdClass::kSpecial || cls == IntIdClass::kInvalid)
    {
        return GicStatus::kInvalidIntId;
    }

    if (cls == IntIdClass::kSgi || cls == IntIdClass::kPpi)
    {
        if (!redist_initialized)
        {
            return GicStatus::kNotInitialized;
        }
        if (cls == IntIdClass::kSgi && trigger == TriggerMode::kLevel)
        {
            // GICv3 SGIs are architecturally edge-triggered only.
            return GicStatus::kUnsupportedOperation;
        }

        const u32 bit_mask = 1u << intid;
        u32 igroup = ReadReg32(ops, gicr_base, gicr::kIgroupr0);
        if (group1_ns)
        {
            igroup |= bit_mask;
        }
        else
        {
            igroup &= ~bit_mask;
        }
        WriteReg32(ops, gicr_base, gicr::kIgroupr0, igroup);

        const u32 prio_off = GicrIpriorityrWordOffset(intid);
        const u32 shift = (intid % 4u) * 8u;
        u32 prio_word = ReadReg32(ops, gicr_base, prio_off);
        prio_word &= ~(0xFFu << shift);
        prio_word |= static_cast<u32>(priority) << shift;
        WriteReg32(ops, gicr_base, prio_off, prio_word);

        if (cls == IntIdClass::kPpi)
        {
            const u32 cfg_bit = 1u << (((intid - kIntIdPpiMin) * 2u) + 1u);
            u32 icfgr1 = ReadReg32(ops, gicr_base, gicr::kIcfgr1);
            if (trigger == TriggerMode::kEdge)
            {
                icfgr1 |= cfg_bit;
            }
            else
            {
                icfgr1 &= ~cfg_bit;
            }
            WriteReg32(ops, gicr_base, gicr::kIcfgr1, icfgr1);
        }

        return GicStatus::kOk;
    }

    // SPI (32..max_spi_intid).
    if (!dist_initialized)
    {
        return GicStatus::kNotInitialized;
    }
    if (!IsValidInterruptIntId(intid, max_spi_intid))
    {
        return GicStatus::kInvalidIntId;
    }

    const u32 group_off = GicdIgrouprOffset(intid);
    const u32 group_bit = 1u << (intid % 32u);
    u32 igroup = ReadReg32(ops, gicd_base, group_off);
    if (group1_ns)
    {
        igroup |= group_bit;
    }
    else
    {
        igroup &= ~group_bit;
    }
    WriteReg32(ops, gicd_base, group_off, igroup);

    const u32 prio_off = GicdIpriorityrWordOffset(intid);
    const u32 prio_shift = (intid % 4u) * 8u;
    u32 prio_word = ReadReg32(ops, gicd_base, prio_off);
    prio_word &= ~(0xFFu << prio_shift);
    prio_word |= static_cast<u32>(priority) << prio_shift;
    WriteReg32(ops, gicd_base, prio_off, prio_word);

    const u32 cfg_off = GicdIcfgrOffset(intid);
    const u32 cfg_bit = 1u << (((intid % 16u) * 2u) + 1u);
    u32 icfgr = ReadReg32(ops, gicd_base, cfg_off);
    if (trigger == TriggerMode::kEdge)
    {
        icfgr |= cfg_bit;
    }
    else
    {
        icfgr &= ~cfg_bit;
    }
    WriteReg32(ops, gicd_base, cfg_off, icfgr);

    return GicStatus::kOk;
}

GicStatus GicV3State::SetEnabled(u32 intid, bool enable)
{
    const IntIdClass cls = ClassifyIntId(intid);
    if (cls == IntIdClass::kSpecial || cls == IntIdClass::kInvalid)
    {
        return GicStatus::kInvalidIntId;
    }

    if (cls == IntIdClass::kSgi || cls == IntIdClass::kPpi)
    {
        if (!redist_initialized)
        {
            return GicStatus::kNotInitialized;
        }
        const u32 bit = 1u << intid;
        WriteReg32(ops, gicr_base, enable ? gicr::kIsenabler0 : gicr::kIcenabler0, bit);
        return enable ? GicStatus::kOk : WaitRedistributorRwp();
    }

    if (!dist_initialized)
    {
        return GicStatus::kNotInitialized;
    }
    if (!IsValidInterruptIntId(intid, max_spi_intid))
    {
        return GicStatus::kInvalidIntId;
    }
    const u32 off = enable ? GicdIsenablerOffset(intid) : GicdIcenablerOffset(intid);
    WriteReg32(ops, gicd_base, off, 1u << (intid % 32u));
    return enable ? GicStatus::kOk : WaitDistributorRwp();
}

GicStatus GicV3State::SetSpiRoute(u32 intid, CpuAffinity target, bool irm_1ofn)
{
    if (!dist_initialized)
    {
        return GicStatus::kNotInitialized;
    }
    if (ClassifyIntId(intid) != IntIdClass::kSpi || !IsValidInterruptIntId(intid, max_spi_intid))
    {
        return GicStatus::kInvalidIntId;
    }
    WriteReg64(ops, gicd_base, GicdIrouterOffset(intid), EncodeIrouter(target, irm_1ofn));
    return GicStatus::kOk;
}

GicStatus GicV3State::ReadSpiRoute(u32 intid, CpuAffinity* out_target, bool* out_irm) const
{
    if (out_target == nullptr)
    {
        return GicStatus::kInvalidArg;
    }
    if (!dist_initialized)
    {
        return GicStatus::kNotInitialized;
    }
    if (ClassifyIntId(intid) != IntIdClass::kSpi || !IsValidInterruptIntId(intid, max_spi_intid))
    {
        return GicStatus::kInvalidIntId;
    }
    const u64 raw = ReadReg64(ops, gicd_base, GicdIrouterOffset(intid));
    *out_target = DecodeIrouter(raw, out_irm);
    return GicStatus::kOk;
}

GicStatus GicV3State::BuildSgi(u8 intid, CpuAffinity target, bool irm_all_other_pes, u64* out_sgi1r) const
{
    if (out_sgi1r == nullptr)
    {
        return GicStatus::kInvalidArg;
    }
    if (static_cast<u32>(intid) > kIntIdSgiMax)
    {
        return GicStatus::kInvalidIntId;
    }

    Sgi1Request req{};
    req.intid = intid;
    req.irm_all_other_pes = irm_all_other_pes;
    if (!irm_all_other_pes)
    {
        req.aff3 = target.aff3;
        req.aff2 = target.aff2;
        req.aff1 = target.aff1;
        req.rs = static_cast<u8>((static_cast<u32>(target.aff0) >> 4u) & 0x0Fu);
        req.target_list = static_cast<u16>(1u << (static_cast<u32>(target.aff0) & 0x0Fu));
    }

    return EncodeSgi1r(req, out_sgi1r) ? GicStatus::kOk : GicStatus::kInvalidArg;
}

} // namespace duetos::arch::aarch64
