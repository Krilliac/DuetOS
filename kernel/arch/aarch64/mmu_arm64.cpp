#include "arch/aarch64/mmu_arm64.h"

namespace duetos::arch::aarch64
{

static_assert(kArm64PoolPages == 64u, "Arm64MmuMapper alloc_bitmap requires 64 pool pages");

namespace
{

bool IsValidPhysAddr(u64 pa, u64 align_mask)
{
    return (pa < kArm64MaxPhysAddr) && ((pa & align_mask) == 0u);
}

u64 EncodeLeafAttrs(const PageAttrs& attrs)
{
    u64 bits = 0u;
    bits |= (static_cast<u64>(attrs.attr_idx) & 0x7ULL) << kDescAttrIndxShift;
    if (attrs.non_secure)
    {
        bits |= kDescNsBit;
    }
    bits |= (static_cast<u64>(attrs.ap) & 0x3ULL) << kDescApShift;
    bits |= (static_cast<u64>(attrs.shareability) & 0x3ULL) << kDescShShift;
    if (attrs.access_flag)
    {
        bits |= kDescAfBit;
    }
    if (attrs.non_global)
    {
        bits |= kDescNgBit;
    }
    if (attrs.pxn)
    {
        bits |= kDescPxnBit;
    }
    if (attrs.uxn)
    {
        bits |= kDescUxnBit;
    }
    return bits;
}

bool AllocTablePage(Arm64MmuMapper& mapper, u32* out_idx)
{
    for (u32 i = 0u; i < kArm64PoolPages; ++i)
    {
        const u64 bit = 1ULL << i;
        if ((mapper.alloc_bitmap & bit) == 0u)
        {
            mapper.alloc_bitmap |= bit;
            for (u32 e = 0u; e < kArm64EntriesPerTable; ++e)
            {
                mapper.tables[i][e] = 0u;
            }
            *out_idx = i;
            return true;
        }
    }
    return false;
}

void FreeTablePage(Arm64MmuMapper& mapper, u32 idx)
{
    if (idx < kArm64PoolPages)
    {
        mapper.alloc_bitmap &= ~(1ULL << idx);
    }
}

u64 TableIndexToPa(const Arm64MmuMapper& mapper, u32 idx)
{
    return mapper.pool_base_pa + static_cast<u64>(idx) * kArm64PageSize;
}

bool TablePaToIndex(const Arm64MmuMapper& mapper, u64 pa, u32* out_idx)
{
    if ((pa & kArm64PageMask) != 0u || pa < mapper.pool_base_pa)
    {
        return false;
    }
    const u64 offset = pa - mapper.pool_base_pa;
    const u64 idx = offset >> kArm64PageShift;
    if (idx >= kArm64PoolPages)
    {
        return false;
    }
    if ((mapper.alloc_bitmap & (1ULL << idx)) == 0u)
    {
        return false;
    }
    *out_idx = static_cast<u32>(idx);
    return true;
}

bool CheckPermission(const PageAttrs& attrs, AccessType access, ExecLevel el)
{
    if (!attrs.access_flag)
    {
        return false;
    }

    if (el == ExecLevel::kEl0)
    {
        const bool el0_readable = (attrs.ap == AccessPerm::kEl1RwEl0Rw) || (attrs.ap == AccessPerm::kEl1RoEl0Ro);
        const bool el0_writable = (attrs.ap == AccessPerm::kEl1RwEl0Rw);
        switch (access)
        {
        case AccessType::kRead:
            return el0_readable;
        case AccessType::kWrite:
            return el0_writable;
        case AccessType::kExecute:
            return el0_readable && !attrs.uxn;
        default:
            return false;
        }
    }

    // EL1 access checks.
    const bool el1_writable = (attrs.ap == AccessPerm::kEl1RwEl0None) || (attrs.ap == AccessPerm::kEl1RwEl0Rw);
    switch (access)
    {
    case AccessType::kRead:
        return true;
    case AccessType::kWrite:
        return el1_writable;
    case AccessType::kExecute:
        // ARMv8-A rule: any region writable at EL0 is implicitly PXN at EL1.
        if (attrs.ap == AccessPerm::kEl1RwEl0Rw)
        {
            return false;
        }
        return !attrs.pxn;
    default:
        return false;
    }
}

MmuStatus EnsureNextTable(Arm64MmuMapper& mapper, u32 parent_idx, u32 entry_idx, u32* out_child_idx,
                          bool* out_allocated)
{
    *out_allocated = false;
    const u64 entry = mapper.tables[parent_idx][entry_idx];
    const u64 type = entry & kDescTypeMask;
    if (type == kDescInvalid)
    {
        u32 child_idx = 0u;
        if (!AllocTablePage(mapper, &child_idx))
        {
            return MmuStatus::kOutOfTablePages;
        }
        u64 table_desc = 0u;
        const MmuStatus st = MakeTableDesc(TableIndexToPa(mapper, child_idx), &table_desc);
        if (st != MmuStatus::kOk)
        {
            FreeTablePage(mapper, child_idx);
            return st;
        }
        mapper.tables[parent_idx][entry_idx] = table_desc;
        *out_child_idx = child_idx;
        *out_allocated = true;
        return MmuStatus::kOk;
    }
    if (type == kDescTable)
    {
        u32 child_idx = 0u;
        if (!TablePaToIndex(mapper, entry & kArm64TableOaMask, &child_idx))
        {
            return MmuStatus::kTranslationFault;
        }
        *out_child_idx = child_idx;
        return MmuStatus::kOk;
    }
    // An existing block descriptor already covers this range.
    return MmuStatus::kAlreadyMapped;
}

} // namespace

TtbrSelect ClassifyVaTtbr(u64 va)
{
    const u64 top16 = va >> 48u;
    if (top16 == 0x0000ULL)
    {
        return TtbrSelect::kTtbr0;
    }
    if (top16 == 0xFFFFULL)
    {
        return TtbrSelect::kTtbr1;
    }
    return TtbrSelect::kInvalid;
}

MairConfig DefaultMairConfig()
{
    MairConfig cfg{};
    cfg.attr[0] = kMairAttrDevicenGnRnE;
    cfg.attr[1] = kMairAttrNormalNc;
    cfg.attr[2] = kMairAttrNormalWbWa;
    cfg.attr[3] = kMairAttrDevicenGnRE;
    cfg.attr[4] = 0u;
    cfg.attr[5] = 0u;
    cfg.attr[6] = 0u;
    cfg.attr[7] = 0u;
    return cfg;
}

u64 BuildMairEl1(const MairConfig& cfg)
{
    u64 mair = 0u;
    for (u32 i = 0u; i < 8u; ++i)
    {
        mair |= static_cast<u64>(cfg.attr[i]) << (i * 8u);
    }
    return mair;
}

u64 BuildDefaultMairEl1()
{
    return BuildMairEl1(DefaultMairConfig());
}

bool BuildTcrEl1(const TcrConfig& cfg, u64* out_tcr)
{
    if (out_tcr == nullptr)
    {
        return false;
    }
    if (static_cast<u32>(cfg.t0sz) < 16u || static_cast<u32>(cfg.t0sz) > 39u || static_cast<u32>(cfg.t1sz) < 16u ||
        static_cast<u32>(cfg.t1sz) > 39u)
    {
        return false;
    }
    if (static_cast<u8>(cfg.ips) > static_cast<u8>(TcrIps::k48Bit))
    {
        return false;
    }

    u64 tcr = 0u;
    tcr |= static_cast<u64>(static_cast<u32>(cfg.t0sz) & 0x3Fu);
    if (cfg.epd0)
    {
        tcr |= (1ULL << 7u);
    }
    tcr |= (static_cast<u64>(cfg.irgn0) & 0x3ULL) << 8u;
    tcr |= (static_cast<u64>(cfg.orgn0) & 0x3ULL) << 10u;
    tcr |= (static_cast<u64>(cfg.sh0) & 0x3ULL) << 12u;
    tcr |= (static_cast<u64>(cfg.tg0) & 0x3ULL) << 14u;

    tcr |= static_cast<u64>(static_cast<u32>(cfg.t1sz) & 0x3Fu) << 16u;
    if (cfg.epd1)
    {
        tcr |= (1ULL << 23u);
    }
    tcr |= (static_cast<u64>(cfg.irgn1) & 0x3ULL) << 24u;
    tcr |= (static_cast<u64>(cfg.orgn1) & 0x3ULL) << 26u;
    tcr |= (static_cast<u64>(cfg.sh1) & 0x3ULL) << 28u;
    tcr |= (static_cast<u64>(cfg.tg1) & 0x3ULL) << 30u;

    tcr |= (static_cast<u64>(cfg.ips) & 0x7ULL) << 32u;
    if (cfg.asid_16bit)
    {
        tcr |= (1ULL << 36u);
    }

    *out_tcr = tcr;
    return true;
}

u64 BuildDefaultTcrEl1()
{
    TcrConfig cfg{};
    u64 tcr = 0u;
    (void)BuildTcrEl1(cfg, &tcr);
    return tcr;
}

bool IsWritableAccessPerm(AccessPerm ap)
{
    return (ap == AccessPerm::kEl1RwEl0None) || (ap == AccessPerm::kEl1RwEl0Rw);
}

bool ViolatesWx(const PageAttrs& attrs)
{
    return IsWritableAccessPerm(attrs.ap) && (!attrs.pxn || !attrs.uxn);
}

PageAttrs DecodeLeafAttrs(u64 desc)
{
    PageAttrs attrs{};
    attrs.attr_idx = static_cast<MairIndex>((desc >> kDescAttrIndxShift) & 0x7ULL);
    attrs.non_secure = (desc & kDescNsBit) != 0u;
    attrs.ap = static_cast<AccessPerm>((desc >> kDescApShift) & 0x3ULL);
    attrs.shareability = static_cast<TcrShareability>((desc >> kDescShShift) & 0x3ULL);
    attrs.access_flag = (desc & kDescAfBit) != 0u;
    attrs.non_global = (desc & kDescNgBit) != 0u;
    attrs.pxn = (desc & kDescPxnBit) != 0u;
    attrs.uxn = (desc & kDescUxnBit) != 0u;
    return attrs;
}

MmuStatus MakeTableDesc(u64 next_table_pa, u64* out_desc)
{
    if (out_desc == nullptr)
    {
        return MmuStatus::kInvalidArg;
    }
    if (!IsValidPhysAddr(next_table_pa, kArm64PageMask))
    {
        return MmuStatus::kAlignmentFault;
    }
    *out_desc = (next_table_pa & kArm64TableOaMask) | kDescTable;
    return MmuStatus::kOk;
}

MmuStatus MakeBlockDesc1G(u64 phys_addr, const PageAttrs& attrs, u64* out_desc)
{
    if (out_desc == nullptr)
    {
        return MmuStatus::kInvalidArg;
    }
    if (!IsValidPhysAddr(phys_addr, kArm64Block1GMask))
    {
        return MmuStatus::kAlignmentFault;
    }
    if (ViolatesWx(attrs))
    {
        return MmuStatus::kWxViolation;
    }
    *out_desc = (phys_addr & kArm64Block1GOaMask) | EncodeLeafAttrs(attrs) | kDescBlock;
    return MmuStatus::kOk;
}

MmuStatus MakeBlockDesc2M(u64 phys_addr, const PageAttrs& attrs, u64* out_desc)
{
    if (out_desc == nullptr)
    {
        return MmuStatus::kInvalidArg;
    }
    if (!IsValidPhysAddr(phys_addr, kArm64Block2MMask))
    {
        return MmuStatus::kAlignmentFault;
    }
    if (ViolatesWx(attrs))
    {
        return MmuStatus::kWxViolation;
    }
    *out_desc = (phys_addr & kArm64Block2MOaMask) | EncodeLeafAttrs(attrs) | kDescBlock;
    return MmuStatus::kOk;
}

MmuStatus MakePageDesc4K(u64 phys_addr, const PageAttrs& attrs, u64* out_desc)
{
    if (out_desc == nullptr)
    {
        return MmuStatus::kInvalidArg;
    }
    if (!IsValidPhysAddr(phys_addr, kArm64PageMask))
    {
        return MmuStatus::kAlignmentFault;
    }
    if (ViolatesWx(attrs))
    {
        return MmuStatus::kWxViolation;
    }
    *out_desc = (phys_addr & kArm64TableOaMask) | EncodeLeafAttrs(attrs) | kDescPage;
    return MmuStatus::kOk;
}

MmuStatus Arm64MmuMapper::Init(u64 base_pa)
{
    const u64 pool_bytes = static_cast<u64>(kArm64PoolPages) * kArm64PageSize;
    if ((base_pa & kArm64PageMask) != 0u || base_pa >= kArm64MaxPhysAddr || (kArm64MaxPhysAddr - base_pa) < pool_bytes)
    {
        return MmuStatus::kAlignmentFault;
    }

    pool_base_pa = base_pa;
    alloc_bitmap = 0u;
    mair_el1 = BuildDefaultMairEl1();
    tcr_el1 = BuildDefaultTcrEl1();
    ttbr0_root_idx = 0u;
    ttbr1_root_idx = 0u;
    initialized = false;

    if (!AllocTablePage(*this, &ttbr0_root_idx) || !AllocTablePage(*this, &ttbr1_root_idx))
    {
        return MmuStatus::kOutOfTablePages;
    }

    initialized = true;
    return MmuStatus::kOk;
}

u64 Arm64MmuMapper::Ttbr0El1() const
{
    return initialized ? TableIndexToPa(*this, ttbr0_root_idx) : 0u;
}

u64 Arm64MmuMapper::Ttbr1El1() const
{
    return initialized ? TableIndexToPa(*this, ttbr1_root_idx) : 0u;
}

u32 Arm64MmuMapper::UsedTablePages() const
{
    u32 count = 0u;
    u64 bits = alloc_bitmap;
    while (bits != 0u)
    {
        count += static_cast<u32>(bits & 1ULL);
        bits >>= 1u;
    }
    return count;
}

u32 Arm64MmuMapper::FreeTablePages() const
{
    return kArm64PoolPages - UsedTablePages();
}

MmuStatus Arm64MmuMapper::Map4K(u64 va, u64 pa, const PageAttrs& attrs)
{
    if (!initialized)
    {
        return MmuStatus::kTranslationFault;
    }
    if ((va & kArm64PageMask) != 0u)
    {
        return MmuStatus::kAlignmentFault;
    }
    const TtbrSelect ttbr = ClassifyVaTtbr(va);
    if (ttbr == TtbrSelect::kInvalid)
    {
        return MmuStatus::kTranslationFault;
    }

    u64 leaf_desc = 0u;
    MmuStatus st = MakePageDesc4K(pa, attrs, &leaf_desc);
    if (st != MmuStatus::kOk)
    {
        return st;
    }

    const u32 l0_idx = (ttbr == TtbrSelect::kTtbr0) ? ttbr0_root_idx : ttbr1_root_idx;
    const u32 i0 = VaL0Index(va);
    const u32 i1 = VaL1Index(va);
    const u32 i2 = VaL2Index(va);
    const u32 i3 = VaL3Index(va);

    u32 l1_idx = 0u;
    bool alloc_l1 = false;
    st = EnsureNextTable(*this, l0_idx, i0, &l1_idx, &alloc_l1);
    if (st != MmuStatus::kOk)
    {
        return st;
    }

    u32 l2_idx = 0u;
    bool alloc_l2 = false;
    st = EnsureNextTable(*this, l1_idx, i1, &l2_idx, &alloc_l2);
    if (st != MmuStatus::kOk)
    {
        if (alloc_l1)
        {
            tables[l0_idx][i0] = 0u;
            FreeTablePage(*this, l1_idx);
        }
        return st;
    }

    u32 l3_idx = 0u;
    bool alloc_l3 = false;
    st = EnsureNextTable(*this, l2_idx, i2, &l3_idx, &alloc_l3);
    if (st != MmuStatus::kOk)
    {
        if (alloc_l2)
        {
            tables[l1_idx][i1] = 0u;
            FreeTablePage(*this, l2_idx);
        }
        if (alloc_l1)
        {
            tables[l0_idx][i0] = 0u;
            FreeTablePage(*this, l1_idx);
        }
        return st;
    }

    if ((tables[l3_idx][i3] & kDescTypeMask) != kDescInvalid)
    {
        return MmuStatus::kAlreadyMapped;
    }

    tables[l3_idx][i3] = leaf_desc;
    return MmuStatus::kOk;
}

MmuStatus Arm64MmuMapper::Map2M(u64 va, u64 pa, const PageAttrs& attrs)
{
    if (!initialized)
    {
        return MmuStatus::kTranslationFault;
    }
    if ((va & kArm64Block2MMask) != 0u)
    {
        return MmuStatus::kAlignmentFault;
    }
    const TtbrSelect ttbr = ClassifyVaTtbr(va);
    if (ttbr == TtbrSelect::kInvalid)
    {
        return MmuStatus::kTranslationFault;
    }

    u64 block_desc = 0u;
    MmuStatus st = MakeBlockDesc2M(pa, attrs, &block_desc);
    if (st != MmuStatus::kOk)
    {
        return st;
    }

    const u32 l0_idx = (ttbr == TtbrSelect::kTtbr0) ? ttbr0_root_idx : ttbr1_root_idx;
    const u32 i0 = VaL0Index(va);
    const u32 i1 = VaL1Index(va);
    const u32 i2 = VaL2Index(va);

    u32 l1_idx = 0u;
    bool alloc_l1 = false;
    st = EnsureNextTable(*this, l0_idx, i0, &l1_idx, &alloc_l1);
    if (st != MmuStatus::kOk)
    {
        return st;
    }

    u32 l2_idx = 0u;
    bool alloc_l2 = false;
    st = EnsureNextTable(*this, l1_idx, i1, &l2_idx, &alloc_l2);
    if (st != MmuStatus::kOk)
    {
        if (alloc_l1)
        {
            tables[l0_idx][i0] = 0u;
            FreeTablePage(*this, l1_idx);
        }
        return st;
    }

    if ((tables[l2_idx][i2] & kDescTypeMask) != kDescInvalid)
    {
        if (alloc_l2)
        {
            tables[l1_idx][i1] = 0u;
            FreeTablePage(*this, l2_idx);
        }
        if (alloc_l1)
        {
            tables[l0_idx][i0] = 0u;
            FreeTablePage(*this, l1_idx);
        }
        return MmuStatus::kAlreadyMapped;
    }

    tables[l2_idx][i2] = block_desc;
    return MmuStatus::kOk;
}

MmuStatus Arm64MmuMapper::Map1G(u64 va, u64 pa, const PageAttrs& attrs)
{
    if (!initialized)
    {
        return MmuStatus::kTranslationFault;
    }
    if ((va & kArm64Block1GMask) != 0u)
    {
        return MmuStatus::kAlignmentFault;
    }
    const TtbrSelect ttbr = ClassifyVaTtbr(va);
    if (ttbr == TtbrSelect::kInvalid)
    {
        return MmuStatus::kTranslationFault;
    }

    u64 block_desc = 0u;
    MmuStatus st = MakeBlockDesc1G(pa, attrs, &block_desc);
    if (st != MmuStatus::kOk)
    {
        return st;
    }

    const u32 l0_idx = (ttbr == TtbrSelect::kTtbr0) ? ttbr0_root_idx : ttbr1_root_idx;
    const u32 i0 = VaL0Index(va);
    const u32 i1 = VaL1Index(va);

    u32 l1_idx = 0u;
    bool alloc_l1 = false;
    st = EnsureNextTable(*this, l0_idx, i0, &l1_idx, &alloc_l1);
    if (st != MmuStatus::kOk)
    {
        return st;
    }

    if ((tables[l1_idx][i1] & kDescTypeMask) != kDescInvalid)
    {
        if (alloc_l1)
        {
            tables[l0_idx][i0] = 0u;
            FreeTablePage(*this, l1_idx);
        }
        return MmuStatus::kAlreadyMapped;
    }

    tables[l1_idx][i1] = block_desc;
    return MmuStatus::kOk;
}

MmuStatus Arm64MmuMapper::Unmap4K(u64 va)
{
    if (!initialized)
    {
        return MmuStatus::kTranslationFault;
    }
    if ((va & kArm64PageMask) != 0u)
    {
        return MmuStatus::kAlignmentFault;
    }
    const TtbrSelect ttbr = ClassifyVaTtbr(va);
    if (ttbr == TtbrSelect::kInvalid)
    {
        return MmuStatus::kTranslationFault;
    }

    const u32 l0_idx = (ttbr == TtbrSelect::kTtbr0) ? ttbr0_root_idx : ttbr1_root_idx;
    const u64 e0 = tables[l0_idx][VaL0Index(va)];
    if ((e0 & kDescTypeMask) != kDescTable)
    {
        return MmuStatus::kNotMapped;
    }
    u32 l1_idx = 0u;
    if (!TablePaToIndex(*this, e0 & kArm64TableOaMask, &l1_idx))
    {
        return MmuStatus::kTranslationFault;
    }

    const u64 e1 = tables[l1_idx][VaL1Index(va)];
    if ((e1 & kDescTypeMask) == kDescInvalid)
    {
        return MmuStatus::kNotMapped;
    }
    if ((e1 & kDescTypeMask) == kDescBlock)
    {
        return MmuStatus::kAlignmentFault;
    }
    u32 l2_idx = 0u;
    if (!TablePaToIndex(*this, e1 & kArm64TableOaMask, &l2_idx))
    {
        return MmuStatus::kTranslationFault;
    }

    const u64 e2 = tables[l2_idx][VaL2Index(va)];
    if ((e2 & kDescTypeMask) == kDescInvalid)
    {
        return MmuStatus::kNotMapped;
    }
    if ((e2 & kDescTypeMask) == kDescBlock)
    {
        return MmuStatus::kAlignmentFault;
    }
    u32 l3_idx = 0u;
    if (!TablePaToIndex(*this, e2 & kArm64TableOaMask, &l3_idx))
    {
        return MmuStatus::kTranslationFault;
    }

    const u32 i3 = VaL3Index(va);
    if ((tables[l3_idx][i3] & kDescTypeMask) != kDescPage)
    {
        return MmuStatus::kNotMapped;
    }

    tables[l3_idx][i3] = kDescInvalid;
    return MmuStatus::kOk;
}

TranslateResult Arm64MmuMapper::TranslateVa(u64 va, AccessType access, ExecLevel el, u32 access_size) const
{
    TranslateResult res{};
    if (access_size == 0u || (access_size & (access_size - 1u)) != 0u)
    {
        res.status = MmuStatus::kInvalidArg;
        return res;
    }
    if ((va & (static_cast<u64>(access_size) - 1ULL)) != 0u)
    {
        res.status = MmuStatus::kAlignmentFault;
        return res;
    }
    if (!initialized)
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 0u;
        return res;
    }

    res.ttbr = ClassifyVaTtbr(va);
    if (res.ttbr == TtbrSelect::kInvalid)
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 0u;
        return res;
    }

    // Level 0 walk.
    const u32 l0_idx = (res.ttbr == TtbrSelect::kTtbr0) ? ttbr0_root_idx : ttbr1_root_idx;
    const u64 e0 = tables[l0_idx][VaL0Index(va)];
    if ((e0 & kDescTypeMask) != kDescTable)
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 0u;
        return res;
    }
    u32 l1_idx = 0u;
    if (!TablePaToIndex(*this, e0 & kArm64TableOaMask, &l1_idx))
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 0u;
        return res;
    }

    // Level 1 walk (table or 1 GiB block).
    const u64 e1 = tables[l1_idx][VaL1Index(va)];
    const u64 t1 = e1 & kDescTypeMask;
    if (t1 == kDescBlock)
    {
        res.level = 1u;
        res.is_block_1g = true;
        res.leaf_desc = e1;
        res.attrs = DecodeLeafAttrs(e1);
        res.phys_addr = (e1 & kArm64Block1GOaMask) | (va & kArm64Block1GMask);
        res.status = CheckPermission(res.attrs, access, el) ? MmuStatus::kOk : MmuStatus::kPermissionFault;
        return res;
    }
    if (t1 != kDescTable)
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 1u;
        return res;
    }
    u32 l2_idx = 0u;
    if (!TablePaToIndex(*this, e1 & kArm64TableOaMask, &l2_idx))
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 1u;
        return res;
    }

    // Level 2 walk (table or 2 MiB block).
    const u64 e2 = tables[l2_idx][VaL2Index(va)];
    const u64 t2 = e2 & kDescTypeMask;
    if (t2 == kDescBlock)
    {
        res.level = 2u;
        res.is_block_2m = true;
        res.leaf_desc = e2;
        res.attrs = DecodeLeafAttrs(e2);
        res.phys_addr = (e2 & kArm64Block2MOaMask) | (va & kArm64Block2MMask);
        res.status = CheckPermission(res.attrs, access, el) ? MmuStatus::kOk : MmuStatus::kPermissionFault;
        return res;
    }
    if (t2 != kDescTable)
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 2u;
        return res;
    }
    u32 l3_idx = 0u;
    if (!TablePaToIndex(*this, e2 & kArm64TableOaMask, &l3_idx))
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 2u;
        return res;
    }

    // Level 3 walk (4 KiB page).
    const u64 e3 = tables[l3_idx][VaL3Index(va)];
    if ((e3 & kDescTypeMask) != kDescPage)
    {
        res.status = MmuStatus::kTranslationFault;
        res.level = 3u;
        return res;
    }

    res.level = 3u;
    res.leaf_desc = e3;
    res.attrs = DecodeLeafAttrs(e3);
    res.phys_addr = (e3 & kArm64TableOaMask) | (va & kArm64PageMask);
    res.status = CheckPermission(res.attrs, access, el) ? MmuStatus::kOk : MmuStatus::kPermissionFault;
    return res;
}

} // namespace duetos::arch::aarch64
