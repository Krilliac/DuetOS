#include "virt/ept_npt.h"

namespace duetos::virt
{

namespace
{

inline constexpr u64 kPageOffset4KMask = kEptPageSize4K - 1ULL;
inline constexpr u64 kPageOffset2MMask = kEptPageSize2M - 1ULL;

inline u64 PhysAddrUpperMask(u8 max_phys_addr_bits)
{
    if (max_phys_addr_bits >= 64u)
    {
        return 0ULL;
    }
    return ~((1ULL << max_phys_addr_bits) - 1ULL);
}

inline usize LevelIndex(u64 gpa, u32 shift)
{
    return static_cast<usize>((gpa >> shift) & 0x1FFULL);
}

inline void ZeroTable(EptPageTable* table)
{
    for (usize i = 0u; i < kEptEntriesPerTable; ++i)
    {
        table->entries[i] = 0ULL;
    }
}

inline u64 EncodeNptCacheBits(EptMemType mem_type)
{
    switch (mem_type)
    {
    case EptMemType::WriteBack:
        return 0ULL;
    case EptMemType::WriteThrough:
        return kNptEntryPwt;
    case EptMemType::WriteCombining:
    case EptMemType::WriteProtected:
        return kNptEntryPcd;
    case EptMemType::Uncacheable:
        return kNptEntryPwt | kNptEntryPcd;
    }
    return 0ULL;
}

inline EptMemType DecodeNptCacheBits(u64 entry)
{
    const bool pwt = (entry & kNptEntryPwt) != 0ULL;
    const bool pcd = (entry & kNptEntryPcd) != 0ULL;
    if (!pwt && !pcd)
    {
        return EptMemType::WriteBack;
    }
    if (pwt && !pcd)
    {
        return EptMemType::WriteThrough;
    }
    if (!pwt && pcd)
    {
        return EptMemType::WriteCombining;
    }
    return EptMemType::Uncacheable;
}

} // namespace

// ---------------------------------------------------------------------------
// EPTP & AMD nCR3 builders / validators
// ---------------------------------------------------------------------------

bool IsValidEptMemType(EptMemType mem_type)
{
    switch (mem_type)
    {
    case EptMemType::Uncacheable:
    case EptMemType::WriteCombining:
    case EptMemType::WriteThrough:
    case EptMemType::WriteProtected:
    case EptMemType::WriteBack:
        return true;
    }
    return false;
}

u64 MakeEptPointer(u64 pml4_hpa, EptMemType mem_type, bool enable_ad)
{
    if (pml4_hpa == 0ULL || (pml4_hpa & kPageOffset4KMask) != 0ULL || pml4_hpa >= kEptMaxHpa)
    {
        return 0ULL;
    }
    if (mem_type != EptMemType::Uncacheable && mem_type != EptMemType::WriteBack)
    {
        return 0ULL;
    }

    u64 eptp = (pml4_hpa & kEptAddrMask) | kEptpWalkLen4Level | static_cast<u64>(mem_type);
    if (enable_ad)
    {
        eptp |= kEptpEnableAd;
    }
    return eptp;
}

bool ValidateEptPointer(u64 eptp, u8 max_phys_addr_bits)
{
    if (max_phys_addr_bits < 32u || max_phys_addr_bits > 52u)
    {
        return false;
    }
    const u64 mt = eptp & kEptpMemTypeMask;
    if (mt != static_cast<u64>(EptMemType::Uncacheable) && mt != static_cast<u64>(EptMemType::WriteBack))
    {
        return false;
    }
    if ((eptp & kEptpWalkLenMask) != kEptpWalkLen4Level)
    {
        return false;
    }
    if ((eptp & kEptpReservedMask) != 0ULL)
    {
        return false;
    }
    const u64 pml4_hpa = eptp & ~0xFFFULL;
    if (pml4_hpa == 0ULL)
    {
        return false;
    }
    if ((pml4_hpa & PhysAddrUpperMask(max_phys_addr_bits)) != 0ULL)
    {
        return false;
    }
    return true;
}

u64 MakeNptCr3(u64 pml4_hpa, bool pwt, bool pcd)
{
    if (pml4_hpa == 0ULL || (pml4_hpa & kPageOffset4KMask) != 0ULL || pml4_hpa >= kEptMaxHpa)
    {
        return 0ULL;
    }
    u64 n_cr3 = pml4_hpa & kEptAddrMask;
    if (pwt)
    {
        n_cr3 |= kNptCr3Pwt;
    }
    if (pcd)
    {
        n_cr3 |= kNptCr3Pcd;
    }
    return n_cr3;
}

bool ValidateNptCr3(u64 n_cr3, u8 max_phys_addr_bits)
{
    if (max_phys_addr_bits < 32u || max_phys_addr_bits > 52u)
    {
        return false;
    }
    constexpr u64 kReservedLowMask = 0xFFFULL & ~(kNptCr3Pwt | kNptCr3Pcd);
    if ((n_cr3 & kReservedLowMask) != 0ULL)
    {
        return false;
    }
    const u64 pml4_hpa = n_cr3 & ~0xFFFULL;
    if (pml4_hpa == 0ULL)
    {
        return false;
    }
    if ((pml4_hpa & PhysAddrUpperMask(max_phys_addr_bits)) != 0ULL)
    {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// EptPagePool
// ---------------------------------------------------------------------------

void EptPagePool::Reset(u64 pool_base_hpa)
{
    if (pool_base_hpa == 0ULL || (pool_base_hpa & kPageOffset4KMask) != 0ULL ||
        pool_base_hpa > (kEptMaxHpa - static_cast<u64>(kEptMaxPoolPages) * kEptPageSize4K))
    {
        base_hpa = kDefaultEptPoolBaseHpa;
    }
    else
    {
        base_hpa = pool_base_hpa;
    }
    used_bitmap = 0ULL;
    used_count = 0u;
    for (usize i = 0u; i < kEptMaxPoolPages; ++i)
    {
        ZeroTable(&pages[i]);
    }
}

bool EptPagePool::AllocTable(u32* out_idx)
{
    if (out_idx == nullptr || used_count >= static_cast<u32>(kEptMaxPoolPages))
    {
        return false;
    }
    for (u32 i = 0u; i < static_cast<u32>(kEptMaxPoolPages); ++i)
    {
        const u64 bit = 1ULL << i;
        if ((used_bitmap & bit) == 0ULL)
        {
            used_bitmap |= bit;
            ++used_count;
            ZeroTable(&pages[i]);
            *out_idx = i;
            return true;
        }
    }
    return false;
}

bool EptPagePool::FreeTable(u32 idx)
{
    if (idx >= static_cast<u32>(kEptMaxPoolPages))
    {
        return false;
    }
    const u64 bit = 1ULL << idx;
    if ((used_bitmap & bit) == 0ULL)
    {
        return false;
    }
    ZeroTable(&pages[idx]);
    used_bitmap &= ~bit;
    --used_count;
    return true;
}

u64 EptPagePool::TableHpa(u32 idx) const
{
    if (idx >= static_cast<u32>(kEptMaxPoolPages))
    {
        return 0ULL;
    }
    return base_hpa + static_cast<u64>(idx) * kEptPageSize4K;
}

bool EptPagePool::IndexFromHpa(u64 hpa, u32* out_idx) const
{
    if (out_idx == nullptr || hpa < base_hpa || ((hpa - base_hpa) & kPageOffset4KMask) != 0ULL)
    {
        return false;
    }
    const u64 delta_pages = (hpa - base_hpa) >> 12u;
    if (delta_pages >= static_cast<u64>(kEptMaxPoolPages))
    {
        return false;
    }
    const u32 idx = static_cast<u32>(delta_pages);
    if ((used_bitmap & (1ULL << idx)) == 0ULL)
    {
        return false;
    }
    *out_idx = idx;
    return true;
}

u32 EptPagePool::UsedCount() const
{
    return used_count;
}

u32 EptPagePool::FreeCount() const
{
    return static_cast<u32>(kEptMaxPoolPages) - used_count;
}

// ---------------------------------------------------------------------------
// EptNptMapper
// ---------------------------------------------------------------------------

EptStatus EptNptMapper::Init(EptPagePool* pool, GuestPagingMode mode, bool enable_ad, bool enforce_wx)
{
    if (pool == nullptr)
    {
        return EptStatus::InvalidArg;
    }
    if (initialized_)
    {
        Reset();
    }

    u32 root = 0u;
    if (!pool->AllocTable(&root))
    {
        return EptStatus::OutOfMemory;
    }

    const u64 root_hpa = pool->TableHpa(root);
    u64 eptp = 0ULL;
    u64 npt_cr3 = 0ULL;
    if (mode == GuestPagingMode::IntelEpt)
    {
        eptp = MakeEptPointer(root_hpa, EptMemType::WriteBack, enable_ad);
        if (eptp == 0ULL)
        {
            pool->FreeTable(root);
            return EptStatus::InvalidArg;
        }
    }
    else
    {
        npt_cr3 = MakeNptCr3(root_hpa, false, false);
        if (npt_cr3 == 0ULL)
        {
            pool->FreeTable(root);
            return EptStatus::InvalidArg;
        }
    }

    pool_ = pool;
    mode_ = mode;
    root_idx_ = root;
    initialized_ = true;
    enable_ad_ = enable_ad;
    enforce_wx_ = enforce_wx;
    root_hpa_ = root_hpa;
    eptp_ = eptp;
    npt_cr3_ = npt_cr3;
    invalidation_epoch_ = 1ULL;
    mapped_4k_count_ = 0u;
    mapped_2m_count_ = 0u;
    return EptStatus::Ok;
}

void EptNptMapper::Reset()
{
    if (initialized_ && pool_ != nullptr)
    {
        FreeSubtree(root_idx_, 4u);
    }
    pool_ = nullptr;
    root_idx_ = 0u;
    initialized_ = false;
    root_hpa_ = 0ULL;
    eptp_ = 0ULL;
    npt_cr3_ = 0ULL;
    mapped_4k_count_ = 0u;
    mapped_2m_count_ = 0u;
    ++invalidation_epoch_;
}

void EptNptMapper::SetEnforceWx(bool enforce_wx)
{
    enforce_wx_ = enforce_wx;
}

bool EptNptMapper::EnforceWx() const
{
    return enforce_wx_;
}

bool EptNptMapper::IsInitialized() const
{
    return initialized_;
}

GuestPagingMode EptNptMapper::Mode() const
{
    return mode_;
}

u64 EptNptMapper::RootHpa() const
{
    return root_hpa_;
}

u64 EptNptMapper::EptPointer() const
{
    return eptp_;
}

u64 EptNptMapper::NptCr3() const
{
    return npt_cr3_;
}

u64 EptNptMapper::InvalidationEpoch() const
{
    return invalidation_epoch_;
}

void EptNptMapper::InvalidateAll()
{
    ++invalidation_epoch_;
}

u32 EptNptMapper::Mapped4KCount() const
{
    return mapped_4k_count_;
}

u32 EptNptMapper::Mapped2MCount() const
{
    return mapped_2m_count_;
}

EptStatus EptNptMapper::ValidatePermsAndMemType(u8 perms_rwx, EptMemType mem_type) const
{
    if (!IsValidEptMemType(mem_type))
    {
        return EptStatus::InvalidMemType;
    }
    if (perms_rwx == kEptPermNone || (perms_rwx & static_cast<u8>(~kEptPermRwx)) != 0u)
    {
        return EptStatus::InvalidPerms;
    }
    // Intel SDM §28.2.3.1: write without read is an EPT misconfiguration.
    if ((perms_rwx & kEptPermWrite) != 0u && (perms_rwx & kEptPermRead) == 0u)
    {
        return EptStatus::InvalidPerms;
    }
    // AMD NPT has no execute-only encoding without Present (read).
    if (mode_ == GuestPagingMode::AmdNpt && (perms_rwx & kEptPermRead) == 0u)
    {
        return EptStatus::InvalidPerms;
    }
    if (enforce_wx_ && (perms_rwx & kEptPermWrite) != 0u && (perms_rwx & kEptPermExec) != 0u)
    {
        return EptStatus::WxViolation;
    }
    return EptStatus::Ok;
}

u64 EptNptMapper::EncodeNonLeaf(u64 child_hpa, bool accessed) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        u64 entry = (child_hpa & kEptAddrMask) | kEptEntryRead | kEptEntryWrite | kEptEntryExec;
        if (accessed && enable_ad_)
        {
            entry |= kEptEntryAccessed;
        }
        return entry;
    }
    u64 entry = (child_hpa & kEptAddrMask) | kNptEntryPresent | kNptEntryWrite | kNptEntryUser;
    if (accessed && enable_ad_)
    {
        entry |= kNptEntryAccessed;
    }
    return entry;
}

u64 EptNptMapper::EncodeLeaf4K(u64 hpa, u8 perms_rwx, EptMemType mem_type, bool accessed, bool dirty) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        u64 entry = (hpa & kEptAddrMask) | static_cast<u64>(perms_rwx & kEptPermRwx) |
                    (static_cast<u64>(mem_type) << kEptEntryMemTypeShift);
        if (accessed && enable_ad_)
        {
            entry |= kEptEntryAccessed;
        }
        if (dirty && enable_ad_)
        {
            entry |= kEptEntryDirty;
        }
        return entry;
    }
    u64 entry = (hpa & kEptAddrMask) | kNptEntryPresent | kNptEntryUser | EncodeNptCacheBits(mem_type);
    if ((perms_rwx & kEptPermWrite) != 0u)
    {
        entry |= kNptEntryWrite;
    }
    if ((perms_rwx & kEptPermExec) == 0u)
    {
        entry |= kNptEntryNoExec;
    }
    if (accessed && enable_ad_)
    {
        entry |= kNptEntryAccessed;
    }
    if (dirty && enable_ad_)
    {
        entry |= kNptEntryDirty;
    }
    return entry;
}

u64 EptNptMapper::EncodeLeaf2M(u64 hpa, u8 perms_rwx, EptMemType mem_type, bool accessed, bool dirty) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        u64 entry = (hpa & kEptAddr2MMask) | static_cast<u64>(perms_rwx & kEptPermRwx) |
                    (static_cast<u64>(mem_type) << kEptEntryMemTypeShift) | kEptEntryLargePage;
        if (accessed && enable_ad_)
        {
            entry |= kEptEntryAccessed;
        }
        if (dirty && enable_ad_)
        {
            entry |= kEptEntryDirty;
        }
        return entry;
    }
    u64 entry =
        (hpa & kEptAddr2MMask) | kNptEntryPresent | kNptEntryUser | kNptEntryLargePage | EncodeNptCacheBits(mem_type);
    if ((perms_rwx & kEptPermWrite) != 0u)
    {
        entry |= kNptEntryWrite;
    }
    if ((perms_rwx & kEptPermExec) == 0u)
    {
        entry |= kNptEntryNoExec;
    }
    if (accessed && enable_ad_)
    {
        entry |= kNptEntryAccessed;
    }
    if (dirty && enable_ad_)
    {
        entry |= kNptEntryDirty;
    }
    return entry;
}

bool EptNptMapper::EntryIsPresent(u64 entry) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        return (entry & kEptEntryPermMask) != 0ULL;
    }
    return (entry & kNptEntryPresent) != 0ULL;
}

bool EptNptMapper::EntryIsLarge(u64 entry) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        return (entry & kEptEntryLargePage) != 0ULL;
    }
    return (entry & kNptEntryLargePage) != 0ULL;
}

u8 EptNptMapper::DecodeEntryPerms(u64 entry) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        return static_cast<u8>(entry & kEptEntryPermMask);
    }
    if ((entry & kNptEntryPresent) == 0ULL)
    {
        return kEptPermNone;
    }
    u8 perms = kEptPermRead;
    if ((entry & kNptEntryWrite) != 0ULL)
    {
        perms = static_cast<u8>(perms | kEptPermWrite);
    }
    if ((entry & kNptEntryNoExec) == 0ULL)
    {
        perms = static_cast<u8>(perms | kEptPermExec);
    }
    return perms;
}

EptMemType EptNptMapper::DecodeEntryMemType(u64 entry) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        return static_cast<EptMemType>((entry & kEptEntryMemTypeMask) >> kEptEntryMemTypeShift);
    }
    return DecodeNptCacheBits(entry);
}

u64 EptNptMapper::BuildFaultBits(u8 access_rwx, bool present, u8 entry_rwx) const
{
    if (mode_ == GuestPagingMode::IntelEpt)
    {
        u64 qual = static_cast<u64>(access_rwx & kEptPermRwx) | kEptFaultGlaValid | kEptFaultGpaTranslation;
        if (present)
        {
            qual |= (static_cast<u64>(entry_rwx & kEptPermRwx) << 3u);
        }
        return qual;
    }
    u64 info1 = kNptFaultUser | kNptFaultFinal;
    if (present)
    {
        info1 |= kNptFaultPresent;
    }
    if ((access_rwx & kEptPermWrite) != 0u)
    {
        info1 |= kNptFaultWrite;
    }
    if ((access_rwx & kEptPermExec) != 0u)
    {
        info1 |= kNptFaultExec;
    }
    return info1;
}

bool EptNptMapper::TableIsEmpty(u32 table_idx) const
{
    const EptPageTable& tbl = pool_->pages[table_idx];
    for (usize i = 0u; i < kEptEntriesPerTable; ++i)
    {
        if (tbl.entries[i] != 0ULL)
        {
            return false;
        }
    }
    return true;
}

void EptNptMapper::FreeSubtree(u32 table_idx, u32 level)
{
    if (level > 1u)
    {
        for (usize i = 0u; i < kEptEntriesPerTable; ++i)
        {
            const u64 entry = pool_->pages[table_idx].entries[i];
            if (!EntryIsPresent(entry))
            {
                continue;
            }
            if (level == 2u && EntryIsLarge(entry))
            {
                continue;
            }
            u32 child_idx = 0u;
            if (pool_->IndexFromHpa(entry & kEptAddrMask, &child_idx))
            {
                FreeSubtree(child_idx, level - 1u);
            }
        }
    }
    pool_->FreeTable(table_idx);
}

EptStatus EptNptMapper::SplitLargePage(u32 pd_idx, usize pd_slot)
{
    const u64 pde = pool_->pages[pd_idx].entries[pd_slot];
    if (!EntryIsPresent(pde) || !EntryIsLarge(pde))
    {
        return EptStatus::InvalidArg;
    }

    u32 pt_idx = 0u;
    if (!pool_->AllocTable(&pt_idx))
    {
        return EptStatus::OutOfMemory;
    }

    const u64 base_hpa = pde & kEptAddr2MMask;
    const u8 perms = DecodeEntryPerms(pde);
    const EptMemType mt = DecodeEntryMemType(pde);
    const u64 acc_bit = (mode_ == GuestPagingMode::IntelEpt) ? kEptEntryAccessed : kNptEntryAccessed;
    const u64 dirty_bit = (mode_ == GuestPagingMode::IntelEpt) ? kEptEntryDirty : kNptEntryDirty;
    const bool accessed = (pde & acc_bit) != 0ULL;
    const bool dirty = (pde & dirty_bit) != 0ULL;

    EptPageTable& pt = pool_->pages[pt_idx];
    for (usize i = 0u; i < kEptEntriesPerTable; ++i)
    {
        const u64 page_hpa = base_hpa + static_cast<u64>(i) * kEptPageSize4K;
        pt.entries[i] = EncodeLeaf4K(page_hpa, perms, mt, accessed, dirty);
    }

    pool_->pages[pd_idx].entries[pd_slot] = EncodeNonLeaf(pool_->TableHpa(pt_idx), accessed);
    if (mapped_2m_count_ > 0u)
    {
        --mapped_2m_count_;
    }
    mapped_4k_count_ += static_cast<u32>(kEptEntriesPerTable);
    ++invalidation_epoch_;
    return EptStatus::Ok;
}

EptStatus EptNptMapper::MapPage4K(u64 gpa, u64 hpa, u8 perms_rwx, EptMemType mem_type)
{
    if (!initialized_ || pool_ == nullptr)
    {
        return EptStatus::NotInitialized;
    }
    if ((gpa & kPageOffset4KMask) != 0ULL || (hpa & kPageOffset4KMask) != 0ULL)
    {
        return EptStatus::Misaligned;
    }
    if (gpa >= kEptMaxGpa || hpa >= kEptMaxHpa)
    {
        return EptStatus::OutOfRange;
    }
    const EptStatus perm_status = ValidatePermsAndMemType(perms_rwx, mem_type);
    if (perm_status != EptStatus::Ok)
    {
        return perm_status;
    }

    const usize pml4_slot = LevelIndex(gpa, 39u);
    const usize pdpt_slot = LevelIndex(gpa, 30u);
    const usize pd_slot = LevelIndex(gpa, 21u);
    const usize pt_slot = LevelIndex(gpa, 12u);

    u32 pdpt_idx = 0u;
    bool alloc_pdpt = false;
    u64& pml4e = pool_->pages[root_idx_].entries[pml4_slot];
    if (!EntryIsPresent(pml4e))
    {
        if (!pool_->AllocTable(&pdpt_idx))
        {
            return EptStatus::OutOfMemory;
        }
        pml4e = EncodeNonLeaf(pool_->TableHpa(pdpt_idx), false);
        alloc_pdpt = true;
    }
    else if (!pool_->IndexFromHpa(pml4e & kEptAddrMask, &pdpt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u32 pd_idx = 0u;
    bool alloc_pd = false;
    u64& pdpte = pool_->pages[pdpt_idx].entries[pdpt_slot];
    if (!EntryIsPresent(pdpte))
    {
        if (!pool_->AllocTable(&pd_idx))
        {
            if (alloc_pdpt)
            {
                pml4e = 0ULL;
                pool_->FreeTable(pdpt_idx);
            }
            return EptStatus::OutOfMemory;
        }
        pdpte = EncodeNonLeaf(pool_->TableHpa(pd_idx), false);
        alloc_pd = true;
    }
    else if (EntryIsLarge(pdpte))
    {
        return EptStatus::AlreadyMapped;
    }
    else if (!pool_->IndexFromHpa(pdpte & kEptAddrMask, &pd_idx))
    {
        return EptStatus::CorruptTable;
    }

    u32 pt_idx = 0u;
    u64& pde = pool_->pages[pd_idx].entries[pd_slot];
    if (!EntryIsPresent(pde))
    {
        if (!pool_->AllocTable(&pt_idx))
        {
            if (alloc_pd)
            {
                pdpte = 0ULL;
                pool_->FreeTable(pd_idx);
            }
            if (alloc_pdpt)
            {
                pml4e = 0ULL;
                pool_->FreeTable(pdpt_idx);
            }
            return EptStatus::OutOfMemory;
        }
        pde = EncodeNonLeaf(pool_->TableHpa(pt_idx), false);
    }
    else if (EntryIsLarge(pde))
    {
        const EptStatus split_status = SplitLargePage(pd_idx, pd_slot);
        if (split_status != EptStatus::Ok)
        {
            return split_status;
        }
        if (!pool_->IndexFromHpa(pde & kEptAddrMask, &pt_idx))
        {
            return EptStatus::CorruptTable;
        }
    }
    else if (!pool_->IndexFromHpa(pde & kEptAddrMask, &pt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pte = pool_->pages[pt_idx].entries[pt_slot];
    const bool was_present = EntryIsPresent(pte);
    pte = EncodeLeaf4K(hpa, perms_rwx, mem_type, false, false);
    if (!was_present)
    {
        ++mapped_4k_count_;
    }
    ++invalidation_epoch_;
    return EptStatus::Ok;
}

EptStatus EptNptMapper::MapPage2M(u64 gpa, u64 hpa, u8 perms_rwx, EptMemType mem_type)
{
    if (!initialized_ || pool_ == nullptr)
    {
        return EptStatus::NotInitialized;
    }
    if ((gpa & kPageOffset2MMask) != 0ULL || (hpa & kPageOffset2MMask) != 0ULL)
    {
        return EptStatus::Misaligned;
    }
    if (gpa >= kEptMaxGpa || hpa >= kEptMaxHpa)
    {
        return EptStatus::OutOfRange;
    }
    const EptStatus perm_status = ValidatePermsAndMemType(perms_rwx, mem_type);
    if (perm_status != EptStatus::Ok)
    {
        return perm_status;
    }

    const usize pml4_slot = LevelIndex(gpa, 39u);
    const usize pdpt_slot = LevelIndex(gpa, 30u);
    const usize pd_slot = LevelIndex(gpa, 21u);

    u32 pdpt_idx = 0u;
    bool alloc_pdpt = false;
    u64& pml4e = pool_->pages[root_idx_].entries[pml4_slot];
    if (!EntryIsPresent(pml4e))
    {
        if (!pool_->AllocTable(&pdpt_idx))
        {
            return EptStatus::OutOfMemory;
        }
        pml4e = EncodeNonLeaf(pool_->TableHpa(pdpt_idx), false);
        alloc_pdpt = true;
    }
    else if (!pool_->IndexFromHpa(pml4e & kEptAddrMask, &pdpt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u32 pd_idx = 0u;
    u64& pdpte = pool_->pages[pdpt_idx].entries[pdpt_slot];
    if (!EntryIsPresent(pdpte))
    {
        if (!pool_->AllocTable(&pd_idx))
        {
            if (alloc_pdpt)
            {
                pml4e = 0ULL;
                pool_->FreeTable(pdpt_idx);
            }
            return EptStatus::OutOfMemory;
        }
        pdpte = EncodeNonLeaf(pool_->TableHpa(pd_idx), false);
    }
    else if (EntryIsLarge(pdpte))
    {
        return EptStatus::AlreadyMapped;
    }
    else if (!pool_->IndexFromHpa(pdpte & kEptAddrMask, &pd_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pde = pool_->pages[pd_idx].entries[pd_slot];
    if (EntryIsPresent(pde))
    {
        return EptStatus::AlreadyMapped;
    }

    pde = EncodeLeaf2M(hpa, perms_rwx, mem_type, false, false);
    ++mapped_2m_count_;
    ++invalidation_epoch_;
    return EptStatus::Ok;
}

EptStatus EptNptMapper::UnmapPage4K(u64 gpa)
{
    if (!initialized_ || pool_ == nullptr)
    {
        return EptStatus::NotInitialized;
    }
    if ((gpa & kPageOffset4KMask) != 0ULL)
    {
        return EptStatus::Misaligned;
    }
    if (gpa >= kEptMaxGpa)
    {
        return EptStatus::OutOfRange;
    }

    const usize pml4_slot = LevelIndex(gpa, 39u);
    const usize pdpt_slot = LevelIndex(gpa, 30u);
    const usize pd_slot = LevelIndex(gpa, 21u);
    const usize pt_slot = LevelIndex(gpa, 12u);

    u64& pml4e = pool_->pages[root_idx_].entries[pml4_slot];
    if (!EntryIsPresent(pml4e))
    {
        return EptStatus::NotPresent;
    }
    u32 pdpt_idx = 0u;
    if (!pool_->IndexFromHpa(pml4e & kEptAddrMask, &pdpt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pdpte = pool_->pages[pdpt_idx].entries[pdpt_slot];
    if (!EntryIsPresent(pdpte))
    {
        return EptStatus::NotPresent;
    }
    u32 pd_idx = 0u;
    if (!pool_->IndexFromHpa(pdpte & kEptAddrMask, &pd_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pde = pool_->pages[pd_idx].entries[pd_slot];
    if (!EntryIsPresent(pde))
    {
        return EptStatus::NotPresent;
    }
    if (EntryIsLarge(pde))
    {
        const EptStatus split_status = SplitLargePage(pd_idx, pd_slot);
        if (split_status != EptStatus::Ok)
        {
            return split_status;
        }
    }

    u32 pt_idx = 0u;
    if (!pool_->IndexFromHpa(pde & kEptAddrMask, &pt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pte = pool_->pages[pt_idx].entries[pt_slot];
    if (!EntryIsPresent(pte))
    {
        return EptStatus::NotPresent;
    }

    pte = 0ULL;
    if (mapped_4k_count_ > 0u)
    {
        --mapped_4k_count_;
    }

    if (TableIsEmpty(pt_idx))
    {
        pde = 0ULL;
        pool_->FreeTable(pt_idx);
        if (TableIsEmpty(pd_idx))
        {
            pdpte = 0ULL;
            pool_->FreeTable(pd_idx);
            if (TableIsEmpty(pdpt_idx))
            {
                pml4e = 0ULL;
                pool_->FreeTable(pdpt_idx);
            }
        }
    }

    ++invalidation_epoch_;
    return EptStatus::Ok;
}

EptStatus EptNptMapper::UnmapPage2M(u64 gpa)
{
    if (!initialized_ || pool_ == nullptr)
    {
        return EptStatus::NotInitialized;
    }
    if ((gpa & kPageOffset2MMask) != 0ULL)
    {
        return EptStatus::Misaligned;
    }
    if (gpa >= kEptMaxGpa)
    {
        return EptStatus::OutOfRange;
    }

    const usize pml4_slot = LevelIndex(gpa, 39u);
    const usize pdpt_slot = LevelIndex(gpa, 30u);
    const usize pd_slot = LevelIndex(gpa, 21u);

    u64& pml4e = pool_->pages[root_idx_].entries[pml4_slot];
    if (!EntryIsPresent(pml4e))
    {
        return EptStatus::NotPresent;
    }
    u32 pdpt_idx = 0u;
    if (!pool_->IndexFromHpa(pml4e & kEptAddrMask, &pdpt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pdpte = pool_->pages[pdpt_idx].entries[pdpt_slot];
    if (!EntryIsPresent(pdpte))
    {
        return EptStatus::NotPresent;
    }
    u32 pd_idx = 0u;
    if (!pool_->IndexFromHpa(pdpte & kEptAddrMask, &pd_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pde = pool_->pages[pd_idx].entries[pd_slot];
    if (!EntryIsPresent(pde) || !EntryIsLarge(pde))
    {
        return EptStatus::NotPresent;
    }

    pde = 0ULL;
    if (mapped_2m_count_ > 0u)
    {
        --mapped_2m_count_;
    }

    if (TableIsEmpty(pd_idx))
    {
        pdpte = 0ULL;
        pool_->FreeTable(pd_idx);
        if (TableIsEmpty(pdpt_idx))
        {
            pml4e = 0ULL;
            pool_->FreeTable(pdpt_idx);
        }
    }

    ++invalidation_epoch_;
    return EptStatus::Ok;
}

EptStatus EptNptMapper::TranslateGpa(u64 gpa, u8 access_rwx, u64* out_hpa, u64* out_fault_bits)
{
    if (out_hpa != nullptr)
    {
        *out_hpa = 0ULL;
    }
    if (out_fault_bits != nullptr)
    {
        *out_fault_bits = 0ULL;
    }
    if (!initialized_ || pool_ == nullptr)
    {
        return EptStatus::NotInitialized;
    }
    if (access_rwx == kEptPermNone || (access_rwx & static_cast<u8>(~kEptPermRwx)) != 0u)
    {
        return EptStatus::InvalidArg;
    }
    if (gpa >= kEptMaxGpa)
    {
        if (out_fault_bits != nullptr)
        {
            *out_fault_bits = BuildFaultBits(access_rwx, false, kEptPermNone);
        }
        return EptStatus::OutOfRange;
    }

    const usize pml4_slot = LevelIndex(gpa, 39u);
    const usize pdpt_slot = LevelIndex(gpa, 30u);
    const usize pd_slot = LevelIndex(gpa, 21u);
    const usize pt_slot = LevelIndex(gpa, 12u);

    const u64 acc_bit = (mode_ == GuestPagingMode::IntelEpt) ? kEptEntryAccessed : kNptEntryAccessed;
    const u64 dirty_bit = (mode_ == GuestPagingMode::IntelEpt) ? kEptEntryDirty : kNptEntryDirty;

    u64& pml4e = pool_->pages[root_idx_].entries[pml4_slot];
    if (!EntryIsPresent(pml4e))
    {
        if (out_fault_bits != nullptr)
        {
            *out_fault_bits = BuildFaultBits(access_rwx, false, kEptPermNone);
        }
        return EptStatus::NotPresent;
    }
    u8 eff_perms = DecodeEntryPerms(pml4e);

    u32 pdpt_idx = 0u;
    if (!pool_->IndexFromHpa(pml4e & kEptAddrMask, &pdpt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pdpte = pool_->pages[pdpt_idx].entries[pdpt_slot];
    if (!EntryIsPresent(pdpte))
    {
        if (out_fault_bits != nullptr)
        {
            *out_fault_bits = BuildFaultBits(access_rwx, false, kEptPermNone);
        }
        return EptStatus::NotPresent;
    }
    eff_perms = static_cast<u8>(eff_perms & DecodeEntryPerms(pdpte));

    u32 pd_idx = 0u;
    if (!pool_->IndexFromHpa(pdpte & kEptAddrMask, &pd_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pde = pool_->pages[pd_idx].entries[pd_slot];
    if (!EntryIsPresent(pde))
    {
        if (out_fault_bits != nullptr)
        {
            *out_fault_bits = BuildFaultBits(access_rwx, false, kEptPermNone);
        }
        return EptStatus::NotPresent;
    }
    eff_perms = static_cast<u8>(eff_perms & DecodeEntryPerms(pde));

    if (EntryIsLarge(pde))
    {
        if ((access_rwx & eff_perms) != access_rwx)
        {
            if (out_fault_bits != nullptr)
            {
                *out_fault_bits = BuildFaultBits(access_rwx, true, eff_perms);
            }
            return EptStatus::PermissionDenied;
        }
        if (enable_ad_)
        {
            pml4e |= acc_bit;
            pdpte |= acc_bit;
            pde |= acc_bit;
            if ((access_rwx & kEptPermWrite) != 0u)
            {
                pde |= dirty_bit;
            }
        }
        if (out_hpa != nullptr)
        {
            *out_hpa = (pde & kEptAddr2MMask) | (gpa & kPageOffset2MMask);
        }
        return EptStatus::Ok;
    }

    u32 pt_idx = 0u;
    if (!pool_->IndexFromHpa(pde & kEptAddrMask, &pt_idx))
    {
        return EptStatus::CorruptTable;
    }

    u64& pte = pool_->pages[pt_idx].entries[pt_slot];
    if (!EntryIsPresent(pte))
    {
        if (out_fault_bits != nullptr)
        {
            *out_fault_bits = BuildFaultBits(access_rwx, false, kEptPermNone);
        }
        return EptStatus::NotPresent;
    }
    eff_perms = static_cast<u8>(eff_perms & DecodeEntryPerms(pte));

    if ((access_rwx & eff_perms) != access_rwx)
    {
        if (out_fault_bits != nullptr)
        {
            *out_fault_bits = BuildFaultBits(access_rwx, true, eff_perms);
        }
        return EptStatus::PermissionDenied;
    }

    if (enable_ad_)
    {
        pml4e |= acc_bit;
        pdpte |= acc_bit;
        pde |= acc_bit;
        pte |= acc_bit;
        if ((access_rwx & kEptPermWrite) != 0u)
        {
            pte |= dirty_bit;
        }
    }

    if (out_hpa != nullptr)
    {
        *out_hpa = (pte & kEptAddrMask) | (gpa & kPageOffset4KMask);
    }
    return EptStatus::Ok;
}

EptStatus EptNptMapper::QueryLeafAdBits(u64 gpa, bool* out_accessed, bool* out_dirty, bool* out_is_large) const
{
    if (!initialized_ || pool_ == nullptr)
    {
        return EptStatus::NotInitialized;
    }
    if (gpa >= kEptMaxGpa)
    {
        return EptStatus::OutOfRange;
    }

    const usize pml4_slot = LevelIndex(gpa, 39u);
    const usize pdpt_slot = LevelIndex(gpa, 30u);
    const usize pd_slot = LevelIndex(gpa, 21u);
    const usize pt_slot = LevelIndex(gpa, 12u);

    const u64 acc_bit = (mode_ == GuestPagingMode::IntelEpt) ? kEptEntryAccessed : kNptEntryAccessed;
    const u64 dirty_bit = (mode_ == GuestPagingMode::IntelEpt) ? kEptEntryDirty : kNptEntryDirty;

    const u64 pml4e = pool_->pages[root_idx_].entries[pml4_slot];
    if (!EntryIsPresent(pml4e))
    {
        return EptStatus::NotPresent;
    }
    u32 pdpt_idx = 0u;
    if (!pool_->IndexFromHpa(pml4e & kEptAddrMask, &pdpt_idx))
    {
        return EptStatus::CorruptTable;
    }

    const u64 pdpte = pool_->pages[pdpt_idx].entries[pdpt_slot];
    if (!EntryIsPresent(pdpte))
    {
        return EptStatus::NotPresent;
    }
    u32 pd_idx = 0u;
    if (!pool_->IndexFromHpa(pdpte & kEptAddrMask, &pd_idx))
    {
        return EptStatus::CorruptTable;
    }

    const u64 pde = pool_->pages[pd_idx].entries[pd_slot];
    if (!EntryIsPresent(pde))
    {
        return EptStatus::NotPresent;
    }
    if (EntryIsLarge(pde))
    {
        if (out_accessed != nullptr)
        {
            *out_accessed = (pde & acc_bit) != 0ULL;
        }
        if (out_dirty != nullptr)
        {
            *out_dirty = (pde & dirty_bit) != 0ULL;
        }
        if (out_is_large != nullptr)
        {
            *out_is_large = true;
        }
        return EptStatus::Ok;
    }

    u32 pt_idx = 0u;
    if (!pool_->IndexFromHpa(pde & kEptAddrMask, &pt_idx))
    {
        return EptStatus::CorruptTable;
    }

    const u64 pte = pool_->pages[pt_idx].entries[pt_slot];
    if (!EntryIsPresent(pte))
    {
        return EptStatus::NotPresent;
    }
    if (out_accessed != nullptr)
    {
        *out_accessed = (pte & acc_bit) != 0ULL;
    }
    if (out_dirty != nullptr)
    {
        *out_dirty = (pte & dirty_bit) != 0ULL;
    }
    if (out_is_large != nullptr)
    {
        *out_is_large = false;
    }
    return EptStatus::Ok;
}

} // namespace duetos::virt
