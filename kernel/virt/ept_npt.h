#pragma once

#include "util/types.h"

/*
 * DuetOS — 4-Level Intel EPT & AMD NPT Guest-Physical Page Table Mapper.
 *
 * Pure freestanding C++23 (no inline asm, no std::, no heap allocation).
 * Manages a fixed caller/BSS-owned backing pool of 4 KiB-aligned page tables
 * (`EptPagePool`, `kEptMaxPoolPages = 64`) and translates Guest Physical
 * Addresses (GPAs) to Host Physical Addresses (HPAs) under either Intel VT-x
 * Extended Page Tables (EPT, Intel SDM Vol. 3C §28.2) or AMD-V Nested Page
 * Tables (NPT, AMD64 APM Vol. 2 §15.25).
 *
 * Stack-frame discipline: `EptPagePool` is 256 KiB and MUST live in BSS or
 * caller-managed static/heap storage — never on a kernel stack. `EptNptMapper`
 * holds only a non-owning pointer to the pool (~48 bytes).
 */

namespace duetos::virt
{

// ---------------------------------------------------------------------------
// Architectural paging geometry & address masks
// ---------------------------------------------------------------------------

inline constexpr usize kEptPageSize = 4096u;
inline constexpr u64 kEptPageSize4K = 4096ULL;
inline constexpr u64 kEptPageSize2M = 2ULL * 1024ULL * 1024ULL;
inline constexpr usize kEptEntriesPerTable = 512u;
inline constexpr usize kEptMaxPoolPages = 64u;

inline constexpr u64 kEptMaxGpa = 1ULL << 48; // 4-level paging: 48-bit GPA space
inline constexpr u64 kEptMaxHpa = 1ULL << 52; // x86_64 max architectural physical width
inline constexpr u64 kEptAddrMask = 0x000FFFFFFFFFF000ULL;
inline constexpr u64 kEptAddr2MMask = 0x000FFFFFFFE00000ULL;
inline constexpr u64 kDefaultEptPoolBaseHpa = 0x00100000ULL;

// ---------------------------------------------------------------------------
// Permission bitmask (shared between Intel EPT and AMD NPT APIs)
// ---------------------------------------------------------------------------

inline constexpr u8 kEptPermNone = 0x00u;
inline constexpr u8 kEptPermRead = 0x01u;
inline constexpr u8 kEptPermWrite = 0x02u;
inline constexpr u8 kEptPermExec = 0x04u;
inline constexpr u8 kEptPermRw = static_cast<u8>(kEptPermRead | kEptPermWrite);
inline constexpr u8 kEptPermRx = static_cast<u8>(kEptPermRead | kEptPermExec);
inline constexpr u8 kEptPermRwx = static_cast<u8>(kEptPermRead | kEptPermWrite | kEptPermExec);

// ---------------------------------------------------------------------------
// Intel EPT entry & EPTP bit definitions (Intel SDM Vol. 3C §24.6.11, §28.2)
// ---------------------------------------------------------------------------

inline constexpr u64 kEptEntryRead = 1ULL << 0;
inline constexpr u64 kEptEntryWrite = 1ULL << 1;
inline constexpr u64 kEptEntryExec = 1ULL << 2;
inline constexpr u64 kEptEntryPermMask = 0x7ULL;
inline constexpr u32 kEptEntryMemTypeShift = 3u;
inline constexpr u64 kEptEntryMemTypeMask = 0x7ULL << kEptEntryMemTypeShift;
inline constexpr u64 kEptEntryIgnorePat = 1ULL << 6;
inline constexpr u64 kEptEntryLargePage = 1ULL << 7;
inline constexpr u64 kEptEntryAccessed = 1ULL << 8;
inline constexpr u64 kEptEntryDirty = 1ULL << 9;
inline constexpr u64 kEptEntryUserExec = 1ULL << 10;

inline constexpr u64 kEptpMemTypeMask = 0x7ULL;
inline constexpr u32 kEptpWalkLenShift = 3u;
inline constexpr u64 kEptpWalkLenMask = 0x7ULL << kEptpWalkLenShift;
inline constexpr u64 kEptpWalkLen4Level = 3ULL << kEptpWalkLenShift;
inline constexpr u64 kEptpEnableAd = 1ULL << 6;
inline constexpr u64 kEptpReservedMask = 0xF80ULL; // bits 11:7 (must be 0 without SSS)

// ---------------------------------------------------------------------------
// AMD NPT entry bit definitions (AMD64 APM Vol. 2 §15.25)
// ---------------------------------------------------------------------------

inline constexpr u64 kNptEntryPresent = 1ULL << 0;
inline constexpr u64 kNptEntryWrite = 1ULL << 1;
inline constexpr u64 kNptEntryUser = 1ULL << 2; // all guest accesses are User-mode in NPT
inline constexpr u64 kNptEntryPwt = 1ULL << 3;
inline constexpr u64 kNptEntryPcd = 1ULL << 4;
inline constexpr u64 kNptEntryAccessed = 1ULL << 5;
inline constexpr u64 kNptEntryDirty = 1ULL << 6;
inline constexpr u64 kNptEntryLargePage = 1ULL << 7;
inline constexpr u64 kNptEntryNoExec = 1ULL << 63;

inline constexpr u64 kNptCr3Pwt = 1ULL << 3;
inline constexpr u64 kNptCr3Pcd = 1ULL << 4;

// ---------------------------------------------------------------------------
// Fault-bit masks returned by TranslateGpa
// ---------------------------------------------------------------------------

// Intel EPT violation Exit Qualification bits (Intel SDM Table 27-7).
inline constexpr u64 kEptFaultRead = 1ULL << 0;
inline constexpr u64 kEptFaultWrite = 1ULL << 1;
inline constexpr u64 kEptFaultExec = 1ULL << 2;
inline constexpr u64 kEptFaultEntryRead = 1ULL << 3;
inline constexpr u64 kEptFaultEntryWrite = 1ULL << 4;
inline constexpr u64 kEptFaultEntryExec = 1ULL << 5;
inline constexpr u64 kEptFaultGlaValid = 1ULL << 7;
inline constexpr u64 kEptFaultGpaTranslation = 1ULL << 8;

// AMD #VMEXIT(NPF) EXITINFO1 error-code bits (AMD64 APM Vol. 2 §15.25.6).
inline constexpr u64 kNptFaultPresent = 1ULL << 0;
inline constexpr u64 kNptFaultWrite = 1ULL << 1;
inline constexpr u64 kNptFaultUser = 1ULL << 2;
inline constexpr u64 kNptFaultReserved = 1ULL << 3;
inline constexpr u64 kNptFaultExec = 1ULL << 4;
inline constexpr u64 kNptFaultFinal = 1ULL << 32;
inline constexpr u64 kNptFaultGpt = 1ULL << 33;

// ---------------------------------------------------------------------------
// Memory types, paging modes, and status codes
// ---------------------------------------------------------------------------

enum class EptMemType : u8
{
    Uncacheable = 0u,
    WriteCombining = 1u,
    WriteThrough = 4u,
    WriteProtected = 5u,
    WriteBack = 6u,
};

enum class GuestPagingMode : u8
{
    IntelEpt = 0u,
    AmdNpt = 1u,
};

enum class EptStatus : u8
{
    Ok = 0u,
    NotInitialized,
    InvalidArg,
    Misaligned,
    OutOfRange,
    InvalidPerms,
    WxViolation,
    InvalidMemType,
    OutOfMemory,
    AlreadyMapped,
    NotPresent,
    PermissionDenied,
    CorruptTable,
};

/// Returns true iff `mem_type` is an architecturally valid EPT memory type (0, 1, 4, 5, 6).
bool IsValidEptMemType(EptMemType mem_type);

/// Build an Intel EPTP value for a 4-level EPT root PML4 physical address.
/// Only `Uncacheable` (0) and `WriteBack` (6) are valid EPTP paging-structure memory types.
/// Returns 0 on invalid arguments (zero/misaligned/out-of-range HPA or unsupported mem_type).
u64 MakeEptPointer(u64 pml4_hpa, EptMemType mem_type = EptMemType::WriteBack, bool enable_ad = true);

/// Validate an Intel EPTP value against architectural constraints and `max_phys_addr_bits`.
bool ValidateEptPointer(u64 eptp, u8 max_phys_addr_bits = 48u);

/// Build an AMD-V Nested CR3 (`nCR3`) value for a 4-level NPT root PML4 physical address.
/// Returns 0 on invalid arguments (zero/misaligned/out-of-range HPA).
u64 MakeNptCr3(u64 pml4_hpa, bool pwt = false, bool pcd = false);

/// Validate an AMD-V `nCR3` value against architectural constraints and `max_phys_addr_bits`.
bool ValidateNptCr3(u64 n_cr3, u8 max_phys_addr_bits = 48u);

// ---------------------------------------------------------------------------
// Backing page-table pool (64 x 4 KiB = 256 KiB; keep in BSS/caller storage)
// ---------------------------------------------------------------------------

struct alignas(4096) EptPageTable
{
    u64 entries[kEptEntriesPerTable];
};

static_assert(sizeof(EptPageTable) == kEptPageSize, "EptPageTable must be exactly 4 KiB");
static_assert(alignof(EptPageTable) == kEptPageSize, "EptPageTable must be 4 KiB-aligned");

struct EptPagePool
{
    EptPageTable pages[kEptMaxPoolPages];
    u64 base_hpa = kDefaultEptPoolBaseHpa;
    u64 used_bitmap = 0ULL;
    u32 used_count = 0u;

    /// Clear all pages and mark the entire pool free, anchored at `pool_base_hpa`.
    /// If `pool_base_hpa` is zero or not 4 KiB-aligned, falls back to `kDefaultEptPoolBaseHpa`.
    void Reset(u64 pool_base_hpa = kDefaultEptPoolBaseHpa);

    /// Allocate and zero one 4 KiB page table. Returns false when exhausted or `out_idx == nullptr`.
    bool AllocTable(u32* out_idx);

    /// Zero and return a previously allocated page table to the pool.
    bool FreeTable(u32 idx);

    /// Compute the host physical address of page table `idx`. Returns 0 if out of range.
    u64 TableHpa(u32 idx) const;

    /// Convert a host physical address back to its pool index. Returns false if outside/unallocated.
    bool IndexFromHpa(u64 hpa, u32* out_idx) const;

    u32 UsedCount() const;
    u32 FreeCount() const;
};

// ---------------------------------------------------------------------------
// 4-Level EPT / NPT Guest-Physical Page Table Mapper
// ---------------------------------------------------------------------------

class EptNptMapper
{
  public:
    EptNptMapper() = default;

    /// Initialize a 4-level guest-physical address space backed by `pool`.
    /// Allocates the root PML4 table from `pool`.
    EptStatus Init(EptPagePool* pool, GuestPagingMode mode = GuestPagingMode::IntelEpt, bool enable_ad = true,
                   bool enforce_wx = true);

    /// Release all page tables owned by this mapper back to its backing pool.
    void Reset();

    void SetEnforceWx(bool enforce_wx);
    bool EnforceWx() const;
    bool IsInitialized() const;
    GuestPagingMode Mode() const;

    u64 RootHpa() const;
    u64 EptPointer() const;
    u64 NptCr3() const;
    u64 InvalidationEpoch() const;

    /// Bump the software INVEPT / INVLPGA invalidation generation counter.
    void InvalidateAll();

    u32 Mapped4KCount() const;
    u32 Mapped2MCount() const;

    /// Map a 4 KiB guest-physical page at `gpa` to host-physical `hpa`.
    /// Splits an existing 2 MiB leaf PDE into 512 x 4 KiB PTEs if necessary.
    EptStatus MapPage4K(u64 gpa, u64 hpa, u8 perms_rwx, EptMemType mem_type = EptMemType::WriteBack);

    /// Map a 2 MiB large guest-physical page at `gpa` to host-physical `hpa`.
    /// Rejects misaligned `gpa`/`hpa` with `EptStatus::Misaligned`.
    EptStatus MapPage2M(u64 gpa, u64 hpa, u8 perms_rwx, EptMemType mem_type = EptMemType::WriteBack);

    /// Unmap a 4 KiB guest-physical page. Splits an enclosing 2 MiB page if necessary,
    /// and reclaims any empty intermediate tables back to `EptPagePool`.
    EptStatus UnmapPage4K(u64 gpa);

    /// Unmap a 2 MiB large guest-physical page and reclaim empty intermediate tables.
    EptStatus UnmapPage2M(u64 gpa);

    /// Walk the 4-level EPT/NPT hierarchy for `gpa` (preserving sub-page offset), check
    /// `access_rwx` permissions, update A/D bits on permitted accesses, or emit architectural
    /// fault bits in `out_fault_bits` on translation/permission failure.
    EptStatus TranslateGpa(u64 gpa, u8 access_rwx, u64* out_hpa, u64* out_fault_bits);

    /// Inspect the Accessed and Dirty hardware tracking bits on the leaf entry covering `gpa`.
    EptStatus QueryLeafAdBits(u64 gpa, bool* out_accessed, bool* out_dirty, bool* out_is_large = nullptr) const;

  private:
    EptStatus ValidatePermsAndMemType(u8 perms_rwx, EptMemType mem_type) const;
    u64 EncodeNonLeaf(u64 child_hpa, bool accessed) const;
    u64 EncodeLeaf4K(u64 hpa, u8 perms_rwx, EptMemType mem_type, bool accessed, bool dirty) const;
    u64 EncodeLeaf2M(u64 hpa, u8 perms_rwx, EptMemType mem_type, bool accessed, bool dirty) const;
    bool EntryIsPresent(u64 entry) const;
    bool EntryIsLarge(u64 entry) const;
    u8 DecodeEntryPerms(u64 entry) const;
    EptMemType DecodeEntryMemType(u64 entry) const;
    u64 BuildFaultBits(u8 access_rwx, bool present, u8 entry_rwx) const;
    EptStatus SplitLargePage(u32 pd_idx, usize pd_slot);
    bool TableIsEmpty(u32 table_idx) const;
    void FreeSubtree(u32 table_idx, u32 level);

    EptPagePool* pool_ = nullptr;
    GuestPagingMode mode_ = GuestPagingMode::IntelEpt;
    u32 root_idx_ = 0u;
    bool initialized_ = false;
    bool enable_ad_ = true;
    bool enforce_wx_ = true;
    u64 root_hpa_ = 0ULL;
    u64 eptp_ = 0ULL;
    u64 npt_cr3_ = 0ULL;
    u64 invalidation_epoch_ = 0ULL;
    u32 mapped_4k_count_ = 0u;
    u32 mapped_2m_count_ = 0u;
};

} // namespace duetos::virt
