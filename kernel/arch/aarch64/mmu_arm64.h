#pragma once

#include "util/types.h"

/*
 * DuetOS — AArch64 VMSAv8-64 4-Level 4 KiB MMU Descriptor Builder & Walker.
 *
 * Pure freestanding C++23 implementation of MAIR_EL1, TCR_EL1, VMSAv8-64
 * table/block/page descriptors (with strict W^X enforcement), and a fixed-pool
 * (64-page) 4-level TTBR0/TTBR1 software mapper and hardware-equivalent walker.
 * Zero inline assembly; compiles cleanly on x86_64 kernel Clang, Windows MSVC,
 * Linux Clang, and AArch64 targets.
 */

namespace duetos::arch::aarch64
{

inline constexpr u32 kArm64PageShift = 12u;
inline constexpr u64 kArm64PageSize = 1ULL << kArm64PageShift;
inline constexpr u64 kArm64PageMask = kArm64PageSize - 1ULL;

inline constexpr u32 kArm64Block2MShift = 21u;
inline constexpr u64 kArm64Block2MSize = 1ULL << kArm64Block2MShift;
inline constexpr u64 kArm64Block2MMask = kArm64Block2MSize - 1ULL;

inline constexpr u32 kArm64Block1GShift = 30u;
inline constexpr u64 kArm64Block1GSize = 1ULL << kArm64Block1GShift;
inline constexpr u64 kArm64Block1GMask = kArm64Block1GSize - 1ULL;

inline constexpr u32 kArm64EntriesPerTable = 512u;
inline constexpr u32 kArm64PoolPages = 64u;
inline constexpr u64 kArm64MaxPhysAddr = 1ULL << 48u;

inline constexpr u64 kArm64TableOaMask = 0x0000FFFFFFFFF000ULL;
inline constexpr u64 kArm64Block2MOaMask = 0x0000FFFFFFE00000ULL;
inline constexpr u64 kArm64Block1GOaMask = 0x0000FFFFC0000000ULL;

// VMSAv8-64 descriptor type bits [1:0].
inline constexpr u64 kDescTypeMask = 0x3ULL;
inline constexpr u64 kDescInvalid = 0x0ULL;
inline constexpr u64 kDescBlock = 0x1ULL;
inline constexpr u64 kDescTable = 0x3ULL;
inline constexpr u64 kDescPage = 0x3ULL;

// VMSAv8-64 attribute bit positions.
inline constexpr u64 kDescAttrIndxShift = 2u;
inline constexpr u64 kDescNsBit = 1ULL << 5u;
inline constexpr u64 kDescApShift = 6u;
inline constexpr u64 kDescShShift = 8u;
inline constexpr u64 kDescAfBit = 1ULL << 10u;
inline constexpr u64 kDescNgBit = 1ULL << 11u;
inline constexpr u64 kDescPxnBit = 1ULL << 53u;
inline constexpr u64 kDescUxnBit = 1ULL << 54u;

// Standard MAIR_EL1 attribute encodings.
inline constexpr u8 kMairAttrDevicenGnRnE = 0x00u;
inline constexpr u8 kMairAttrDevicenGnRE = 0x04u;
inline constexpr u8 kMairAttrNormalNc = 0x44u;
inline constexpr u8 kMairAttrNormalWbWa = 0xFFu;

enum class MairIndex : u8
{
    kDevicenGnRnE = 0,
    kNormalNc = 1,
    kNormalWbWa = 2,
    kDevicenGnRE = 3,
};

enum class TcrGranule0 : u8
{
    k4K = 0u,
    k64K = 1u,
    k16K = 2u,
};

enum class TcrGranule1 : u8
{
    k16K = 1u,
    k4K = 2u,
    k64K = 3u,
};

enum class TcrShareability : u8
{
    kNonShareable = 0u,
    kOuterShareable = 2u,
    kInnerShareable = 3u,
};

enum class TcrCacheability : u8
{
    kNonCacheable = 0u,
    kWbRaWa = 1u,
    kWtRaNoWa = 2u,
    kWbRaNoWa = 3u,
};

enum class TcrIps : u8
{
    k32Bit = 0u,
    k36Bit = 1u,
    k40Bit = 2u,
    k42Bit = 3u,
    k44Bit = 4u,
    k48Bit = 5u,
};

// AP[2:1] field encodings.
enum class AccessPerm : u8
{
    kEl1RwEl0None = 0u,
    kEl1RwEl0Rw = 1u,
    kEl1RoEl0None = 2u,
    kEl1RoEl0Ro = 3u,
};

enum class MmuStatus : u8
{
    kOk = 0,
    kInvalidArg = 1,
    kAlignmentFault = 2,
    kWxViolation = 3,
    kOutOfTablePages = 4,
    kTranslationFault = 5,
    kPermissionFault = 6,
    kAlreadyMapped = 7,
    kNotMapped = 8,
};

enum class AccessType : u8
{
    kRead = 0,
    kWrite = 1,
    kExecute = 2,
};

enum class ExecLevel : u8
{
    kEl0 = 0,
    kEl1 = 1,
};

enum class TtbrSelect : u8
{
    kTtbr0 = 0,
    kTtbr1 = 1,
    kInvalid = 2,
};

struct MairConfig
{
    u8 attr[8] = {
        kMairAttrDevicenGnRnE, kMairAttrNormalNc, kMairAttrNormalWbWa, kMairAttrDevicenGnRE, 0u, 0u, 0u, 0u,
    };
};

struct TcrConfig
{
    u8 t0sz = 16u;
    u8 t1sz = 16u;
    TcrCacheability irgn0 = TcrCacheability::kWbRaWa;
    TcrCacheability orgn0 = TcrCacheability::kWbRaWa;
    TcrShareability sh0 = TcrShareability::kInnerShareable;
    TcrGranule0 tg0 = TcrGranule0::k4K;
    TcrCacheability irgn1 = TcrCacheability::kWbRaWa;
    TcrCacheability orgn1 = TcrCacheability::kWbRaWa;
    TcrShareability sh1 = TcrShareability::kInnerShareable;
    TcrGranule1 tg1 = TcrGranule1::k4K;
    TcrIps ips = TcrIps::k48Bit;
    bool epd0 = false;
    bool epd1 = false;
    bool asid_16bit = true;
};

struct PageAttrs
{
    MairIndex attr_idx = MairIndex::kNormalWbWa;
    TcrShareability shareability = TcrShareability::kInnerShareable;
    AccessPerm ap = AccessPerm::kEl1RwEl0None;
    bool access_flag = true;
    bool non_global = false;
    bool pxn = true;
    bool uxn = true;
    bool non_secure = false;
};

struct TranslateResult
{
    MmuStatus status = MmuStatus::kTranslationFault;
    TtbrSelect ttbr = TtbrSelect::kInvalid;
    u64 phys_addr = 0u;
    u64 leaf_desc = 0u;
    u8 level = 0u;
    bool is_block_1g = false;
    bool is_block_2m = false;
    PageAttrs attrs{};
};

constexpr u32 VaL0Index(u64 va)
{
    return static_cast<u32>((va >> 39u) & 0x1FFULL);
}

constexpr u32 VaL1Index(u64 va)
{
    return static_cast<u32>((va >> 30u) & 0x1FFULL);
}

constexpr u32 VaL2Index(u64 va)
{
    return static_cast<u32>((va >> 21u) & 0x1FFULL);
}

constexpr u32 VaL3Index(u64 va)
{
    return static_cast<u32>((va >> 12u) & 0x1FFULL);
}

TtbrSelect ClassifyVaTtbr(u64 va);

MairConfig DefaultMairConfig();
u64 BuildMairEl1(const MairConfig& cfg);
u64 BuildDefaultMairEl1();

bool BuildTcrEl1(const TcrConfig& cfg, u64* out_tcr);
u64 BuildDefaultTcrEl1();

bool IsWritableAccessPerm(AccessPerm ap);
bool ViolatesWx(const PageAttrs& attrs);
PageAttrs DecodeLeafAttrs(u64 desc);

MmuStatus MakeTableDesc(u64 next_table_pa, u64* out_desc);
MmuStatus MakeBlockDesc1G(u64 phys_addr, const PageAttrs& attrs, u64* out_desc);
MmuStatus MakeBlockDesc2M(u64 phys_addr, const PageAttrs& attrs, u64* out_desc);
MmuStatus MakePageDesc4K(u64 phys_addr, const PageAttrs& attrs, u64* out_desc);

// Fixed-pool 4-level 4 KiB page-table mapper & walker (256 KiB table storage).
// NOTE: Allocate in static/BSS or heap storage — never on a small kernel stack.
struct Arm64MmuMapper
{
    u64 tables[kArm64PoolPages][kArm64EntriesPerTable];
    u64 pool_base_pa;
    u64 alloc_bitmap;
    u64 mair_el1;
    u64 tcr_el1;
    u32 ttbr0_root_idx;
    u32 ttbr1_root_idx;
    bool initialized;

    MmuStatus Init(u64 base_pa = 0x0000000040000000ULL);
    u64 Ttbr0El1() const;
    u64 Ttbr1El1() const;
    u32 UsedTablePages() const;
    u32 FreeTablePages() const;

    MmuStatus Map4K(u64 va, u64 pa, const PageAttrs& attrs);
    MmuStatus Map2M(u64 va, u64 pa, const PageAttrs& attrs);
    MmuStatus Map1G(u64 va, u64 pa, const PageAttrs& attrs);
    MmuStatus Unmap4K(u64 va);

    TranslateResult TranslateVa(u64 va, AccessType access, ExecLevel el, u32 access_size = 1u) const;
};

} // namespace duetos::arch::aarch64
