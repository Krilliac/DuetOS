#pragma once

#include "util/types.h"

/*
 * DuetOS — AArch64 GICv3 Interrupt Controller (portable contract & planner).
 *
 * Models ARM GICv3 Distributor (GICD), Redistributor (GICR RD_base + SGI_base),
 * 64-bit affinity routing (GICD_IROUTER), and ICC_SGI1R_EL1 SGI formatting
 * without inline assembly so the same freestanding TU compiles cleanly on
 * x86_64 kernel Clang, Windows MSVC, Linux Clang, and AArch64 targets.
 */

namespace duetos::arch::aarch64
{

inline constexpr u32 kIntIdSgiMin = 0u;
inline constexpr u32 kIntIdSgiMax = 15u;
inline constexpr u32 kIntIdPpiMin = 16u;
inline constexpr u32 kIntIdPpiMax = 31u;
inline constexpr u32 kIntIdSpiMin = 32u;
inline constexpr u32 kIntIdSpiMax = 1019u;
inline constexpr u32 kIntIdSpecialMin = 1020u;
inline constexpr u32 kIntIdSpurious = 1023u;

inline constexpr u8 kGicDefaultPriority = 0xA0u;
inline constexpr u8 kGicPriorityMaskAll = 0xFFu;
inline constexpr u32 kGicDefaultPollLimit = 1024u;

namespace gicd
{

inline constexpr u32 kCtlr = 0x0000u;
inline constexpr u32 kTyper = 0x0004u;
inline constexpr u32 kIidr = 0x0008u;
inline constexpr u32 kIgrouprBase = 0x0080u;
inline constexpr u32 kIsenablerBase = 0x0100u;
inline constexpr u32 kIcenablerBase = 0x0180u;
inline constexpr u32 kIspendrBase = 0x0200u;
inline constexpr u32 kIcpendrBase = 0x0280u;
inline constexpr u32 kIsactiverBase = 0x0300u;
inline constexpr u32 kIcactiverBase = 0x0380u;
inline constexpr u32 kIpriorityrBase = 0x0400u;
inline constexpr u32 kIcfgrBase = 0x0C00u;
inline constexpr u32 kIrouterBase = 0x6000u;

inline constexpr u32 kCtlrEnableGrp0 = 1u << 0u;
inline constexpr u32 kCtlrEnableGrp1Ns = 1u << 1u;
inline constexpr u32 kCtlrEnableGrp1S = 1u << 2u;
inline constexpr u32 kCtlrAreS = 1u << 4u;
inline constexpr u32 kCtlrAreNs = 1u << 5u;
inline constexpr u32 kCtlrDs = 1u << 6u;
inline constexpr u32 kCtlrRwp = 1u << 31u;

inline constexpr u32 kTyperItLinesMask = 0x1Fu;
inline constexpr u32 kTyperSecurityExtn = 1u << 10u;
inline constexpr u32 kTyperA3v = 1u << 24u;

inline constexpr u64 kIrouterIrm = 1ULL << 31u;

} // namespace gicd

namespace gicr
{

// RD_base frame offsets.
inline constexpr u32 kCtlr = 0x0000u;
inline constexpr u32 kIidr = 0x0004u;
inline constexpr u32 kTyper = 0x0008u;
inline constexpr u32 kWaker = 0x0014u;

// SGI_base frame offsets (RD_base + 0x10000).
inline constexpr u32 kSgiBaseOffset = 0x10000u;
inline constexpr u32 kIgroupr0 = kSgiBaseOffset + 0x0080u;
inline constexpr u32 kIsenabler0 = kSgiBaseOffset + 0x0100u;
inline constexpr u32 kIcenabler0 = kSgiBaseOffset + 0x0180u;
inline constexpr u32 kIspendr0 = kSgiBaseOffset + 0x0200u;
inline constexpr u32 kIcpendr0 = kSgiBaseOffset + 0x0280u;
inline constexpr u32 kIsactiver0 = kSgiBaseOffset + 0x0300u;
inline constexpr u32 kIcactiver0 = kSgiBaseOffset + 0x0380u;
inline constexpr u32 kIpriorityrBase = kSgiBaseOffset + 0x0400u;
inline constexpr u32 kIcfgr0 = kSgiBaseOffset + 0x0C00u;
inline constexpr u32 kIcfgr1 = kSgiBaseOffset + 0x0C04u;

inline constexpr u32 kCtlrRwp = 1u << 3u;
inline constexpr u64 kTyperLast = 1ULL << 4u;

inline constexpr u32 kWakerProcessorSleep = 1u << 1u;
inline constexpr u32 kWakerChildrenAsleep = 1u << 2u;

} // namespace gicr

enum class IntIdClass : u8
{
    kSgi = 0,
    kPpi = 1,
    kSpi = 2,
    kSpecial = 3,
    kInvalid = 4,
};

enum class TriggerMode : u8
{
    kLevel = 0,
    kEdge = 1,
};

enum class GicStatus : u8
{
    kOk = 0,
    kInvalidArg = 1,
    kInvalidIntId = 2,
    kNotInitialized = 3,
    kRwpTimeout = 4,
    kWakerTimeout = 5,
    kUnsupportedOperation = 6,
};

struct CpuAffinity
{
    u8 aff3 = 0u;
    u8 aff2 = 0u;
    u8 aff1 = 0u;
    u8 aff0 = 0u;
};

struct Sgi1Request
{
    u8 intid = 0u;
    u16 target_list = 0u;
    u8 aff1 = 0u;
    u8 aff2 = 0u;
    u8 aff3 = 0u;
    u8 rs = 0u;
    bool irm_all_other_pes = false;
};

struct GicRegOps
{
    void* ctx = nullptr;
    u32 (*read32)(void* ctx, u64 base, u32 offset) = nullptr;
    void (*write32)(void* ctx, u64 base, u32 offset, u32 value) = nullptr;
    u64 (*read64)(void* ctx, u64 base, u32 offset) = nullptr;
    void (*write64)(void* ctx, u64 base, u32 offset, u64 value) = nullptr;
};

constexpr u32 GicdIgrouprOffset(u32 intid)
{
    return gicd::kIgrouprBase + 4u * (intid / 32u);
}

constexpr u32 GicdIsenablerOffset(u32 intid)
{
    return gicd::kIsenablerBase + 4u * (intid / 32u);
}

constexpr u32 GicdIcenablerOffset(u32 intid)
{
    return gicd::kIcenablerBase + 4u * (intid / 32u);
}

constexpr u32 GicdIpriorityrWordOffset(u32 intid)
{
    return gicd::kIpriorityrBase + 4u * (intid / 4u);
}

constexpr u32 GicdIcfgrOffset(u32 intid)
{
    return gicd::kIcfgrBase + 4u * (intid / 16u);
}

constexpr u32 GicdIrouterOffset(u32 intid)
{
    return gicd::kIrouterBase + 8u * intid;
}

constexpr u32 GicrIpriorityrWordOffset(u32 intid)
{
    return gicr::kIpriorityrBase + 4u * (intid / 4u);
}

IntIdClass ClassifyIntId(u32 intid);
bool IsValidInterruptIntId(u32 intid, u32 max_spi_intid);
u32 ComputeMaxSpiIntId(u32 gicd_typer);

u64 EncodeIrouter(CpuAffinity affinity, bool irm_1ofn = false);
CpuAffinity DecodeIrouter(u64 irouter, bool* out_irm = nullptr);
CpuAffinity DecodeMpidrAffinity(u64 mpidr_el1);

bool EncodeSgi1r(const Sgi1Request& req, u64* out_reg);
Sgi1Request DecodeSgi1r(u64 reg);

struct GicV3State
{
    GicRegOps ops{};
    u64 gicd_base = 0u;
    u64 gicr_base = 0u;
    u32 it_lines_number = 0u;
    u32 max_spi_intid = 0u;
    u32 poll_limit = kGicDefaultPollLimit;
    bool dist_initialized = false;
    bool redist_initialized = false;

    GicStatus InitDistributor(const GicRegOps& reg_ops, u64 dist_base, u32 max_polls = kGicDefaultPollLimit);
    GicStatus InitRedistributor(u64 redist_base);
    GicStatus InitRedistributor(const GicRegOps& reg_ops, u64 redist_base, u32 max_polls = kGicDefaultPollLimit);

    GicStatus ConfigureInt(u32 intid, u8 priority, TriggerMode trigger, bool group1_ns = true);
    GicStatus SetEnabled(u32 intid, bool enable);
    GicStatus SetSpiRoute(u32 intid, CpuAffinity target, bool irm_1ofn = false);
    GicStatus ReadSpiRoute(u32 intid, CpuAffinity* out_target, bool* out_irm = nullptr) const;
    GicStatus BuildSgi(u8 intid, CpuAffinity target, bool irm_all_other_pes, u64* out_sgi1r) const;

    GicStatus WaitDistributorRwp() const;
    GicStatus WaitRedistributorRwp() const;
};

void Aarch64CoreSelfTest();

} // namespace duetos::arch::aarch64
