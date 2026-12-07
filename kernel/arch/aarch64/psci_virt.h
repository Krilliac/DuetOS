#pragma once

#include "util/types.h"

/*
 * DuetOS — ARM PSCI v1.0 / SMCCC ABI Codec & QEMU `virt` SMP Bringup Model.
 *
 * Implements ARM Power State Coordination Interface v1.0 (DEN 0022D) and
 * SMC Calling Convention (DEN 0028) function IDs, return codes, per-CPU
 * affinity power FSM (up to 16 CPUs), conduit callback abstraction
 * (`PsciCallOps`), and a pure-software `SyntheticPsciConduit` modeling QEMU
 * `virt` SMP bringup & secondary wake with zero inline assembly.
 */

namespace duetos::arch::aarch64
{

inline constexpr u32 kPsciMaxCpus = 16u;
inline constexpr u64 kPsciMpidrAffMask = 0x000000FF00FFFFFFULL;

inline constexpr u32 kPsciVersion1_0 = 0x00010000u;
inline constexpr u32 kPsciVersion1_1 = 0x00010001u;

namespace psci
{

// SMCCC / PSCI v1.0 Function IDs (SMC64 for 64-bit pointer/affinity calls).
inline constexpr u32 kPsciVersion = 0x84000000u;
inline constexpr u32 kCpuSuspend = 0xC4000001u;
inline constexpr u32 kCpuOff = 0x84000002u;
inline constexpr u32 kCpuOn = 0xC4000003u;
inline constexpr u32 kAffinityInfo = 0xC4000004u;
inline constexpr u32 kSystemOff = 0x84000008u;
inline constexpr u32 kSystemReset = 0x84000009u;
inline constexpr u32 kPsciFeatures = 0x8400000Au;

// SMCCC Function ID bit layout fields.
inline constexpr u32 kSmcccFastCallBit = 1u << 31u;
inline constexpr u32 kSmcccSmc64Bit = 1u << 30u;
inline constexpr u32 kSmcccOwnerShift = 24u;
inline constexpr u32 kSmcccOwnerMask = 0x3Fu;
inline constexpr u32 kSmcccOwnerStandard = 0x04u;
inline constexpr u32 kSmcccFuncNumMask = 0xFFFFu;

// CPU_SUSPEND power_state parameter bits (original format).
inline constexpr u32 kPowerStateTypePowerdown = 1u << 16u;

} // namespace psci

enum class PsciReturn : i32
{
    kSuccess = 0,
    kNotSupported = -1,
    kInvalidParameters = -2,
    kDenied = -3,
    kAlreadyOn = -4,
    kOnPending = -5,
    kInternalFailure = -6,
    kNotPresent = -7,
    kDisabled = -8,
    kInvalidAddress = -9,
};

enum class PsciAffinityState : i32
{
    kOn = 0,
    kOff = 1,
    kOnPending = 2,
};

enum class PsciConduitType : u8
{
    kNone = 0,
    kHvc = 1,
    kSmc = 2,
};

enum class PsciCpuPowerState : u8
{
    kOff = 0,
    kOnPending = 1,
    kOn = 2,
    kSuspended = 3,
};

struct SmcccFuncIdParts
{
    bool is_fast = false;
    bool is_smc64 = false;
    u8 owner = 0u;
    u16 func_num = 0u;
};

constexpr u32 EncodePsciVersion(u16 major, u16 minor)
{
    return ((static_cast<u32>(major) & 0x7FFFu) << 16u) | static_cast<u32>(minor);
}

constexpr u16 PsciVersionMajor(u32 version)
{
    return static_cast<u16>((version >> 16u) & 0x7FFFu);
}

constexpr u16 PsciVersionMinor(u32 version)
{
    return static_cast<u16>(version & 0xFFFFu);
}

constexpr u32 EncodeSmcccFuncId(bool is_fast, bool is_smc64, u8 owner, u16 func_num)
{
    u32 fid = static_cast<u32>(func_num);
    fid |= (static_cast<u32>(owner) & psci::kSmcccOwnerMask) << psci::kSmcccOwnerShift;
    if (is_smc64)
    {
        fid |= psci::kSmcccSmc64Bit;
    }
    if (is_fast)
    {
        fid |= psci::kSmcccFastCallBit;
    }
    return fid;
}

SmcccFuncIdParts DecodeSmcccFuncId(u32 func_id);
bool IsKnownPsciFuncId(u32 func_id);
PsciReturn DecodePsciReturn(i64 raw_x0);
const char* PsciReturnName(PsciReturn code);
u64 EncodeMpidrAffinity(u8 aff3, u8 aff2, u8 aff1, u8 aff0);

struct PsciCallResult
{
    i64 x0 = 0;
    u64 x1 = 0u;
    u64 x2 = 0u;
    u64 x3 = 0u;
};

struct PsciCallOps
{
    void* ctx = nullptr;
    PsciConduitType conduit = PsciConduitType::kHvc;
    PsciCallResult (*invoke)(void* ctx, u32 func_id, u64 arg1, u64 arg2, u64 arg3) = nullptr;
};

struct PsciCpuSlot
{
    u64 mpidr = 0u;
    u64 entry_point = 0u;
    u64 context_id = 0u;
    u32 power_state_param = 0u;
    u32 wake_count = 0u;
    PsciCpuPowerState state = PsciCpuPowerState::kOff;
    bool present = false;
};

// Fixed-capacity per-CPU affinity power FSM table (up to 16 CPUs).
struct PsciCpuTable
{
    PsciCpuSlot cpus[kPsciMaxCpus]{};
    u32 cpu_count = 0u;
    u32 boot_cpu_index = 0u;

    void Reset();
    bool InitUniformCluster(u32 num_cpus, u32 boot_idx = 0u);
    bool RegisterCpu(u64 mpidr, bool initially_on);

    i32 FindByMpidr(u64 mpidr) const;
    u32 PresentCount() const;
    u32 OnlineCount() const;
    const PsciCpuSlot* Slot(u32 index) const;
    PsciCpuSlot* SlotMut(u32 index);
};

// Pure-software PSCI v1.0 firmware model for QEMU `virt` SMP bringup testing.
struct SyntheticPsciConduit
{
    PsciCpuTable table{};
    u32 version = kPsciVersion1_0;
    u32 caller_cpu_idx = 0u;
    u32 total_calls = 0u;
    bool defer_secondary_wake = false;
    bool system_off_requested = false;
    bool system_reset_requested = false;

    void* wake_ctx = nullptr;
    void (*on_cpu_wake)(void* ctx, u64 mpidr, u64 entry_point, u64 context_id) = nullptr;

    void Reset(u32 num_cpus = 4u, u32 boot_idx = 0u);
    void SetCallerCpu(u32 cpu_idx);
    void SetDeferSecondaryWake(bool defer);
    bool CompleteSecondaryWake(u64 target_mpidr);

    PsciCallResult Invoke(u32 func_id, u64 arg1, u64 arg2, u64 arg3);
};

PsciCallOps MakeSyntheticPsciOps(SyntheticPsciConduit* conduit, PsciConduitType conduit_type = PsciConduitType::kHvc);

// Freestanding PSCI v1.0 client operating through PsciCallOps.
struct PsciClient
{
    PsciCallOps ops{};
    u32 version = 0u;
    bool initialized = false;
    bool has_cpu_suspend = false;
    bool has_cpu_off = false;
    bool has_cpu_on = false;
    bool has_affinity_info = false;
    bool has_system_off = false;
    bool has_system_reset = false;

    PsciReturn Init(const PsciCallOps& call_ops);

    u32 Version() const;
    u16 VersionMajor() const;
    u16 VersionMinor() const;
    bool SupportsFeature(u32 func_id) const;

    PsciReturn CpuOn(u64 target_mpidr, u64 entry_point, u64 context_id) const;
    PsciReturn CpuOff() const;
    PsciReturn CpuSuspend(u32 power_state, u64 entry_point, u64 context_id) const;
    PsciReturn AffinityInfo(u64 target_mpidr, u32 lowest_level, PsciAffinityState* out_state) const;
    PsciReturn SystemOff() const;
    PsciReturn SystemReset() const;

    // Issue CPU_ON for every present offline secondary in `target_table`.
    PsciReturn BringUpSecondaries(PsciCpuTable* target_table, u64 entry_point, u32* out_started = nullptr) const;
};

void Aarch64PlatformSelfTest();

} // namespace duetos::arch::aarch64
