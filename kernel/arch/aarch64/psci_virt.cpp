#include "arch/aarch64/psci_virt.h"

namespace duetos::arch::aarch64
{

namespace
{

PsciCallResult SynthPsciInvoke(void* ctx, u32 func_id, u64 arg1, u64 arg2, u64 arg3)
{
    return static_cast<SyntheticPsciConduit*>(ctx)->Invoke(func_id, arg1, arg2, arg3);
}

bool IsValidMpidrEncoding(u64 mpidr)
{
    return (mpidr & ~kPsciMpidrAffMask) == 0ULL;
}

bool IsValidEntryPoint(u64 entry_point)
{
    // AArch64 instructions are fixed 4-byte aligned and entry_point 0 is invalid.
    return entry_point != 0ULL && (entry_point & 0x3ULL) == 0ULL;
}

u64 AffinityMaskForLevel(u32 lowest_level)
{
    switch (lowest_level)
    {
    case 0u:
        return 0x000000FF00FFFFFFULL;
    case 1u:
        return 0x000000FF00FFFF00ULL;
    case 2u:
        return 0x000000FF00FF0000ULL;
    case 3u:
        return 0x000000FF00000000ULL;
    default:
        return 0ULL;
    }
}

PsciCallResult MakeErrorResult(PsciReturn code)
{
    PsciCallResult res{};
    res.x0 = static_cast<i64>(static_cast<i32>(code));
    return res;
}

} // namespace

SmcccFuncIdParts DecodeSmcccFuncId(u32 func_id)
{
    SmcccFuncIdParts parts{};
    parts.is_fast = (func_id & psci::kSmcccFastCallBit) != 0u;
    parts.is_smc64 = (func_id & psci::kSmcccSmc64Bit) != 0u;
    parts.owner = static_cast<u8>((func_id >> psci::kSmcccOwnerShift) & psci::kSmcccOwnerMask);
    parts.func_num = static_cast<u16>(func_id & psci::kSmcccFuncNumMask);
    return parts;
}

bool IsKnownPsciFuncId(u32 func_id)
{
    switch (func_id)
    {
    case psci::kPsciVersion:
    case psci::kCpuSuspend:
    case psci::kCpuOff:
    case psci::kCpuOn:
    case psci::kAffinityInfo:
    case psci::kSystemOff:
    case psci::kSystemReset:
    case psci::kPsciFeatures:
        return true;
    default:
        return false;
    }
}

PsciReturn DecodePsciReturn(i64 raw_x0)
{
    // Sign-extend 32-bit PSCI status codes returned in W0/X0.
    const i32 code32 = static_cast<i32>(static_cast<u32>(static_cast<u64>(raw_x0) & 0xFFFFFFFFULL));
    if (code32 >= 0)
    {
        return PsciReturn::kSuccess;
    }
    switch (code32)
    {
    case -1:
        return PsciReturn::kNotSupported;
    case -2:
        return PsciReturn::kInvalidParameters;
    case -3:
        return PsciReturn::kDenied;
    case -4:
        return PsciReturn::kAlreadyOn;
    case -5:
        return PsciReturn::kOnPending;
    case -6:
        return PsciReturn::kInternalFailure;
    case -7:
        return PsciReturn::kNotPresent;
    case -8:
        return PsciReturn::kDisabled;
    case -9:
        return PsciReturn::kInvalidAddress;
    default:
        return PsciReturn::kInternalFailure;
    }
}

const char* PsciReturnName(PsciReturn code)
{
    switch (code)
    {
    case PsciReturn::kSuccess:
        return "SUCCESS";
    case PsciReturn::kNotSupported:
        return "NOT_SUPPORTED";
    case PsciReturn::kInvalidParameters:
        return "INVALID_PARAMETERS";
    case PsciReturn::kDenied:
        return "DENIED";
    case PsciReturn::kAlreadyOn:
        return "ALREADY_ON";
    case PsciReturn::kOnPending:
        return "ON_PENDING";
    case PsciReturn::kInternalFailure:
        return "INTERNAL_FAILURE";
    case PsciReturn::kNotPresent:
        return "NOT_PRESENT";
    case PsciReturn::kDisabled:
        return "DISABLED";
    case PsciReturn::kInvalidAddress:
        return "INVALID_ADDRESS";
    default:
        return "UNKNOWN";
    }
}

u64 EncodeMpidrAffinity(u8 aff3, u8 aff2, u8 aff1, u8 aff0)
{
    u64 mpidr = static_cast<u64>(aff0);
    mpidr |= static_cast<u64>(aff1) << 8u;
    mpidr |= static_cast<u64>(aff2) << 16u;
    mpidr |= static_cast<u64>(aff3) << 32u;
    return mpidr;
}

void PsciCpuTable::Reset()
{
    for (u32 i = 0u; i < kPsciMaxCpus; ++i)
    {
        cpus[i] = PsciCpuSlot{};
    }
    cpu_count = 0u;
    boot_cpu_index = 0u;
}

bool PsciCpuTable::InitUniformCluster(u32 num_cpus, u32 boot_idx)
{
    Reset();
    if (num_cpus == 0u || num_cpus > kPsciMaxCpus || boot_idx >= num_cpus)
    {
        return false;
    }
    boot_cpu_index = boot_idx;
    for (u32 i = 0u; i < num_cpus; ++i)
    {
        const u64 mpidr = EncodeMpidrAffinity(0u, 0u, 0u, static_cast<u8>(i));
        if (!RegisterCpu(mpidr, i == boot_idx))
        {
            return false;
        }
    }
    return true;
}

bool PsciCpuTable::RegisterCpu(u64 mpidr, bool initially_on)
{
    if (!IsValidMpidrEncoding(mpidr) || cpu_count >= kPsciMaxCpus)
    {
        return false;
    }
    if (FindByMpidr(mpidr) >= 0)
    {
        return false;
    }
    PsciCpuSlot& slot = cpus[cpu_count];
    slot = PsciCpuSlot{};
    slot.mpidr = mpidr;
    slot.state = initially_on ? PsciCpuPowerState::kOn : PsciCpuPowerState::kOff;
    slot.present = true;
    ++cpu_count;
    return true;
}

i32 PsciCpuTable::FindByMpidr(u64 mpidr) const
{
    if (!IsValidMpidrEncoding(mpidr))
    {
        return -1;
    }
    for (u32 i = 0u; i < cpu_count; ++i)
    {
        if (cpus[i].present && cpus[i].mpidr == mpidr)
        {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

u32 PsciCpuTable::PresentCount() const
{
    return cpu_count;
}

u32 PsciCpuTable::OnlineCount() const
{
    u32 count = 0u;
    for (u32 i = 0u; i < cpu_count; ++i)
    {
        if (cpus[i].present && cpus[i].state == PsciCpuPowerState::kOn)
        {
            ++count;
        }
    }
    return count;
}

const PsciCpuSlot* PsciCpuTable::Slot(u32 index) const
{
    if (index >= cpu_count || !cpus[index].present)
    {
        return nullptr;
    }
    return &cpus[index];
}

PsciCpuSlot* PsciCpuTable::SlotMut(u32 index)
{
    if (index >= cpu_count || !cpus[index].present)
    {
        return nullptr;
    }
    return &cpus[index];
}

void SyntheticPsciConduit::Reset(u32 num_cpus, u32 boot_idx)
{
    (void)table.InitUniformCluster(num_cpus, boot_idx);
    version = kPsciVersion1_0;
    caller_cpu_idx = boot_idx;
    total_calls = 0u;
    defer_secondary_wake = false;
    system_off_requested = false;
    system_reset_requested = false;
    wake_ctx = nullptr;
    on_cpu_wake = nullptr;
}

void SyntheticPsciConduit::SetCallerCpu(u32 cpu_idx)
{
    caller_cpu_idx = cpu_idx;
}

void SyntheticPsciConduit::SetDeferSecondaryWake(bool defer)
{
    defer_secondary_wake = defer;
}

bool SyntheticPsciConduit::CompleteSecondaryWake(u64 target_mpidr)
{
    const i32 idx = table.FindByMpidr(target_mpidr);
    if (idx < 0)
    {
        return false;
    }
    PsciCpuSlot* slot = table.SlotMut(static_cast<u32>(idx));
    if (slot == nullptr || slot->state != PsciCpuPowerState::kOnPending)
    {
        return false;
    }
    slot->state = PsciCpuPowerState::kOn;
    if (on_cpu_wake != nullptr)
    {
        on_cpu_wake(wake_ctx, slot->mpidr, slot->entry_point, slot->context_id);
    }
    return true;
}

PsciCallResult SyntheticPsciConduit::Invoke(u32 func_id, u64 arg1, u64 arg2, u64 arg3)
{
    ++total_calls;

    switch (func_id)
    {
    case psci::kPsciVersion:
    {
        PsciCallResult res{};
        res.x0 = static_cast<i64>(version);
        return res;
    }
    case psci::kPsciFeatures:
    {
        const u32 queried = static_cast<u32>(arg1 & 0xFFFFFFFFULL);
        return MakeErrorResult(IsKnownPsciFuncId(queried) ? PsciReturn::kSuccess : PsciReturn::kNotSupported);
    }
    case psci::kCpuOn:
    {
        const u64 target_mpidr = arg1;
        const u64 entry_point = arg2;
        const u64 context_id = arg3;

        const i32 idx = table.FindByMpidr(target_mpidr);
        if (idx < 0)
        {
            return MakeErrorResult(PsciReturn::kInvalidParameters);
        }
        if (!IsValidEntryPoint(entry_point))
        {
            return MakeErrorResult(PsciReturn::kInvalidAddress);
        }

        PsciCpuSlot* slot = table.SlotMut(static_cast<u32>(idx));
        if (slot == nullptr)
        {
            return MakeErrorResult(PsciReturn::kInvalidParameters);
        }
        // Per PSCI DEN 0022D Section 5.1.4, a suspended core wakes via interrupt,
        // so CPU_ON targeting a suspended or already-online core returns ALREADY_ON.
        if (slot->state == PsciCpuPowerState::kOn || slot->state == PsciCpuPowerState::kSuspended)
        {
            return MakeErrorResult(PsciReturn::kAlreadyOn);
        }
        if (slot->state == PsciCpuPowerState::kOnPending)
        {
            return MakeErrorResult(PsciReturn::kOnPending);
        }

        slot->entry_point = entry_point;
        slot->context_id = context_id;
        ++slot->wake_count;
        if (defer_secondary_wake)
        {
            slot->state = PsciCpuPowerState::kOnPending;
        }
        else
        {
            slot->state = PsciCpuPowerState::kOn;
            if (on_cpu_wake != nullptr)
            {
                on_cpu_wake(wake_ctx, slot->mpidr, slot->entry_point, slot->context_id);
            }
        }
        return MakeErrorResult(PsciReturn::kSuccess);
    }
    case psci::kCpuOff:
    {
        PsciCpuSlot* caller = table.SlotMut(caller_cpu_idx);
        if (caller == nullptr || caller->state != PsciCpuPowerState::kOn)
        {
            return MakeErrorResult(PsciReturn::kDenied);
        }
        if (table.OnlineCount() <= 1u)
        {
            return MakeErrorResult(PsciReturn::kDenied);
        }
        caller->state = PsciCpuPowerState::kOff;
        return MakeErrorResult(PsciReturn::kSuccess);
    }
    case psci::kCpuSuspend:
    {
        PsciCpuSlot* caller = table.SlotMut(caller_cpu_idx);
        if (caller == nullptr || caller->state != PsciCpuPowerState::kOn)
        {
            return MakeErrorResult(PsciReturn::kDenied);
        }
        const u32 power_state = static_cast<u32>(arg1 & 0xFFFFFFFFULL);
        const bool is_powerdown = (power_state & psci::kPowerStateTypePowerdown) != 0u;
        if (is_powerdown && !IsValidEntryPoint(arg2))
        {
            return MakeErrorResult(PsciReturn::kInvalidAddress);
        }
        caller->power_state_param = power_state;
        if (is_powerdown)
        {
            caller->entry_point = arg2;
            caller->context_id = arg3;
            caller->state = PsciCpuPowerState::kSuspended;
        }
        return MakeErrorResult(PsciReturn::kSuccess);
    }
    case psci::kAffinityInfo:
    {
        const u64 target_aff = arg1;
        const u64 lowest_level_u64 = arg2;
        if (!IsValidMpidrEncoding(target_aff) || lowest_level_u64 > 3ULL)
        {
            return MakeErrorResult(PsciReturn::kInvalidParameters);
        }
        const u32 level = static_cast<u32>(lowest_level_u64);
        const u64 mask = AffinityMaskForLevel(level);
        const u64 masked_target = target_aff & mask;

        bool matched_any = false;
        bool any_on = false;
        bool any_pending = false;

        for (u32 i = 0u; i < table.PresentCount(); ++i)
        {
            const PsciCpuSlot* slot = table.Slot(i);
            if (slot == nullptr)
            {
                continue;
            }
            if ((slot->mpidr & mask) == masked_target)
            {
                matched_any = true;
                if (slot->state == PsciCpuPowerState::kOn)
                {
                    any_on = true;
                }
                else if (slot->state == PsciCpuPowerState::kOnPending)
                {
                    any_pending = true;
                }
            }
        }

        if (!matched_any)
        {
            return MakeErrorResult(PsciReturn::kInvalidParameters);
        }

        PsciCallResult res{};
        if (any_on)
        {
            res.x0 = static_cast<i64>(static_cast<i32>(PsciAffinityState::kOn));
        }
        else if (any_pending)
        {
            res.x0 = static_cast<i64>(static_cast<i32>(PsciAffinityState::kOnPending));
        }
        else
        {
            res.x0 = static_cast<i64>(static_cast<i32>(PsciAffinityState::kOff));
        }
        return res;
    }
    case psci::kSystemOff:
    {
        system_off_requested = true;
        for (u32 i = 0u; i < table.PresentCount(); ++i)
        {
            PsciCpuSlot* slot = table.SlotMut(i);
            if (slot != nullptr)
            {
                slot->state = PsciCpuPowerState::kOff;
            }
        }
        return MakeErrorResult(PsciReturn::kSuccess);
    }
    case psci::kSystemReset:
    {
        system_reset_requested = true;
        for (u32 i = 0u; i < table.PresentCount(); ++i)
        {
            PsciCpuSlot* slot = table.SlotMut(i);
            if (slot != nullptr)
            {
                slot->state = (i == table.boot_cpu_index) ? PsciCpuPowerState::kOn : PsciCpuPowerState::kOff;
            }
        }
        return MakeErrorResult(PsciReturn::kSuccess);
    }
    default:
        return MakeErrorResult(PsciReturn::kNotSupported);
    }
}

PsciCallOps MakeSyntheticPsciOps(SyntheticPsciConduit* conduit, PsciConduitType conduit_type)
{
    PsciCallOps ops{};
    if (conduit == nullptr)
    {
        ops.conduit = PsciConduitType::kNone;
        return ops;
    }
    ops.ctx = conduit;
    ops.conduit = conduit_type;
    ops.invoke = &SynthPsciInvoke;
    return ops;
}

PsciReturn PsciClient::Init(const PsciCallOps& call_ops)
{
    initialized = false;
    version = 0u;
    has_cpu_suspend = false;
    has_cpu_off = false;
    has_cpu_on = false;
    has_affinity_info = false;
    has_system_off = false;
    has_system_reset = false;

    if (call_ops.invoke == nullptr || call_ops.conduit == PsciConduitType::kNone)
    {
        return PsciReturn::kInvalidParameters;
    }

    const PsciCallResult ver_res = call_ops.invoke(call_ops.ctx, psci::kPsciVersion, 0u, 0u, 0u);
    if (ver_res.x0 < 0)
    {
        return DecodePsciReturn(ver_res.x0);
    }

    const u32 ver = static_cast<u32>(static_cast<u64>(ver_res.x0) & 0xFFFFFFFFULL);
    if (static_cast<u32>(PsciVersionMajor(ver)) < 1u)
    {
        return PsciReturn::kNotSupported;
    }

    ops = call_ops;
    version = ver;
    initialized = true;

    has_cpu_suspend = SupportsFeature(psci::kCpuSuspend);
    has_cpu_off = SupportsFeature(psci::kCpuOff);
    has_cpu_on = SupportsFeature(psci::kCpuOn);
    has_affinity_info = SupportsFeature(psci::kAffinityInfo);
    has_system_off = SupportsFeature(psci::kSystemOff);
    has_system_reset = SupportsFeature(psci::kSystemReset);
    return PsciReturn::kSuccess;
}

u32 PsciClient::Version() const
{
    return version;
}

u16 PsciClient::VersionMajor() const
{
    return PsciVersionMajor(version);
}

u16 PsciClient::VersionMinor() const
{
    return PsciVersionMinor(version);
}

bool PsciClient::SupportsFeature(u32 func_id) const
{
    if (!initialized)
    {
        return false;
    }
    const PsciCallResult res = ops.invoke(ops.ctx, psci::kPsciFeatures, static_cast<u64>(func_id), 0u, 0u);
    return res.x0 >= 0;
}

PsciReturn PsciClient::CpuOn(u64 target_mpidr, u64 entry_point, u64 context_id) const
{
    if (!initialized)
    {
        return PsciReturn::kNotSupported;
    }
    const PsciCallResult res = ops.invoke(ops.ctx, psci::kCpuOn, target_mpidr, entry_point, context_id);
    return DecodePsciReturn(res.x0);
}

PsciReturn PsciClient::CpuOff() const
{
    if (!initialized)
    {
        return PsciReturn::kNotSupported;
    }
    const PsciCallResult res = ops.invoke(ops.ctx, psci::kCpuOff, 0u, 0u, 0u);
    return DecodePsciReturn(res.x0);
}

PsciReturn PsciClient::CpuSuspend(u32 power_state, u64 entry_point, u64 context_id) const
{
    if (!initialized)
    {
        return PsciReturn::kNotSupported;
    }
    const PsciCallResult res =
        ops.invoke(ops.ctx, psci::kCpuSuspend, static_cast<u64>(power_state), entry_point, context_id);
    return DecodePsciReturn(res.x0);
}

PsciReturn PsciClient::AffinityInfo(u64 target_mpidr, u32 lowest_level, PsciAffinityState* out_state) const
{
    if (out_state == nullptr)
    {
        return PsciReturn::kInvalidParameters;
    }
    if (!initialized)
    {
        return PsciReturn::kNotSupported;
    }

    const PsciCallResult res =
        ops.invoke(ops.ctx, psci::kAffinityInfo, target_mpidr, static_cast<u64>(lowest_level), 0u);
    if (res.x0 < 0)
    {
        return DecodePsciReturn(res.x0);
    }

    const i32 state_val = static_cast<i32>(static_cast<u32>(static_cast<u64>(res.x0) & 0xFFFFFFFFULL));
    switch (state_val)
    {
    case 0:
        *out_state = PsciAffinityState::kOn;
        return PsciReturn::kSuccess;
    case 1:
        *out_state = PsciAffinityState::kOff;
        return PsciReturn::kSuccess;
    case 2:
        *out_state = PsciAffinityState::kOnPending;
        return PsciReturn::kSuccess;
    default:
        return PsciReturn::kInternalFailure;
    }
}

PsciReturn PsciClient::SystemOff() const
{
    if (!initialized)
    {
        return PsciReturn::kNotSupported;
    }
    const PsciCallResult res = ops.invoke(ops.ctx, psci::kSystemOff, 0u, 0u, 0u);
    return DecodePsciReturn(res.x0);
}

PsciReturn PsciClient::SystemReset() const
{
    if (!initialized)
    {
        return PsciReturn::kNotSupported;
    }
    const PsciCallResult res = ops.invoke(ops.ctx, psci::kSystemReset, 0u, 0u, 0u);
    return DecodePsciReturn(res.x0);
}

PsciReturn PsciClient::BringUpSecondaries(PsciCpuTable* target_table, u64 entry_point, u32* out_started) const
{
    if (out_started != nullptr)
    {
        *out_started = 0u;
    }
    if (!initialized)
    {
        return PsciReturn::kNotSupported;
    }
    if (target_table == nullptr)
    {
        return PsciReturn::kInvalidParameters;
    }

    u32 started = 0u;
    for (u32 i = 0u; i < target_table->PresentCount(); ++i)
    {
        PsciCpuSlot* slot = target_table->SlotMut(i);
        if (slot == nullptr || slot->state == PsciCpuPowerState::kOn)
        {
            continue;
        }
        const PsciReturn st = CpuOn(slot->mpidr, entry_point, static_cast<u64>(i));
        if (st != PsciReturn::kSuccess)
        {
            if (out_started != nullptr)
            {
                *out_started = started;
            }
            return st;
        }
        slot->entry_point = entry_point;
        slot->context_id = static_cast<u64>(i);
        ++slot->wake_count;

        PsciAffinityState aff_state = PsciAffinityState::kOnPending;
        if (AffinityInfo(slot->mpidr, 0u, &aff_state) == PsciReturn::kSuccess && aff_state == PsciAffinityState::kOn)
        {
            slot->state = PsciCpuPowerState::kOn;
        }
        else
        {
            slot->state = PsciCpuPowerState::kOnPending;
        }
        ++started;
    }

    if (out_started != nullptr)
    {
        *out_started = started;
    }
    return PsciReturn::kSuccess;
}

} // namespace duetos::arch::aarch64
