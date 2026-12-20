#pragma once

#include "util/types.h"

/*
 * DuetOS — S0ix Modern Standby (ACPI Low-Power S0 Idle / LPS0) state machine.
 *
 * Implements the freestanding S0ix lifecycle:
 *
 *   Active -> ScreenOff -> Lps0Entry -> DeepIdle -> Lps0Exit -> Active
 *
 * Covers:
 *   - ACPI Low-Power S0 Idle `_DSM` UUID & function-index encoder:
 *       * Intel / Microsoft UUID: c4eb40a0-6cd2-11e2-bcfd-0800200c9a66
 *       * AMD LPS0 UUID:          e3f32452-febc-43ce-9039-932122d37721
 *       * Functions: 0=Enum, 3=ScreenOff, 4=ScreenOn, 5=Entry, 6=Exit
 *   - Wake-source bitmask (RTC, PowerButton, Lid, Keyboard/HID, Network WoL,
 *     EC `_Qxx`) and qualifying-wake matching
 *   - Per-device S0ix quiesce/resume veto & reverse-order rollback tracking
 *   - x86_64 MWAIT sub-C-state hint planner (`EncodeMwaitHint`), CPUID.05H
 *     deepest-hint selection, PC10/C10 residency accounting, and bounded
 *     spurious-wake recovery
 *
 * Header-defined state machine is 100% freestanding with zero heap allocation
 * and zero inline assembly so both the bare-metal ELF64 kernel and Clang-18 /
 * MSVC host unit tests compile the exact same logic.
 */

namespace duetos::power
{

// ---------------------------------------------------------------------------
// S0ix state machine lifecycle states & outcomes.
// ---------------------------------------------------------------------------

enum class S0ixState : u8
{
    Active = 0,
    ScreenOff = 1,
    Lps0Entry = 2,
    DeepIdle = 3,
    Lps0Exit = 4,
};

enum class S0ixOutcome : u8
{
    Resumed = 0,           // Entered DeepIdle and returned cleanly to Active
    Unsupported,           // Platform FADT lacks LOW_POWER_S0_IDLE_CAPABLE
    InvalidState,          // Called while not in Active (re-entrant / busy)
    NoWakeSources,         // Armed wake-source mask is empty
    DeviceVetoed,          // Permanent or quiesce-time device veto (rolled back)
    Lps0DsmFailed,         // Firmware LPS0 _DSM ScreenOff/Entry failed (rolled back)
    SpuriousWakeExhausted, // Exhausted spurious-wake retry budget without wake
};

constexpr const char* S0ixStateName(S0ixState state)
{
    switch (state)
    {
    case S0ixState::Active:
        return "active";
    case S0ixState::ScreenOff:
        return "screen-off";
    case S0ixState::Lps0Entry:
        return "lps0-entry";
    case S0ixState::DeepIdle:
        return "deep-idle";
    case S0ixState::Lps0Exit:
        return "lps0-exit";
    }
    return "unknown";
}

constexpr const char* S0ixOutcomeName(S0ixOutcome outcome)
{
    switch (outcome)
    {
    case S0ixOutcome::Resumed:
        return "resumed";
    case S0ixOutcome::Unsupported:
        return "unsupported";
    case S0ixOutcome::InvalidState:
        return "invalid-state";
    case S0ixOutcome::NoWakeSources:
        return "no-wake-sources";
    case S0ixOutcome::DeviceVetoed:
        return "device-vetoed";
    case S0ixOutcome::Lps0DsmFailed:
        return "lps0-dsm-failed";
    case S0ixOutcome::SpuriousWakeExhausted:
        return "spurious-wake-exhausted";
    }
    return "unknown";
}

constexpr bool S0ixTransitionAllowed(S0ixState from, S0ixState to)
{
    switch (from)
    {
    case S0ixState::Active:
        return to == S0ixState::ScreenOff;
    case S0ixState::ScreenOff:
        return to == S0ixState::Lps0Entry || to == S0ixState::Active;
    case S0ixState::Lps0Entry:
        return to == S0ixState::DeepIdle || to == S0ixState::Lps0Exit || to == S0ixState::Active;
    case S0ixState::DeepIdle:
        return to == S0ixState::Lps0Exit;
    case S0ixState::Lps0Exit:
        return to == S0ixState::Active;
    }
    return false;
}

// ---------------------------------------------------------------------------
// ACPI Low-Power S0 Idle (`_DSM`) UUID & function-index codec.
// ---------------------------------------------------------------------------

enum class Lps0DsmVendor : u8
{
    IntelMicrosoft = 0,
    Amd = 1,
};

enum class Lps0DsmFunction : u32
{
    Enum = 0u,
    ScreenOff = 3u,
    ScreenOn = 4u,
    Entry = 5u,
    Exit = 6u,
};

// ACPI mixed-endian `ToUUID` 16-byte wire encodings (Data1 LE32, Data2 LE16,
// Data3 LE16, Data4 BE 8 bytes) per ACPI 6.5 §19.6.142:
//   Intel/MS: c4eb40a0-6cd2-11e2-bcfd-0800200c9a66
//   AMD:      e3f32452-febc-43ce-9039-932122d37721
inline constexpr u8 kLps0UuidIntelMicrosoft[16] = {
    0xA0u, 0x40u, 0xEBu, 0xC4u, 0xD2u, 0x6Cu, 0xE2u, 0x11u, 0xBCu, 0xFDu, 0x08u, 0x00u, 0x20u, 0x0Cu, 0x9Au, 0x66u,
};

inline constexpr u8 kLps0UuidAmd[16] = {
    0x52u, 0x24u, 0xF3u, 0xE3u, 0xBCu, 0xFEu, 0xCEu, 0x43u, 0x90u, 0x39u, 0x93u, 0x21u, 0x22u, 0xD3u, 0x77u, 0x21u,
};

inline constexpr u32 kLps0DsmMaskAllStandard = (1u << 0u) | (1u << 3u) | (1u << 4u) | (1u << 5u) | (1u << 6u);

struct Lps0DsmCall
{
    bool valid = false;
    Lps0DsmVendor vendor = Lps0DsmVendor::IntelMicrosoft;
    u8 uuid_bytes[16]{};
    u32 revision_id = 0u;
    u32 function_index = 0u;
    bool supported_by_mask = false;
};

constexpr bool Lps0FunctionIndexValid(u32 fn_idx)
{
    return fn_idx == static_cast<u32>(Lps0DsmFunction::Enum) ||
           fn_idx == static_cast<u32>(Lps0DsmFunction::ScreenOff) ||
           fn_idx == static_cast<u32>(Lps0DsmFunction::ScreenOn) ||
           fn_idx == static_cast<u32>(Lps0DsmFunction::Entry) || fn_idx == static_cast<u32>(Lps0DsmFunction::Exit);
}

constexpr bool Lps0UuidMatches(const u8 bytes[16], Lps0DsmVendor vendor)
{
    if (bytes == nullptr)
    {
        return false;
    }
    const u8* ref = (vendor == Lps0DsmVendor::Amd) ? kLps0UuidAmd : kLps0UuidIntelMicrosoft;
    for (u32 i = 0u; i < 16u; ++i)
    {
        if (bytes[i] != ref[i])
        {
            return false;
        }
    }
    return true;
}

/// Encode an ACPI Low-Power S0 Idle `_DSM` invocation descriptor with exact
/// 16-byte ACPI `ToUUID` wire bytes and function-support bitmask validation.
constexpr Lps0DsmCall EncodeLps0DsmCall(Lps0DsmVendor vendor, Lps0DsmFunction fn,
                                        u32 enum_function_mask = kLps0DsmMaskAllStandard, u32 revision_id = 0u)
{
    Lps0DsmCall call{};
    const u32 fn_idx = static_cast<u32>(fn);
    if (!Lps0FunctionIndexValid(fn_idx))
    {
        return call;
    }
    const u8* src = (vendor == Lps0DsmVendor::Amd) ? kLps0UuidAmd : kLps0UuidIntelMicrosoft;
    for (u32 i = 0u; i < 16u; ++i)
    {
        call.uuid_bytes[i] = src[i];
    }
    call.valid = true;
    call.vendor = vendor;
    call.revision_id = revision_id;
    call.function_index = fn_idx;
    if (fn_idx == 0u)
    {
        call.supported_by_mask = (enum_function_mask & 1u) != 0u;
    }
    else
    {
        call.supported_by_mask = ((enum_function_mask & 1u) != 0u) && ((enum_function_mask & (1u << fn_idx)) != 0u);
    }
    return call;
}

/// Decode a little-endian `_DSM` function-0 returned Buffer into a 32-bit
/// supported-function bitmask (clamping at 4 bytes).
constexpr u32 Lps0DecodeFunctionMask(const u8* buf, u32 len)
{
    if (buf == nullptr || len == 0u)
    {
        return 0u;
    }
    const u32 take = (len > 4u) ? 4u : len;
    u32 mask = 0u;
    for (u32 i = 0u; i < take; ++i)
    {
        mask |= static_cast<u32>(buf[i]) << (i * 8u);
    }
    return mask;
}

// ---------------------------------------------------------------------------
// Wake-source bitmask.
// ---------------------------------------------------------------------------

inline constexpr u32 kS0ixWakeNone = 0u;
inline constexpr u32 kS0ixWakeRtc = 1u << 0;
inline constexpr u32 kS0ixWakePowerButton = 1u << 1;
inline constexpr u32 kS0ixWakeLid = 1u << 2;
inline constexpr u32 kS0ixWakeKeyboardHid = 1u << 3;
inline constexpr u32 kS0ixWakeNetworkWol = 1u << 4;
inline constexpr u32 kS0ixWakeEcQuery = 1u << 5;
inline constexpr u32 kS0ixWakeAllKnown =
    kS0ixWakeRtc | kS0ixWakePowerButton | kS0ixWakeLid | kS0ixWakeKeyboardHid | kS0ixWakeNetworkWol | kS0ixWakeEcQuery;
inline constexpr u32 kS0ixDefaultWakeMask =
    kS0ixWakeRtc | kS0ixWakePowerButton | kS0ixWakeLid | kS0ixWakeKeyboardHid | kS0ixWakeEcQuery;
inline constexpr u32 kS0ixUseConfiguredWakeMask = 0xFFFFFFFFu;

constexpr u32 S0ixSanitizeWakeMask(u32 mask)
{
    return mask & kS0ixWakeAllKnown;
}

/// Wake causes the deep-idle hook observed: the EC `_Qxx` wake sources it
/// drained, the PM1 power-button fixed event it captured and the RTC alarm
/// (PM1 RTC_STS or the CMOS alarm flag). Sanitized to known bits. The
/// caller still masks with the armed set (S0ixCompleteIdleWake). Pure.
constexpr u32 S0ixDecodeWakeCause(u32 ec_wake_sources, bool pm1_power_button, bool rtc_alarm)
{
    u32 w = ec_wake_sources;
    if (pm1_power_button)
        w |= kS0ixWakePowerButton;
    if (rtc_alarm)
        w |= kS0ixWakeRtc;
    return S0ixSanitizeWakeMask(w);
}

constexpr bool S0ixWakeEventMatchesMask(u32 armed_mask, u32 observed_sources)
{
    return (S0ixSanitizeWakeMask(armed_mask) & S0ixSanitizeWakeMask(observed_sources)) != 0u;
}

// ---------------------------------------------------------------------------
// x86_64 MWAIT sub-C-state hint planner & PC10/C10 residency accounting.
// ---------------------------------------------------------------------------

// Intel SDM Vol. 2B MWAIT EAX[7:4] target C-state codes & CPUID.05H EDX nibbles:
//   nibble 1 -> C1 (hint 0x0x), nibble 3 -> C6 (0x2x), nibble 4 -> C7 (0x3x),
//   nibble 5 -> C8 (0x4x), nibble 6 -> C9 (0x5x), nibble 7 -> C10/PC10 (0x6x).
inline constexpr u8 kMwaitCstateC1 = 0x0u;
inline constexpr u8 kMwaitCstateC2 = 0x1u;
inline constexpr u8 kMwaitCstateC6 = 0x2u;
inline constexpr u8 kMwaitCstateC7 = 0x3u;
inline constexpr u8 kMwaitCstateC8 = 0x4u;
inline constexpr u8 kMwaitCstateC9 = 0x5u;
inline constexpr u8 kMwaitCstateC10 = 0x6u;
inline constexpr u32 kMwaitEcxBreakOnInterrupt = 1u << 0;
inline constexpr u32 kMsrPkgC10Residency = 0x632u;

/// Encode x86_64 `MWAIT` EAX target hint: bits [7:4] = cstate, bits [3:0] = substate.
constexpr u32 EncodeMwaitHint(u8 cstate, u8 substate)
{
    return ((static_cast<u32>(cstate) & 0x0Fu) << 4u) | (static_cast<u32>(substate) & 0x0Fu);
}

constexpr u8 DecodeMwaitHintCstate(u32 hint)
{
    return static_cast<u8>((hint >> 4u) & 0x0Fu);
}

constexpr u8 DecodeMwaitHintSubstate(u32 hint)
{
    return static_cast<u8>(hint & 0x0Fu);
}

struct MwaitPlan
{
    bool supported = false;
    u32 eax_hint = 0u;
    u32 ecx_extensions = 0u;
    u8 target_cstate = 0u;
    u8 target_substate = 0u;
    bool pc10_capable = false;
};

/// Select the deepest supported MWAIT C-state/sub-state hint from CPUID leaf
/// 0x05 ECX/EDX. When `prefer_pc10` is true and CPUID.05H advertises C10
/// sub-states (EDX[31:28] > 0), selects C10/PC10 (`0x6x`).
constexpr MwaitPlan PlanDeepestMwaitHint(u32 cpuid05_ecx, u32 cpuid05_edx, bool prefer_pc10 = true)
{
    MwaitPlan plan{};
    if ((cpuid05_ecx & 0x1u) == 0u)
    {
        return plan;
    }

    plan.pc10_capable = ((cpuid05_edx >> 28u) & 0xFu) != 0u;
    const u32 max_nibble = prefer_pc10 ? 7u : 5u;

    for (u32 nib = max_nibble; nib >= 1u; --nib)
    {
        const u32 sub_count = (cpuid05_edx >> (nib * 4u)) & 0xFu;
        if (sub_count != 0u)
        {
            const u8 cstate = static_cast<u8>(nib - 1u);
            const u8 substate = static_cast<u8>(sub_count - 1u);
            plan.supported = true;
            plan.target_cstate = cstate;
            plan.target_substate = substate;
            plan.eax_hint = EncodeMwaitHint(cstate, substate);
            plan.ecx_extensions = ((cpuid05_ecx & 0x2u) != 0u) ? kMwaitEcxBreakOnInterrupt : 0u;
            return plan;
        }
    }
    return plan;
}

/// Overflow-safe monotonic residency counter delta (returns 0 on non-monotonic
/// or stagnant hardware readings).
constexpr u64 ComputePc10ResidencyDelta(u64 before_ticks, u64 after_ticks)
{
    return (after_ticks >= before_ticks) ? (after_ticks - before_ticks) : 0ULL;
}

// ---------------------------------------------------------------------------
// S0ix per-device quiesce/resume registry & freestanding state machine.
// ---------------------------------------------------------------------------

inline constexpr u32 kMaxS0ixDevices = 16u;
inline constexpr u32 kMaxS0ixVetoes = 16u;
inline constexpr u32 kMaxS0ixTransitionTrace = 16u;
inline constexpr u32 kDefaultS0ixMaxSpuriousWakes = 16u;
inline constexpr u32 kMaxS0ixSpuriousWakesCap = 256u;

enum class S0ixDeviceVerdict : u8
{
    Ready = 0,
    Veto = 1,
};

struct S0ixDeviceEntry
{
    const char* name = nullptr;
    S0ixDeviceVerdict (*quiesce)(void* ctx) = nullptr;
    void (*resume)(void* ctx) = nullptr;
    void* ctx = nullptr;
    bool quiesced = false;
};

struct S0ixVetoEntry
{
    const char* name = nullptr;
    const char* reason = nullptr;
};

struct S0ixIdleWakeResult
{
    u32 wake_sources = kS0ixWakeNone;
    u64 elapsed_ns = 0ULL;
    u64 pc10_delta_ns = 0ULL;
    bool hardware_error = false;
    u8 ec_query_code = 0u;
};

struct S0ixPlatformHooks
{
    bool (*lps0_dsm)(const Lps0DsmCall& call, void* ctx) = nullptr;
    S0ixIdleWakeResult (*enter_deep_idle)(const MwaitPlan& plan, u32 armed_wake_mask, u32 retry_idx,
                                          void* ctx) = nullptr;
    void* ctx = nullptr;
    u32 (*poll_wake_cause)(u8* out_ec_query_code, void* ctx) = nullptr;
};

struct S0ixConfig
{
    Lps0DsmVendor dsm_vendor = Lps0DsmVendor::IntelMicrosoft;
    u32 dsm_revision = 0u;
    u32 dsm_supported_mask = kLps0DsmMaskAllStandard;
    u32 max_spurious_wakes = kDefaultS0ixMaxSpuriousWakes;
    MwaitPlan mwait_plan = {true, EncodeMwaitHint(kMwaitCstateC10, 0u), kMwaitEcxBreakOnInterrupt, kMwaitCstateC10, 0u,
                            true};
    u32 idle_budget_ms = 0u;
};

struct S0ixResidencyStats
{
    u64 total_cycles_entered = 0ULL;
    u64 total_cycles_resumed = 0ULL;
    u64 total_vetoes = 0ULL;
    u64 total_rollbacks = 0ULL;
    u64 total_spurious_wakes = 0ULL;
    u64 deep_idle_ns = 0ULL;
    u64 pc10_residency_ns = 0ULL;
    u64 last_cycle_idle_ns = 0ULL;
    u64 last_cycle_pc10_ns = 0ULL;
    u32 last_wake_sources = kS0ixWakeNone;
    u32 last_spurious_retries = 0u;
    const char* last_veto_name = nullptr;
    u64 last_idle_budget_ms = 0ULL;
    u8 last_ec_wake_query = 0u;
    u64 total_ec_wakes = 0ULL;
    u64 total_budget_expirations = 0ULL;
};

class S0ixStateMachine
{
  public:
    constexpr S0ixStateMachine() = default;

    void Reset()
    {
        m_state = S0ixState::Active;
        m_cfg = S0ixConfig{};
        m_wake_mask = kS0ixDefaultWakeMask;
        for (u32 i = 0u; i < kMaxS0ixDevices; ++i)
        {
            m_devices[i] = S0ixDeviceEntry{};
        }
        for (u32 i = 0u; i < kMaxS0ixVetoes; ++i)
        {
            m_vetoes[i] = S0ixVetoEntry{};
        }
        m_device_count = 0u;
        m_veto_count = 0u;
        m_stats = S0ixResidencyStats{};
        m_trace_count = 0u;
    }

    void Configure(const S0ixConfig& cfg)
    {
        m_cfg = cfg;
        if (m_cfg.max_spurious_wakes > kMaxS0ixSpuriousWakesCap)
        {
            m_cfg.max_spurious_wakes = kMaxS0ixSpuriousWakesCap;
        }
    }

    const S0ixConfig& Config() const { return m_cfg; }

    bool SetWakeMask(u32 mask)
    {
        const u32 clean = S0ixSanitizeWakeMask(mask);
        if (clean == kS0ixWakeNone)
        {
            return false;
        }
        m_wake_mask = clean;
        return true;
    }

    u32 WakeMask() const { return m_wake_mask; }

    bool RegisterDevice(const char* name, S0ixDeviceVerdict (*quiesce)(void* ctx), void (*resume)(void* ctx),
                        void* ctx = nullptr)
    {
        if (name == nullptr || resume == nullptr || m_device_count >= kMaxS0ixDevices)
        {
            return false;
        }
        m_devices[m_device_count++] = S0ixDeviceEntry{name, quiesce, resume, ctx, false};
        return true;
    }

    bool RegisterVeto(const char* name, const char* reason)
    {
        if (name == nullptr || reason == nullptr || m_veto_count >= kMaxS0ixVetoes)
        {
            return false;
        }
        m_vetoes[m_veto_count++] = S0ixVetoEntry{name, reason};
        return true;
    }

    S0ixState State() const { return m_state; }

    const S0ixResidencyStats& Stats() const { return m_stats; }

    u32 DeviceCount() const { return m_device_count; }

    u32 VetoCount() const { return m_veto_count; }

    u32 LastTransitionCount() const { return m_trace_count; }

    S0ixState TransitionAt(u32 idx) const { return (idx < m_trace_count) ? m_trace[idx] : S0ixState::Active; }

    /// Record a refusal/rollback produced by an outer suspend participant or
    /// global `PowerSuspendVeto` before S0ix `RunCycle` enters LPS0.
    void RecordExternalVeto(const char* name, u32 rolled_back_count = 0u)
    {
        ++m_stats.total_vetoes;
        m_stats.last_veto_name = name;
        m_stats.total_rollbacks += static_cast<u64>(rolled_back_count);
    }

    /// Execute one complete S0ix Modern Standby transition cycle:
    ///   Active -> ScreenOff -> Lps0Entry -> DeepIdle -> Lps0Exit -> Active
    /// with full device veto/rollback, LPS0 `_DSM` sequencing, MWAIT PC10/C10
    /// residency accounting, EC `_Qxx` wake-cause polling, optional idle budget
    /// enforcement (`idle_budget_ms`), and bounded spurious-wake recovery.
    S0ixOutcome RunCycle(bool platform_s0ix_capable, u32 wake_mask, const S0ixPlatformHooks& hooks,
                         u32 idle_budget_ms = 0u)
    {
        if (m_state != S0ixState::Active)
        {
            return S0ixOutcome::InvalidState;
        }
        if (!platform_s0ix_capable)
        {
            return S0ixOutcome::Unsupported;
        }
        const u32 armed = S0ixSanitizeWakeMask(wake_mask);
        if (armed == kS0ixWakeNone)
        {
            return S0ixOutcome::NoWakeSources;
        }
        if (m_veto_count != 0u)
        {
            ++m_stats.total_vetoes;
            m_stats.last_veto_name = m_vetoes[0].name;
            return S0ixOutcome::DeviceVetoed;
        }

        m_trace_count = 0u;
        RecordTrace(S0ixState::Active);

        // 1. Active -> ScreenOff + LPS0 ScreenOff _DSM (fn 3).
        if (!AdvanceTo(S0ixState::ScreenOff))
        {
            return S0ixOutcome::InvalidState;
        }
        if (!InvokeDsmIfSupported(Lps0DsmFunction::ScreenOff, hooks))
        {
            (void)AdvanceTo(S0ixState::Active);
            return S0ixOutcome::Lps0DsmFailed;
        }

        // 2. Per-device S0ix quiesce in registration order; reverse-order rollback on veto.
        u32 quiesced_count = 0u;
        for (u32 i = 0u; i < m_device_count; ++i)
        {
            if (m_devices[i].quiesce != nullptr)
            {
                if (m_devices[i].quiesce(m_devices[i].ctx) != S0ixDeviceVerdict::Ready)
                {
                    ++m_stats.total_vetoes;
                    m_stats.last_veto_name = m_devices[i].name;
                    RollbackDevices(quiesced_count, /*count_rollback=*/true);
                    (void)InvokeDsmIfSupported(Lps0DsmFunction::ScreenOn, hooks);
                    (void)AdvanceTo(S0ixState::Active);
                    return S0ixOutcome::DeviceVetoed;
                }
            }
            m_devices[i].quiesced = true;
            ++quiesced_count;
        }

        // 3. ScreenOff -> Lps0Entry + LPS0 Entry _DSM (fn 5).
        if (!AdvanceTo(S0ixState::Lps0Entry))
        {
            RollbackDevices(quiesced_count, /*count_rollback=*/true);
            (void)InvokeDsmIfSupported(Lps0DsmFunction::ScreenOn, hooks);
            m_state = S0ixState::Active;
            return S0ixOutcome::InvalidState;
        }
        if (!InvokeDsmIfSupported(Lps0DsmFunction::Entry, hooks))
        {
            RollbackDevices(quiesced_count, /*count_rollback=*/true);
            (void)InvokeDsmIfSupported(Lps0DsmFunction::ScreenOn, hooks);
            (void)AdvanceTo(S0ixState::Active);
            return S0ixOutcome::Lps0DsmFailed;
        }

        // 4. Lps0Entry -> DeepIdle (MWAIT residency + bounded spurious-wake recovery).
        (void)AdvanceTo(S0ixState::DeepIdle);
        ++m_stats.total_cycles_entered;
        m_stats.last_cycle_idle_ns = 0ULL;
        m_stats.last_cycle_pc10_ns = 0ULL;
        m_stats.last_wake_sources = kS0ixWakeNone;
        m_stats.last_spurious_retries = 0u;
        const u32 effective_budget_ms = (idle_budget_ms != 0u) ? idle_budget_ms : m_cfg.idle_budget_ms;
        m_stats.last_idle_budget_ms = effective_budget_ms;
        m_stats.last_ec_wake_query = 0u;
        const u64 budget_ns = static_cast<u64>(effective_budget_ms) * 1000000ULL;

        const u32 max_retries =
            (m_cfg.max_spurious_wakes > kMaxS0ixSpuriousWakesCap) ? kMaxS0ixSpuriousWakesCap : m_cfg.max_spurious_wakes;
        bool woke_cleanly = false;
        for (u32 retry = 0u; retry <= max_retries; ++retry)
        {
            S0ixIdleWakeResult wake{};
            if (hooks.enter_deep_idle != nullptr)
            {
                wake = hooks.enter_deep_idle(m_cfg.mwait_plan, armed, retry, hooks.ctx);
            }
            if (wake.ec_query_code != 0u)
            {
                m_stats.last_ec_wake_query = wake.ec_query_code;
            }
            if (hooks.poll_wake_cause != nullptr)
            {
                u8 polled_code = 0u;
                const u32 polled_mask = hooks.poll_wake_cause(&polled_code, hooks.ctx);
                if (polled_mask != kS0ixWakeNone)
                {
                    wake.wake_sources |= polled_mask;
                    if (polled_code != 0u)
                    {
                        m_stats.last_ec_wake_query = polled_code;
                    }
                }
            }
            m_stats.deep_idle_ns += wake.elapsed_ns;
            m_stats.last_cycle_idle_ns += wake.elapsed_ns;
            m_stats.pc10_residency_ns += wake.pc10_delta_ns;
            m_stats.last_cycle_pc10_ns += wake.pc10_delta_ns;

            if (!wake.hardware_error && S0ixWakeEventMatchesMask(armed, wake.wake_sources))
            {
                m_stats.last_wake_sources = S0ixSanitizeWakeMask(wake.wake_sources) & armed;
                if ((m_stats.last_wake_sources & kS0ixWakeEcQuery) != 0u || m_stats.last_ec_wake_query != 0u)
                {
                    ++m_stats.total_ec_wakes;
                }
                woke_cleanly = true;
                break;
            }
            ++m_stats.total_spurious_wakes;
            ++m_stats.last_spurious_retries;
            if (budget_ns != 0ULL && m_stats.last_cycle_idle_ns >= budget_ns)
            {
                ++m_stats.total_budget_expirations;
                break;
            }
        }

        // 5. DeepIdle -> Lps0Exit -> Active: LPS0 Exit (fn 6), reverse device resume, ScreenOn (fn 4).
        (void)AdvanceTo(S0ixState::Lps0Exit);
        (void)InvokeDsmIfSupported(Lps0DsmFunction::Exit, hooks);
        RollbackDevices(quiesced_count, /*count_rollback=*/false);
        (void)InvokeDsmIfSupported(Lps0DsmFunction::ScreenOn, hooks);
        (void)AdvanceTo(S0ixState::Active);

        if (woke_cleanly)
        {
            ++m_stats.total_cycles_resumed;
            return S0ixOutcome::Resumed;
        }
        return S0ixOutcome::SpuriousWakeExhausted;
    }

  private:
    void RecordTrace(S0ixState st)
    {
        if (m_trace_count < kMaxS0ixTransitionTrace)
        {
            m_trace[m_trace_count++] = st;
        }
    }

    bool AdvanceTo(S0ixState next)
    {
        if (!S0ixTransitionAllowed(m_state, next))
        {
            return false;
        }
        m_state = next;
        RecordTrace(next);
        return true;
    }

    bool InvokeDsmIfSupported(Lps0DsmFunction fn, const S0ixPlatformHooks& hooks) const
    {
        if (hooks.lps0_dsm == nullptr)
        {
            return true;
        }
        const Lps0DsmCall call = EncodeLps0DsmCall(m_cfg.dsm_vendor, fn, m_cfg.dsm_supported_mask, m_cfg.dsm_revision);
        if (!call.valid)
        {
            return false;
        }
        if (!call.supported_by_mask)
        {
            return true;
        }
        return hooks.lps0_dsm(call, hooks.ctx);
    }

    void RollbackDevices(u32 count, bool count_rollback)
    {
        for (u32 k = count; k > 0u; --k)
        {
            S0ixDeviceEntry& dev = m_devices[k - 1u];
            if (dev.quiesced)
            {
                dev.resume(dev.ctx);
                dev.quiesced = false;
                if (count_rollback)
                {
                    ++m_stats.total_rollbacks;
                }
            }
        }
    }

    S0ixState m_state = S0ixState::Active;
    S0ixConfig m_cfg{};
    u32 m_wake_mask = kS0ixDefaultWakeMask;
    S0ixDeviceEntry m_devices[kMaxS0ixDevices]{};
    u32 m_device_count = 0u;
    S0ixVetoEntry m_vetoes[kMaxS0ixVetoes]{};
    u32 m_veto_count = 0u;
    S0ixResidencyStats m_stats{};
    S0ixState m_trace[kMaxS0ixTransitionTrace]{};
    u32 m_trace_count = 0u;
};

// ---------------------------------------------------------------------------
// Out-of-line runtime helpers implemented in kernel/power/s0ix_state.cpp.
// ---------------------------------------------------------------------------

/// Probe CPUID leaf 0x05 for x86_64 MONITOR/MWAIT sub-C-state capabilities.
bool S0ixProbeCpuMwait(MwaitPlan* out_plan, bool prefer_pc10 = true);

/// Build the deep-idle result the kernel hook reports once MWAIT/HLT has
/// returned. `ec_wake_sources` is the wake mask decoded from EC `_Qxx`
/// events drained after the wake. Only observed causes that were armed
/// are reported: any interrupt ends MWAIT/HLT (the scheduler tick, an
/// unrelated device IRQ), and one with no decoded cause yields
/// `kS0ixWakeNone`, which `RunCycle` counts as a spurious wake and
/// re-enters idle. The armed mask is never reported in place of a cause.
S0ixIdleWakeResult S0ixCompleteIdleWake(const MwaitPlan& plan, u32 armed_wake_mask, u64 elapsed_ns, u32 ec_wake_sources,
                                        u8 ec_query_code);

/// Re-idle window of one default deep-idle hook call when no idle budget is
/// set: RunCycle's spurious retries then bound the cycle at about
/// (max_spurious_wakes + 1) windows.
inline constexpr u64 kS0ixDeepIdleWindowNs = 1'000'000'000ULL;
/// Slack past the whole-second CMOS alarm time (RTC update cycle, RTC vs TSC
/// rate) so the alarm lands inside the window that waits for it.
inline constexpr u64 kS0ixRtcAlarmSlackNs = 250'000'000ULL;

/// Re-idle window of one default deep-idle hook call for an effective idle
/// budget of `budget_ms` (0 = none). With a budget one call covers all of it,
/// so RunCycle never spends its spurious retries on 1 s windows before a long
/// budget's wake: with `rtc_alarm` (RTC wake armed, budget >= 1 s,
/// PowerEnterS0ix's CMOS alarm fires within ceil(budget / 1 s) s of arming)
/// the window is that many whole seconds plus kS0ixRtcAlarmSlackNs; otherwise
/// it is the budget itself. Pure.
constexpr u64 S0ixDeepIdleWindowNs(u32 budget_ms, bool rtc_alarm)
{
    if (budget_ms == 0u)
    {
        return kS0ixDeepIdleWindowNs;
    }
    if (rtc_alarm && budget_ms >= 1000u)
    {
        const u64 alarm_s = (static_cast<u64>(budget_ms) + 999u) / 1000u;
        return alarm_s * 1'000'000'000ULL + kS0ixRtcAlarmSlackNs;
    }
    return static_cast<u64>(budget_ms) * 1'000'000ULL;
}

/// Default kernel platform hooks wiring ACPI LPS0 `_DSM` AML evaluation and
/// bounded MWAIT/HLT idle residency measurement.
const S0ixPlatformHooks& S0ixDefaultKernelHooks();

/// Kernel build only: publishes the effective idle budget (ms, 0 = none) the
/// default deep-idle hook sizes its window from (S0ixDeepIdleWindowNs).
void S0ixSetDeepIdleBudgetMs(u32 budget_ms);

/// Kernel build only: publishes whether PowerEnterS0ix armed the CMOS alarm
/// for this cycle. RTC wake is attributed only when it did (stale alarm
/// registers from an earlier cycle must not read as a wake).
void S0ixSetDeepIdleRtcAlarmArmed(bool armed);

/// Boot/host self-test validating LPS0 UUID codecs, MWAIT hint planning,
/// full S0ix transition trace, veto rollback, and spurious-wake recovery.
void S0ixSelfTest();

} // namespace duetos::power
