#pragma once

#include "util/types.h"

/*
 * DuetOS — ACPI Display Backlight Controller & Freestanding Policy.
 *
 * Bridges the ACPI video brightness evaluator (`acpi::AcpiBacklightLevels`,
 * `AcpiBacklightGet`, `AcpiBacklightSet` in `kernel/acpi/acpi_power.h`) to
 * kernel UI surfaces (Settings -> Display, Ctrl+Alt+F5/F6 hotkeys, and the
 * `brightness` shell command).
 *
 * FREESTANDING POLICY CORE:
 *   All clamping, `_BCL` table normalization (dedup + ascending sort + range
 *   filtering), nearest-level snapping, discrete/10%-step navigation, bar
 *   coordinate mapping, status formatting, and the mockable `BacklightController`
 *   state machine live in this header with zero hardware or kernel-global
 *   dependencies so `tests/host/test_backlight_control.cpp` exercises the exact
 *   kernel logic under ASan + UBSan.
 *
 * HARDWARE HONESTY:
 *   When firmware does not declare a valid ACPI `_BCL` brightness table (e.g.
 *   QEMU or desktop monitors without ACPI video AML), status remains
 *   `BacklightStatus::Unavailable`, `level_valid` stays false, `level_pct`
 *   stays `kBacklightLevelUnknown` (255), and every write returns
 *   `BacklightOpResult::Unavailable` without fabricating hardware success.
 *
 * PRIVILEGE POLICY:
 *   Display brightness is a non-privileged interactive user-session comfort
 *   setting, matching master audio volume (`settings_sound.cpp`) and desktop
 *   theme (`CmdTheme`). All requested levels are clamped to `[0, 100]` and
 *   snapped strictly to firmware-advertised `_BCL` entries before `_BCM`.
 *
 * GAP: per-vendor GPU PWM / WMI backlight drivers (Intel/AMD/vendor-WMI) for
 * non-ACPI laptops are not implemented — only ACPI `_BCL`/`_BQC`/`_BCM` is
 * wired today.
 */

namespace duetos::drivers::power
{

inline constexpr u32 kBacklightMaxLevels = 101u; // Every integer percent 0..100
inline constexpr u8 kBacklightMinPercent = 0u;
inline constexpr u8 kBacklightMaxPercent = 100u;
inline constexpr u8 kBacklightDefaultStep = 10u;
inline constexpr u8 kBacklightLevelUnknown = 255u;
// Tables with at most this many levels advance one discrete notch per step;
// finer tables (e.g. 0..100 in 1% steps) step by `kBacklightDefaultStep`
// while guaranteeing at least one discrete level of progress.
inline constexpr u32 kBacklightDiscreteStepThreshold = 16u;

enum class BacklightStatus : u8
{
    Unavailable = 0,
    AvailableAcpi = 1,
    AvailableVendorPwm = 2,
};

constexpr bool BacklightIsAvailable(BacklightStatus s)
{
    return s == BacklightStatus::AvailableAcpi || s == BacklightStatus::AvailableVendorPwm;
}

enum class BacklightOpResult : u8
{
    Ok = 0,
    Unavailable = 1,
    HardwareError = 2,
};

struct BacklightLevelTable
{
    u8 levels[kBacklightMaxLevels];
    u32 count;
};

struct BacklightSnapshot
{
    BacklightStatus status;
    u8 level_pct;     // 0..100 when level_valid; kBacklightLevelUnknown (255) otherwise
    bool level_valid; // true iff hardware reported or accepted a 0..100 level
    BacklightLevelTable table;
};

struct BacklightOps
{
    bool (*read_levels)(void* ctx, u32* levels, u32 cap, u32* count);
    bool (*get_level)(void* ctx, u32* level);
    bool (*set_level)(void* ctx, u32 level);
    void* ctx;
};

constexpr const char* BacklightStatusName(BacklightStatus s)
{
    switch (s)
    {
    case BacklightStatus::AvailableAcpi:
        return "ACPI _BCL";
    case BacklightStatus::AvailableVendorPwm:
        return "Vendor PWM";
    case BacklightStatus::Unavailable:
        break;
    }
    return "Unavailable";
}

constexpr const char* BacklightOpResultName(BacklightOpResult r)
{
    switch (r)
    {
    case BacklightOpResult::Ok:
        return "ok";
    case BacklightOpResult::Unavailable:
        return "unavailable";
    case BacklightOpResult::HardwareError:
        return "hardware-error";
    }
    return "unknown";
}

constexpr u8 BacklightClampPercent(i32 raw)
{
    if (raw <= static_cast<i32>(kBacklightMinPercent))
        return kBacklightMinPercent;
    if (raw >= static_cast<i32>(kBacklightMaxPercent))
        return kBacklightMaxPercent;
    return static_cast<u8>(raw);
}

constexpr u8 BacklightClampPercentU32(u32 raw)
{
    if (raw >= static_cast<u32>(kBacklightMaxPercent))
        return kBacklightMaxPercent;
    return static_cast<u8>(raw);
}

/// Normalize an ACPI `_BCL` level array into strictly ascending, deduplicated
/// `0..100` percentages. Entries above 100 (e.g. `0xFFFFFFFFu` unknown
/// sentinel or malformed firmware values) are discarded.
///
/// Set `skip_bcl_defaults = true` when passing a raw ACPI `_BCL` package that
/// still contains `[0]=AC default` and `[1]=battery default` (ACPI §B.6.2).
/// `acpi::AcpiBacklightLevels()` already strips indices 0 and 1, so the
/// kernel runtime passes `skip_bcl_defaults = false`.
constexpr BacklightLevelTable BacklightNormalizeLevels(const u32* raw, u32 raw_count, bool skip_bcl_defaults = false)
{
    BacklightLevelTable out{};
    const u32 start = skip_bcl_defaults ? 2u : 0u;
    if (raw == nullptr || raw_count <= start)
        return out;

    bool seen[kBacklightMaxLevels]{};
    for (u32 i = start; i < raw_count; ++i)
    {
        if (raw[i] <= static_cast<u32>(kBacklightMaxPercent))
            seen[raw[i]] = true;
    }
    for (u32 pct = 0u; pct <= static_cast<u32>(kBacklightMaxPercent); ++pct)
    {
        if (seen[pct])
            out.levels[out.count++] = static_cast<u8>(pct);
    }
    return out;
}

/// Normalize an existing `BacklightLevelTable` defensively (bounds-clamping
/// `count` against `kBacklightMaxLevels`, filtering `> 100`, sorting ascending,
/// and deduplicating). Guarantees safe math even on hand-crafted/unsorted input.
constexpr BacklightLevelTable BacklightNormalizeTable(const BacklightLevelTable& table)
{
    BacklightLevelTable out{};
    const u32 n = (table.count < kBacklightMaxLevels) ? table.count : kBacklightMaxLevels;
    bool seen[kBacklightMaxLevels]{};
    for (u32 i = 0u; i < n; ++i)
    {
        if (table.levels[i] <= kBacklightMaxPercent)
            seen[table.levels[i]] = true;
    }
    for (u32 pct = 0u; pct <= static_cast<u32>(kBacklightMaxPercent); ++pct)
    {
        if (seen[pct])
            out.levels[out.count++] = static_cast<u8>(pct);
    }
    return out;
}

/// Snap `requested_pct` (clamped to `[0, 100]`) to the nearest supported level
/// in `table`. On exact midpoint ties, picks the brighter level so a tie never
/// unexpectedly dims the display to black. Falls back to the clamped input when
/// `table` contains no valid levels.
constexpr u8 BacklightSnapToLevel(const BacklightLevelTable& table, i32 requested_pct)
{
    const u8 target = BacklightClampPercent(requested_pct);
    const BacklightLevelTable norm = BacklightNormalizeTable(table);
    if (norm.count == 0u)
        return target;

    u8 best = norm.levels[0];
    u8 best_diff = (best >= target) ? static_cast<u8>(best - target) : static_cast<u8>(target - best);
    for (u32 i = 1u; i < norm.count; ++i)
    {
        const u8 lv = norm.levels[i];
        const u8 diff = (lv >= target) ? static_cast<u8>(lv - target) : static_cast<u8>(target - lv);
        if (diff <= best_diff)
        {
            best = lv;
            best_diff = diff;
        }
    }
    return best;
}

/// Step brightness upward from `current_pct` against `table`.
/// - Coarse tables (`count <= 16`): moves to the next strictly higher level.
/// - Fine tables (`count > 16`): advances by `step_pct` (default 10%) snapped
///   to `table`, guaranteeing at least one discrete level of upward progress
///   whenever `current_pct` is below the table maximum.
/// - Empty table: clamps `current_pct + step_pct` to `[0, 100]`.
constexpr u8 BacklightStepUp(const BacklightLevelTable& table, i32 current_pct, u8 step_pct = kBacklightDefaultStep)
{
    const u8 cur = BacklightClampPercent(current_pct);
    const BacklightLevelTable norm = BacklightNormalizeTable(table);
    if (norm.count == 0u)
        return BacklightClampPercent(static_cast<i32>(cur) + static_cast<i32>(step_pct));

    u32 next_idx = norm.count;
    for (u32 i = 0u; i < norm.count; ++i)
    {
        if (norm.levels[i] > cur)
        {
            next_idx = i;
            break;
        }
    }
    if (next_idx == norm.count)
        return norm.levels[norm.count - 1u];

    if (norm.count <= kBacklightDiscreteStepThreshold || step_pct == 0u)
        return norm.levels[next_idx];

    const u8 target = BacklightClampPercent(static_cast<i32>(cur) + static_cast<i32>(step_pct));
    const u8 snapped = BacklightSnapToLevel(norm, static_cast<i32>(target));
    return (snapped > cur) ? snapped : norm.levels[next_idx];
}

/// Step brightness downward from `current_pct` against `table` (symmetric with
/// `BacklightStepUp`).
constexpr u8 BacklightStepDown(const BacklightLevelTable& table, i32 current_pct, u8 step_pct = kBacklightDefaultStep)
{
    const u8 cur = BacklightClampPercent(current_pct);
    const BacklightLevelTable norm = BacklightNormalizeTable(table);
    if (norm.count == 0u)
        return BacklightClampPercent(static_cast<i32>(cur) - static_cast<i32>(step_pct));

    u32 prev_idx = norm.count;
    for (u32 i = norm.count; i > 0u; --i)
    {
        if (norm.levels[i - 1u] < cur)
        {
            prev_idx = i - 1u;
            break;
        }
    }
    if (prev_idx == norm.count)
        return norm.levels[0];

    if (norm.count <= kBacklightDiscreteStepThreshold || step_pct == 0u)
        return norm.levels[prev_idx];

    const u8 target = BacklightClampPercent(static_cast<i32>(cur) - static_cast<i32>(step_pct));
    const u8 snapped = BacklightSnapToLevel(norm, static_cast<i32>(target));
    return (snapped < cur) ? snapped : norm.levels[prev_idx];
}

/// Map a horizontal pointer position `click_x` inside `[bar_x, bar_x + bar_w)`
/// to an integer percentage in `[0, 100]` using overflow-safe u64 rounding.
constexpr u8 BacklightPercentFromBarX(u32 click_x, u32 bar_x, u32 bar_w)
{
    if (bar_w == 0u)
        return 0u;
    if (click_x <= bar_x)
        return 0u;
    const u32 rel = click_x - bar_x;
    if (bar_w == 1u)
        return kBacklightMaxPercent;
    const u32 span = bar_w - 1u;
    if (rel >= span)
        return kBacklightMaxPercent;
    const u64 num = static_cast<u64>(rel) * 100ull + static_cast<u64>(span) / 2ull;
    const u64 pct = num / static_cast<u64>(span);
    return (pct > 100ull) ? kBacklightMaxPercent : static_cast<u8>(pct);
}

/// Format an honest one-line status message for toasts / serial / shell output.
/// Always NUL-terminates `out` when `out != nullptr && cap > 0`. Returns the
/// number of characters written (excluding the NUL terminator).
constexpr u32 BacklightFormatActionMessage(BacklightOpResult res, u8 level_pct, char* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
        return 0u;
    u32 o = 0u;
    auto append = [&](const char* s)
    {
        while (*s != '\0' && o + 1u < cap)
            out[o++] = *s++;
    };
    if (res == BacklightOpResult::Unavailable)
    {
        append("backlight: unavailable (no ACPI _BCL)");
        out[o] = '\0';
        return o;
    }
    if (res == BacklightOpResult::HardwareError)
    {
        append("backlight: ACPI _BCM failed");
        out[o] = '\0';
        return o;
    }
    append("brightness: ");
    const u8 clamped = (level_pct <= kBacklightMaxPercent) ? level_pct : kBacklightMaxPercent;
    char digits[4]{};
    u32 dn = 0u;
    u32 v = clamped;
    if (v == 0u)
    {
        digits[dn++] = '0';
    }
    else
    {
        while (v > 0u && dn < 4u)
        {
            digits[dn++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        }
    }
    while (dn > 0u && o + 1u < cap)
        out[o++] = digits[--dn];
    append("%");
    out[o] = '\0';
    return o;
}

// ---------------------------------------------------------------------------
// Per-vendor laptop PWM backlight pure register math (Intel PCH/Gen9+ & AMD DCN).
// ---------------------------------------------------------------------------

// Intel PCH / Gen9+ South Display PWM registers (BAR0 MMIO).
//   BLC_PWM_PCH_CTL1 (0xC8250): bit 31 = PWM enable, bit 29 = active-low polarity.
//   BLC_PWM_PCH_CTL2 (0xC8254): bits [31:16] = modulation frequency (max),
//                               bits [15:0]  = duty cycle.
inline constexpr u64 kIntelBlcPwmPchCtl1 = 0xC8250u;
inline constexpr u64 kIntelBlcPwmPchCtl2 = 0xC8254u;
inline constexpr u32 kIntelBlcPwmEnableBit = 1u << 31;
inline constexpr u32 kIntelBlcPwmPolarityBit = 1u << 29;
inline constexpr u32 kIntelBlcPwmFreqShift = 16u;
inline constexpr u32 kIntelBlcPwmFreqMask = 0xFFFF0000u;
inline constexpr u32 kIntelBlcPwmDutyMask = 0x0000FFFFu;
inline constexpr u8 kIntelBlcPwmMinSafePercent = 1u;

struct IntelPchPwmState
{
    u16 freq = 0u;
    u16 duty = 0u;
    bool enabled = false;
    bool inverted = false;
    bool valid = false;
};

/// Decode `BLC_PWM_PCH_CTL1` (0xC8250) and `BLC_PWM_PCH_CTL2` (0xC8254).
/// Returns `valid == true` only when registers are live (!= 0xFFFFFFFF),
/// PWM is enabled (CTL1 bit 31), and modulation frequency > 0.
constexpr IntelPchPwmState IntelPchPwmDecode(u32 ctl1, u32 ctl2)
{
    IntelPchPwmState out{};
    if (ctl1 == 0xFFFFFFFFu || ctl2 == 0xFFFFFFFFu)
        return out;
    out.freq = static_cast<u16>((ctl2 >> kIntelBlcPwmFreqShift) & 0xFFFFu);
    out.duty = static_cast<u16>(ctl2 & kIntelBlcPwmDutyMask);
    out.enabled = (ctl1 & kIntelBlcPwmEnableBit) != 0u;
    out.inverted = (ctl1 & kIntelBlcPwmPolarityBit) != 0u;
    out.valid = out.enabled && (out.freq > 0u);
    return out;
}

/// Convert raw Intel PCH PWM `(duty, freq)` into a rounded `0..100` percent.
/// Returns `kBacklightLevelUnknown` (255) if `freq == 0`.
constexpr u8 IntelPchPwmDutyToPercent(u16 duty, u16 freq, bool inverted = false)
{
    if (freq == 0u)
        return kBacklightLevelUnknown;
    u16 eff = (duty > freq) ? freq : duty;
    if (inverted)
        eff = static_cast<u16>(freq - eff);
    const u64 num = static_cast<u64>(eff) * 100ull + (static_cast<u64>(freq) / 2ull);
    const u64 pct = num / static_cast<u64>(freq);
    return (pct > 100ull) ? kBacklightMaxPercent : static_cast<u8>(pct);
}

/// Convert `requested_pct` into a safe hardware duty value strictly within
/// `[1%, max]` (`[min_duty, freq]`) so software never blanks the panel to 0.
/// Returns 0 only when `freq == 0`.
constexpr u16 IntelPchPwmPercentToSafeDuty(i32 requested_pct, u16 freq, bool inverted = false)
{
    if (freq == 0u)
        return 0u;
    u8 pct = BacklightClampPercent(requested_pct);
    if (pct < kIntelBlcPwmMinSafePercent)
        pct = kIntelBlcPwmMinSafePercent;

    u64 min_duty = (static_cast<u64>(freq) + 99ull) / 100ull; // ceil(1% of freq)
    if (min_duty == 0ull)
        min_duty = 1ull;
    if (min_duty > static_cast<u64>(freq))
        min_duty = static_cast<u64>(freq);

    u64 active = (static_cast<u64>(pct) * static_cast<u64>(freq) + 50ull) / 100ull;
    if (active < min_duty)
        active = min_duty;
    if (active > static_cast<u64>(freq))
        active = static_cast<u64>(freq);

    const u16 active16 = static_cast<u16>(active);
    return inverted ? static_cast<u16>(freq - active16) : active16;
}

/// Produce a duty-only updated `BLC_PWM_PCH_CTL2` word within `[1%, max]`
/// while preserving the upper 16-bit modulation frequency verbatim.
/// Returns `current_ctl2` unchanged if frequency is zero or register is dead.
constexpr u32 IntelPchPwmUpdateCtl2DutyOnly(u32 current_ctl2, i32 requested_pct, bool inverted = false)
{
    if (current_ctl2 == 0xFFFFFFFFu)
        return current_ctl2;
    const u16 freq = static_cast<u16>((current_ctl2 >> kIntelBlcPwmFreqShift) & 0xFFFFu);
    if (freq == 0u)
        return current_ctl2;
    const u16 new_duty = IntelPchPwmPercentToSafeDuty(requested_pct, freq, inverted);
    return (current_ctl2 & kIntelBlcPwmFreqMask) | static_cast<u32>(new_duty);
}

// AMD DCN read-only ABM/PWM backlight level probe registers (BAR5 MMIO).
inline constexpr u64 kAmdDcnBl1PwmUserLevel = 0x5814u;
inline constexpr u64 kAmdDcnBl1PwmCurrentLevel = 0x5818u;
inline constexpr u32 kAmdDcnPwmLevelShift = 16u;
inline constexpr u32 kAmdDcnPwmLevelMax = 0xFFFFu;

struct AmdDcnPwmProbeResult
{
    bool valid = false;
    u16 raw_level = 0u;
    u8 level_pct = kBacklightLevelUnknown;
};

/// Read-only decoder for AMD DCN `BL1_PWM_CURRENT_ABM_LEVEL` (bits [31:16]
/// carry a 16-bit fractional backlight level `0..0xFFFF`). Rejects dead-bus
/// `0xFFFFFFFF` and inactive `0`.
constexpr AmdDcnPwmProbeResult AmdDcnPwmDecodeLevel(u32 raw_reg)
{
    AmdDcnPwmProbeResult out{};
    if (raw_reg == 0xFFFFFFFFu || raw_reg == 0u)
        return out;
    const u16 level = static_cast<u16>((raw_reg >> kAmdDcnPwmLevelShift) & kAmdDcnPwmLevelMax);
    if (level == 0u)
        return out;
    out.valid = true;
    out.raw_level = level;
    const u64 pct = (static_cast<u64>(level) * 100ull + static_cast<u64>(kAmdDcnPwmLevelMax / 2u)) / kAmdDcnPwmLevelMax;
    out.level_pct = (pct > 100ull) ? kBacklightMaxPercent : static_cast<u8>(pct);
    return out;
}

/// Freestanding backlight controller state machine. Used directly by the
/// kernel wrapper (`backlight.cpp`) and exercised with mock ACPI/PWM ops in
/// host unit tests (`tests/host/test_backlight_control.cpp`).
struct BacklightController
{
    BacklightOps ops{};
    BacklightStatus status = BacklightStatus::Unavailable;
    BacklightLevelTable table{};
    u8 level_pct = kBacklightLevelUnknown;
    bool level_valid = false;
    bool probed = false;

    void Reset()
    {
        ops = BacklightOps{};
        status = BacklightStatus::Unavailable;
        table = BacklightLevelTable{};
        level_pct = kBacklightLevelUnknown;
        level_valid = false;
        probed = false;
    }

    bool Probe(const BacklightOps& backend, BacklightStatus available_status = BacklightStatus::AvailableAcpi)
    {
        Reset();
        ops = backend;
        probed = true;
        if (!BacklightIsAvailable(available_status) || ops.read_levels == nullptr)
            return false;

        u32 raw[kBacklightMaxLevels]{};
        u32 raw_count = 0u;
        if (!ops.read_levels(ops.ctx, raw, kBacklightMaxLevels, &raw_count))
            return false;
        if (raw_count > kBacklightMaxLevels)
            raw_count = kBacklightMaxLevels;

        table = BacklightNormalizeLevels(raw, raw_count, false);
        if (table.count == 0u)
            return false;

        status = available_status;
        if (ops.get_level != nullptr)
        {
            u32 hw_level = 0u;
            if (ops.get_level(ops.ctx, &hw_level) && hw_level <= static_cast<u32>(kBacklightMaxPercent))
            {
                level_pct = static_cast<u8>(hw_level);
                level_valid = true;
            }
        }
        return true;
    }

    BacklightSnapshot Snapshot() const
    {
        BacklightSnapshot snap{};
        snap.status = status;
        snap.level_pct = level_valid ? level_pct : kBacklightLevelUnknown;
        snap.level_valid = level_valid;
        snap.table = table;
        return snap;
    }

    BacklightOpResult Refresh(u8* out_pct = nullptr)
    {
        if (!BacklightIsAvailable(status))
        {
            if (out_pct != nullptr)
                *out_pct = kBacklightLevelUnknown;
            return BacklightOpResult::Unavailable;
        }
        if (ops.get_level == nullptr)
        {
            if (out_pct != nullptr)
                *out_pct = level_valid ? level_pct : kBacklightLevelUnknown;
            return BacklightOpResult::HardwareError;
        }
        u32 hw_level = 0u;
        if (!ops.get_level(ops.ctx, &hw_level) || hw_level > static_cast<u32>(kBacklightMaxPercent))
        {
            if (out_pct != nullptr)
                *out_pct = level_valid ? level_pct : kBacklightLevelUnknown;
            return BacklightOpResult::HardwareError;
        }
        level_pct = static_cast<u8>(hw_level);
        level_valid = true;
        if (out_pct != nullptr)
            *out_pct = level_pct;
        return BacklightOpResult::Ok;
    }

    BacklightOpResult SetPercent(i32 requested_pct, u8* out_applied = nullptr)
    {
        if (!BacklightIsAvailable(status) || table.count == 0u || ops.set_level == nullptr)
        {
            if (out_applied != nullptr)
                *out_applied = kBacklightLevelUnknown;
            return BacklightOpResult::Unavailable;
        }
        const u8 snapped = BacklightSnapToLevel(table, requested_pct);
        if (!ops.set_level(ops.ctx, static_cast<u32>(snapped)))
        {
            if (out_applied != nullptr)
                *out_applied = level_valid ? level_pct : kBacklightLevelUnknown;
            return BacklightOpResult::HardwareError;
        }
        level_pct = snapped;
        level_valid = true;
        if (out_applied != nullptr)
            *out_applied = snapped;
        return BacklightOpResult::Ok;
    }

    BacklightOpResult StepUp(u8* out_applied = nullptr, u8 step_pct = kBacklightDefaultStep)
    {
        if (!BacklightIsAvailable(status) || table.count == 0u || ops.set_level == nullptr)
        {
            if (out_applied != nullptr)
                *out_applied = kBacklightLevelUnknown;
            return BacklightOpResult::Unavailable;
        }
        u8 base = 0u;
        if (level_valid)
        {
            base = level_pct;
        }
        else
        {
            u32 hw_level = 0u;
            if (ops.get_level != nullptr && ops.get_level(ops.ctx, &hw_level) &&
                hw_level <= static_cast<u32>(kBacklightMaxPercent))
            {
                base = static_cast<u8>(hw_level);
            }
            else
            {
                base = table.levels[table.count / 2u];
            }
        }
        const u8 next = BacklightStepUp(table, static_cast<i32>(base), step_pct);
        return SetPercent(static_cast<i32>(next), out_applied);
    }

    BacklightOpResult StepDown(u8* out_applied = nullptr, u8 step_pct = kBacklightDefaultStep)
    {
        if (!BacklightIsAvailable(status) || table.count == 0u || ops.set_level == nullptr)
        {
            if (out_applied != nullptr)
                *out_applied = kBacklightLevelUnknown;
            return BacklightOpResult::Unavailable;
        }
        u8 base = 0u;
        if (level_valid)
        {
            base = level_pct;
        }
        else
        {
            u32 hw_level = 0u;
            if (ops.get_level != nullptr && ops.get_level(ops.ctx, &hw_level) &&
                hw_level <= static_cast<u32>(kBacklightMaxPercent))
            {
                base = static_cast<u8>(hw_level);
            }
            else
            {
                base = table.levels[table.count / 2u];
            }
        }
        const u8 next = BacklightStepDown(table, static_cast<i32>(base), step_pct);
        return SetPercent(static_cast<i32>(next), out_applied);
    }
};

// ---------------------------------------------------------------------------
// Kernel runtime entry points (implemented in kernel/drivers/power/backlight.cpp).
// ---------------------------------------------------------------------------

/// Probe ACPI `_BCL`/`_BQC` and populate the cached backlight snapshot.
/// Idempotent until `BacklightTeardown()`. Runs automatically in Phase::Drivers.
void BacklightInit();

/// Tear down the cached backlight state (for driver fault-domain restart).
void BacklightTeardown();

/// Lock-light O(1) read of the cached backlight snapshot. Never invokes AML or
/// blocks; safe to call from `Settings -> Display::Draw` under `CompositorLock`.
BacklightSnapshot BacklightSnapshotRead();

/// Re-query live hardware brightness via ACPI `_BQC` (outside spinlocks).
BacklightOpResult BacklightRefresh(u8* out_pct = nullptr);

/// Return cached percentage when known, or query `_BQC` if ACPI is available.
BacklightOpResult BacklightGetPercent(u8* out_pct);

/// Snap `requested_pct` (clamped to 0..100) to the nearest ACPI `_BCL` level
/// and write it via `_BCM`. Returns `Unavailable` honestly when `_BCL` is absent.
BacklightOpResult BacklightSetPercent(i32 requested_pct, u8* out_applied = nullptr);

/// Step brightness up by one discrete `_BCL` notch (or ~10% on dense tables).
BacklightOpResult BacklightStepUp(u8* out_applied = nullptr);

/// Step brightness down by one discrete `_BCL` notch (or ~10% on dense tables).
BacklightOpResult BacklightStepDown(u8* out_applied = nullptr);

} // namespace duetos::drivers::power
