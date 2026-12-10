#pragma once

#include "drivers/video/backlight/backlight_core.h"
#include "util/types.h"

/*
 * DuetOS -- ACPI video extension backlight (ACPI 6.x Appendix B):
 * `_BCL` (brightness levels), `_BCM` (set), `_BQC` (query current), `_DOS`
 * (OS takes ownership of output switching / brightness), `_DOD` (enumerate
 * outputs) and the brightness Notify codes 0x85..0x89.
 *
 * The pure half (this header) mirrors Linux drivers/acpi/acpi_video.c:
 *   - acpi_video_get_levels():         `AcpiVideoParseBcl`
 *   - acpi_video_bqc_value_to_level(): `AcpiVideoBqcValueToLevel`
 *   - acpi_video_bqc_quirk():          `AcpiVideoBqcTestLevel` +
 *                                      `AcpiVideoClassifyBqc`
 *   - acpi_video_get_next_level():     `AcpiVideoNextLevel`
 *   - acpi_video_bus_DOS():            `AcpiVideoDosValue`
 *   - acpi_video_bus_get_one_device(): `AcpiVideoDodIsLcd`
 * Notify codes and display-type values: Linux include/acpi/video.h.
 *
 * The runtime half (acpi_video_bl.cpp) evaluates the AML methods through the
 * core interpreter (kernel/acpi/aml_eval.h) and registers a Firmware-type
 * backlight device.
 */

namespace duetos::drivers::video::backlight
{

// Linux enum acpi_video_level_idx.
inline constexpr u32 kAcpiVideoAcLevel = 0u;
inline constexpr u32 kAcpiVideoBatteryLevel = 1u;
inline constexpr u32 kAcpiVideoFirstLevel = 2u;

// Raw `_BCL` package entries accepted. NOTE: the AML interpreter caps
// packages at kAmlPkgCap (32) elements; a longer `_BCL` arrives truncated.
inline constexpr u32 kAcpiVideoMaxBclEntries = 128u;

// include/acpi/video.h notify values.
inline constexpr u32 kAcpiVideoNotifySwitch = 0x80u;
inline constexpr u32 kAcpiVideoNotifyProbe = 0x81u;
inline constexpr u32 kAcpiVideoNotifyCycle = 0x82u;
inline constexpr u32 kAcpiVideoNotifyNextOutput = 0x83u;
inline constexpr u32 kAcpiVideoNotifyPrevOutput = 0x84u;
inline constexpr u32 kAcpiVideoNotifyCycleBrightness = 0x85u;
inline constexpr u32 kAcpiVideoNotifyIncBrightness = 0x86u;
inline constexpr u32 kAcpiVideoNotifyDecBrightness = 0x87u;
inline constexpr u32 kAcpiVideoNotifyZeroBrightness = 0x88u;
inline constexpr u32 kAcpiVideoNotifyDisplayOff = 0x89u;

// include/acpi/video.h display types (_DOD entries).
inline constexpr u32 kAcpiVideoDisplayLcd = 4u;
inline constexpr u32 kAcpiVideoDisplayLegacyPanel = 0x0110u;

constexpr bool AcpiVideoIsBrightnessNotify(u32 event)
{
    return event >= kAcpiVideoNotifyCycleBrightness && event <= kAcpiVideoNotifyDisplayOff;
}

// Parsed `_BCL` in the Linux layout: levels[0] = AC default, levels[1] =
// battery default, levels[2..count) = selectable levels.
struct AcpiBclTable
{
    u32 levels[kAcpiVideoMaxBclEntries + kAcpiVideoFirstLevel];
    u32 count;                 // Linux br->count (includes the two default slots)
    u32 max_level;             // largest value seen
    bool reversed;             // _BCL_reversed: list was descending and was sorted
    bool no_ac_battery_levels; // _BCL_no_ac_battery_levels quirk applied
    bool unordered;            // "Found unordered _BCL package" (left as-is)
    bool too_many_dups;        // "Too many duplicates in _BCL package"
    bool valid;                // at least one selectable level
};

/// Mirror of Linux acpi_video_get_levels() for an already-flattened package.
/// Differences: entries beyond kAcpiVideoMaxBclEntries are ignored; the
/// interpreter cannot tell us about non-Integer elements (it flattens them
/// to 0), so the "Invalid data" skip cannot be reproduced.
constexpr AcpiBclTable AcpiVideoParseBcl(const u64* raw, u32 n)
{
    AcpiBclTable t{};
    if (raw == nullptr || n < kAcpiVideoFirstLevel)
        return t;
    const u32 limit = (n > kAcpiVideoMaxBclEntries) ? kAcpiVideoMaxBclEntries : n;

    u32 count = 0u;
    u32 max_level = 0u;
    for (u32 i = 0u; i < limit; ++i)
    {
        const u32 value = static_cast<u32>(raw[i] & 0xFFFFFFFFull);
        // Skip duplicate (consecutive) entries in the selectable part.
        if (count > kAcpiVideoFirstLevel && t.levels[count - 1u] == value)
            continue;
        t.levels[count] = value;
        if (value > max_level)
            max_level = value;
        ++count;
    }

    // Buggy firmware omits the AC/battery default entries: the first two
    // elements are then real levels too.
    u32 level_ac_battery = 0u;
    for (u32 i = kAcpiVideoFirstLevel; i < count; ++i)
    {
        if (t.levels[i] == t.levels[kAcpiVideoAcLevel])
            ++level_ac_battery;
        if (t.levels[i] == t.levels[kAcpiVideoBatteryLevel])
            ++level_ac_battery;
    }
    if (level_ac_battery < kAcpiVideoFirstLevel)
    {
        const u32 shift = kAcpiVideoFirstLevel - level_ac_battery;
        t.no_ac_battery_levels = true;
        // levels[] has kAcpiVideoFirstLevel slack, so count + shift fits.
        for (u32 i = count - 1u + shift; i >= kAcpiVideoFirstLevel; --i)
            t.levels[i] = t.levels[i - shift];
        count += shift;
    }
    else if (level_ac_battery > kAcpiVideoFirstLevel)
    {
        t.too_many_dups = true;
    }

    if (count > kAcpiVideoFirstLevel)
    {
        if (max_level == t.levels[kAcpiVideoFirstLevel])
        {
            // Descending package: Linux sets _BCL_reversed and sorts the
            // selectable part ascending (acpi_video_cmp_level).
            t.reversed = true;
            for (u32 i = kAcpiVideoFirstLevel + 1u; i < count; ++i)
            {
                const u32 key = t.levels[i];
                u32 j = i;
                while (j > kAcpiVideoFirstLevel && t.levels[j - 1u] > key)
                {
                    t.levels[j] = t.levels[j - 1u];
                    --j;
                }
                t.levels[j] = key;
            }
        }
        else if (max_level != t.levels[count - 1u])
        {
            t.unordered = true;
        }
    }

    t.count = count;
    t.max_level = max_level;
    t.valid = count > kAcpiVideoFirstLevel;
    return t;
}

// DuetOS percent view of the selectable levels: ascending, unique values,
// each with its percent. ACPI defines _BCL entries as percentages
// (ACPI 6.5 B.6.2); non-compliant tables whose max exceeds 100 are scaled.
struct AcpiBclView
{
    u32 value[kBacklightMaxDiscreteLevels];
    u8 pct[kBacklightMaxDiscreteLevels];
    u32 count;
};

constexpr AcpiBclView AcpiVideoBuildView(const AcpiBclTable& t)
{
    AcpiBclView v{};
    if (!t.valid)
        return v;
    // Collect unique selectable values ascending (insertion sort; handles the
    // "unordered" case Linux leaves untouched).
    u32 vals[kAcpiVideoMaxBclEntries + kAcpiVideoFirstLevel]{};
    u32 nv = 0u;
    for (u32 i = kAcpiVideoFirstLevel; i < t.count; ++i)
    {
        const u32 x = t.levels[i];
        bool dup = false;
        for (u32 k = 0u; k < nv; ++k)
            dup = dup || (vals[k] == x);
        if (dup)
            continue;
        u32 j = nv;
        while (j > 0u && vals[j - 1u] > x)
        {
            vals[j] = vals[j - 1u];
            --j;
        }
        vals[j] = x;
        ++nv;
    }
    const bool scale = t.max_level > static_cast<u32>(kBacklightPctMax);
    for (u32 i = 0u; i < nv && v.count < kBacklightMaxDiscreteLevels; ++i)
    {
        const u32 p = scale ? BacklightRescale(vals[i], t.max_level, kBacklightPctMax) : vals[i];
        if (v.count > 0u && v.pct[v.count - 1u] == static_cast<u8>(p))
            continue; // two raw levels collapse onto one percent: keep lower
        v.value[v.count] = vals[i];
        v.pct[v.count] = static_cast<u8>(p);
        ++v.count;
    }
    return v;
}

/// Index of `level` in the view, or the nearest entry (ties -> brighter).
constexpr u32 AcpiVideoViewIndexOf(const AcpiBclView& v, u32 level)
{
    u32 best = 0u;
    u32 best_diff = 0xFFFFFFFFu;
    for (u32 i = 0u; i < v.count; ++i)
    {
        const u32 diff = (v.value[i] >= level) ? v.value[i] - level : level - v.value[i];
        if (diff <= best_diff)
        {
            best = i;
            best_diff = diff;
        }
    }
    return best;
}

/// Linux acpi_video_bqc_value_to_level(). When `use_index`, the `_BQC`
/// result is an index into the selectable list (reversed lists index from
/// the far end). Returns false for an out-of-range index (Linux would read
/// out of bounds there).
constexpr bool AcpiVideoBqcValueToLevel(const AcpiBclTable& t, u64 bqc, bool use_index, u32* out_level)
{
    if (out_level == nullptr || !t.valid)
        return false;
    if (!use_index)
    {
        if (bqc > 0xFFFFFFFFull)
            return false;
        *out_level = static_cast<u32>(bqc);
        return true;
    }
    const u64 selectable = static_cast<u64>(t.count - kAcpiVideoFirstLevel);
    if (bqc >= selectable)
        return false;
    u64 idx = bqc;
    if (t.reversed)
        idx = selectable - 1ull - bqc;
    *out_level = t.levels[static_cast<u32>(idx) + kAcpiVideoFirstLevel];
    return true;
}

/// Test level chosen by Linux acpi_video_bqc_quirk(): anything other than
/// the first level when the current level is already the maximum.
constexpr u32 AcpiVideoBqcTestLevel(const AcpiBclTable& t, u32 current_level)
{
    if (!t.valid)
        return 0u;
    if (current_level == t.max_level)
    {
        const u32 idx = (t.count > kAcpiVideoFirstLevel + 1u) ? kAcpiVideoFirstLevel + 1u : kAcpiVideoFirstLevel;
        return t.levels[idx];
    }
    return t.max_level;
}

enum class AcpiBqcQuirk : u8
{
    Ok = 0,       // _BQC returns the level value
    UseIndex = 1, // _BQC_use_index
    Broken = 2,   // cap._BQC cleared: never trust _BQC
};

/// Classify `_BQC` after `_BCM(test_level)` returned `bqc_level`
/// (Linux acpi_video_bqc_quirk()).
constexpr AcpiBqcQuirk AcpiVideoClassifyBqc(const AcpiBclTable& t, u32 test_level, u64 bqc_level)
{
    if (bqc_level == static_cast<u64>(test_level))
        return AcpiBqcQuirk::Ok;
    if (t.valid && bqc_level < static_cast<u64>(t.count))
    {
        u64 level = bqc_level;
        const u64 selectable = static_cast<u64>(t.count - kAcpiVideoFirstLevel);
        bool in_range = true;
        if (t.reversed)
        {
            if (level >= selectable)
                in_range = false;
            else
                level = selectable - 1ull - level;
        }
        if (in_range && level + kAcpiVideoFirstLevel < static_cast<u64>(t.count) &&
            t.levels[static_cast<u32>(level) + kAcpiVideoFirstLevel] == test_level)
            return AcpiBqcQuirk::UseIndex;
    }
    return AcpiBqcQuirk::Broken;
}

/// True when `level` is one of the selectable levels.
constexpr bool AcpiVideoLevelIsSelectable(const AcpiBclTable& t, u32 level)
{
    for (u32 i = kAcpiVideoFirstLevel; i < t.count; ++i)
    {
        if (t.levels[i] == level)
            return true;
    }
    return false;
}

/// Linux acpi_video_get_next_level(): snap `level_current` to the closest
/// selectable level, then step per notify `event`. Linux seeds min/min_above
/// with 255 (assuming levels <= 255); this uses 0xFFFFFFFF so tables with
/// larger raw values behave.
constexpr u32 AcpiVideoNextLevel(const AcpiBclTable& t, u32 level_current, u32 event)
{
    if (!t.valid)
        return level_current;
    i64 delta = 0;
    bool have_delta = false;
    for (u32 i = kAcpiVideoFirstLevel; i < t.count; ++i)
    {
        const i64 d = static_cast<i64>(t.levels[i]) - static_cast<i64>(level_current);
        const i64 ad = (d < 0) ? -d : d;
        const i64 abs_delta = (delta < 0) ? -delta : delta;
        if (!have_delta || ad < abs_delta)
        {
            delta = d;
            have_delta = true;
            if (d == 0)
                break;
        }
    }
    const u32 cur = static_cast<u32>(static_cast<i64>(level_current) + delta);
    u32 mn = 0xFFFFFFFFu;
    u32 mx = 0u;
    u32 min_above = 0xFFFFFFFFu;
    u32 max_below = 0u;
    for (u32 i = kAcpiVideoFirstLevel; i < t.count; ++i)
    {
        const u32 l = t.levels[i];
        if (l < mn)
            mn = l;
        if (l > mx)
            mx = l;
        if (l < min_above && l > cur)
            min_above = l;
        if (l > max_below && l < cur)
            max_below = l;
    }
    switch (event)
    {
    case kAcpiVideoNotifyCycleBrightness:
        return (cur < mx) ? min_above : mn;
    case kAcpiVideoNotifyIncBrightness:
        return (cur < mx) ? min_above : mx;
    case kAcpiVideoNotifyDecBrightness:
        return (cur > mn) ? max_below : mn;
    case kAcpiVideoNotifyZeroBrightness:
    case kAcpiVideoNotifyDisplayOff:
        return 0u;
    default:
        return cur;
    }
}

/// `_DOS` argument (Linux acpi_video_bus_DOS): bits[1:0] = output-switch
/// policy (0..3), bit 2 = "firmware must not change brightness on hotkey".
/// Returns 0xFFFFFFFF for an invalid `bios_flag`.
constexpr u32 AcpiVideoDosValue(u32 bios_flag, bool lcd_flag)
{
    if (bios_flag > 3u)
        return 0xFFFFFFFFu;
    return ((lcd_flag ? 1u : 0u) << 2u) | bios_flag;
}

/// Is the output device whose `_ADR` is `adr` an internal LCD panel per the
/// parent's `_DOD` list? Mirrors acpi_video_bus_get_one_device(): match on
/// the low 16 bits; when bit 31 (device_id_scheme) is set use display_type
/// (bits 11:8) == LCD, otherwise compare the legacy ID ignoring bits 16 and
/// 18..20 (mask 0xffe2ffff) against ACPI_VIDEO_DISPLAY_LEGACY_PANEL.
constexpr bool AcpiVideoDodIsLcd(const u64* dod, u32 n, u64 adr)
{
    if (dod == nullptr)
        return false;
    for (u32 i = 0u; i < n; ++i)
    {
        const u32 id = static_cast<u32>(dod[i] & 0xFFFFFFFFull);
        if ((static_cast<u64>(id) & 0xFFFFull) != adr)
            continue;
        if ((id & 0x80000000u) != 0u)
            return ((id >> 8u) & 0xFu) == kAcpiVideoDisplayLcd;
        return (id & 0xFFE2FFFFu) == kAcpiVideoDisplayLegacyPanel;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Runtime (kernel only; implemented in acpi_video_bl.cpp)
// ---------------------------------------------------------------------------

struct AcpiVideoProbeInfo
{
    bool backlight_cap; // an output device has both _BCL and _BCM
    bool table_ok;      // its _BCL parsed into >= 2 selectable levels
    bool dos_set;       // _DOS evaluated on the video bus
    bool registered;    // Init() filled a descriptor
    AcpiBqcQuirk bqc;   // _BQC classification (Broken when absent/unprobed)
    u32 levels;         // selectable view count
};

/// Side-effect-free discovery: find the LCD output device (`_BCL` + `_BCM`,
/// `_DOD`/`_ADR` preference) and parse its `_BCL`. Process context (AML
/// evaluation). Re-running re-discovers. Returns `backlight_cap`.
bool AcpiVideoBacklightDetect(AcpiVideoProbeInfo* out_info);

/// acpi_video_bus_start_devices(): `_DOS(win8 ? 4 : 0)` on the video bus of
/// the detected device. Done whenever ACPI video exists, independent of the
/// backlight selection (Linux does it on bus add). Returns true if evaluated.
bool AcpiVideoTakeOwnership(bool win8_dos);

/// acpi_video_init_brightness() on the detected device (the `_BQC` quirk
/// probe briefly changes brightness, exactly like Linux) and fill a
/// Firmware-type descriptor. Only call when ACPI video is the selected
/// backlight. Requires a successful Detect with `table_ok`.
bool AcpiVideoBacklightInit(BacklightDeviceDesc* out_desc, AcpiVideoProbeInfo* io_info);

/// True when `device_path` is the probed output device or its video bus.
bool AcpiVideoNotifyMatches(const char* device_path);

/// Compute the level index (into the registered discrete table) that a
/// brightness notify `event` should move to, using Linux
/// acpi_video_get_next_level() on the firmware's own table. `cur_index` is
/// the current raw index. Returns false when not a brightness event or no
/// device was probed.
bool AcpiVideoNotifyTargetIndex(u32 event, u32 cur_index, u32* out_index);

/// Forget the probed device (driver fault-domain teardown).
void AcpiVideoBacklightReset();

} // namespace duetos::drivers::video::backlight
