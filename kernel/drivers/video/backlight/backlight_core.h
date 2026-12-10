#pragma once

#include "util/types.h"

/*
 * DuetOS -- display backlight framework: freestanding core.
 *
 * Everything in this header is pure (no MMIO, no AML, no locks, no kernel
 * globals) so `tests/host/test_backlight_drivers.cpp` exercises the exact
 * kernel logic under ASan + UBSan. The kernel runtime that owns the live
 * registry instance, the locking and the UI-facing percent API is
 * `kernel/drivers/power/backlight.cpp`.
 *
 * Model (mirrors Linux include/linux/backlight.h):
 *   - A backlight *device* exposes a raw brightness range [0, max_brightness]
 *     through get/set callbacks and is tagged with a type:
 *       Raw      -- direct hardware control (Intel PWM, eDP DPCD AUX)
 *       Platform -- platform controller (Apple gmux)
 *       Firmware -- firmware interface (ACPI video _BCL/_BCM/_BQC)
 *     Linux: enum backlight_type { BACKLIGHT_RAW = 1, BACKLIGHT_PLATFORM,
 *     BACKLIGHT_FIRMWARE }.
 *   - Discrete devices (ACPI video) additionally publish an ascending percent
 *     table; their raw brightness is an index into that table (Linux exposes
 *     ACPI video brightness the same way: index into br->levels).
 *   - Exactly one registered device is *active*, chosen by
 *     `BacklightSelectType`, a summary of Linux
 *     drivers/acpi/video_detect.c:__acpi_video_get_backlight_type().
 *
 * Ownership: `BacklightDeviceDesc::name` and `level_pct` point at storage
 * owned by the provider for the lifetime of the registration (static
 * provider state in practice). The registry copies the descriptor by value.
 *
 * Thread affinity: none of these types are internally synchronised. The
 * kernel instance is guarded by the backlight I/O mutex in backlight.cpp.
 */

namespace duetos::drivers::video::backlight
{

// Linux include/linux/backlight.h `enum backlight_type` numbering.
enum class BacklightType : u8
{
    Raw = 1,
    Platform = 2,
    Firmware = 3,
};

enum class BacklightProvider : u8
{
    None = 0,
    AcpiVideo = 1,  // ACPI video extension (_BCL/_BCM/_BQC), type Firmware
    IntelPwm = 2,   // Intel south-display / BXT PWM, type Raw
    EdpDpcdAux = 3, // VESA eDP DPCD AUX brightness, type Raw (vendor-neutral)
    AppleGmux = 4,  // Apple gmux (APP000B), type Platform
};

// Why the brightness changed. Linux: enum backlight_update_reason
// { BACKLIGHT_UPDATE_HOTKEY, BACKLIGHT_UPDATE_SYSFS } plus DuetOS-specific
// Firmware (firmware changed it behind our back) and Restore (persistence).
enum class BacklightUpdateReason : u8
{
    Software = 0,
    Hotkey = 1,
    Firmware = 2,
    Restore = 3,
};

constexpr const char* BacklightTypeName(BacklightType t)
{
    switch (t)
    {
    case BacklightType::Raw:
        return "raw";
    case BacklightType::Platform:
        return "platform";
    case BacklightType::Firmware:
        return "firmware";
    }
    return "unknown";
}

constexpr const char* BacklightProviderName(BacklightProvider p)
{
    switch (p)
    {
    case BacklightProvider::AcpiVideo:
        return "acpi_video";
    case BacklightProvider::IntelPwm:
        return "intel_pwm";
    case BacklightProvider::EdpDpcdAux:
        return "edp_dpcd_aux";
    case BacklightProvider::AppleGmux:
        return "apple_gmux";
    case BacklightProvider::None:
        break;
    }
    return "none";
}

inline constexpr u32 kBacklightMaxDevices = 8u;
// Discrete percent tables never exceed one entry per integer percent.
inline constexpr u32 kBacklightMaxDiscreteLevels = 101u;
inline constexpr u8 kBacklightPctMax = 100u;

struct BacklightDeviceOps
{
    // Read the current raw brightness. May be nullptr (write-only device);
    // the core then reports the last value it wrote.
    bool (*get)(void* ctx, u32* raw);
    // Program a raw brightness in [0, max_brightness]. Required.
    bool (*set)(void* ctx, u32 raw);
    void* ctx;
};

struct BacklightDeviceDesc
{
    const char* name; // provider-owned static string
    BacklightType type;
    BacklightProvider provider;
    u32 max_brightness;  // raw units, > 0
    u32 min_safe_raw;    // floor applied to every continuous write (never blank)
    const u8* level_pct; // discrete: ascending percent per raw index, else nullptr
    u32 level_count;     // discrete: == max_brightness + 1, else 0
    BacklightDeviceOps ops;
};

constexpr bool BacklightDescIsDiscrete(const BacklightDeviceDesc& d)
{
    return d.level_pct != nullptr && d.level_count != 0u;
}

/// Structural validation applied by `BacklightRegistry::Register`.
constexpr bool BacklightDescValid(const BacklightDeviceDesc& d)
{
    if (d.name == nullptr || d.ops.set == nullptr || d.max_brightness == 0u)
        return false;
    if (d.provider == BacklightProvider::None)
        return false;
    if (d.type != BacklightType::Raw && d.type != BacklightType::Platform && d.type != BacklightType::Firmware)
        return false;
    if (d.min_safe_raw > d.max_brightness)
        return false;
    if (d.level_pct != nullptr || d.level_count != 0u)
    {
        if (d.level_pct == nullptr || d.level_count == 0u || d.level_count > kBacklightMaxDiscreteLevels)
            return false;
        if (d.level_count != d.max_brightness + 1u)
            return false;
        for (u32 i = 0u; i < d.level_count; ++i)
        {
            if (d.level_pct[i] > kBacklightPctMax)
                return false;
            if (i > 0u && d.level_pct[i] <= d.level_pct[i - 1u])
                return false; // must be strictly ascending
        }
    }
    return true;
}

/// Round-to-nearest linear rescale `v` from [0, src_max] to [0, dst_max].
/// Mirrors the intent of i915 `scale()` (intel_backlight.c) with rounding.
/// Returns 0 when `src_max == 0`. Inputs above `src_max` saturate.
constexpr u32 BacklightRescale(u32 v, u32 src_max, u32 dst_max)
{
    if (src_max == 0u)
        return 0u;
    const u64 vv = (v > src_max) ? static_cast<u64>(src_max) : static_cast<u64>(v);
    const u64 num = vv * static_cast<u64>(dst_max) + static_cast<u64>(src_max) / 2ull;
    return static_cast<u32>(num / static_cast<u64>(src_max));
}

/// Raw device brightness -> percent [0, 100].
constexpr u8 BacklightRawToPercent(const BacklightDeviceDesc& d, u32 raw)
{
    if (BacklightDescIsDiscrete(d))
    {
        const u32 idx = (raw < d.level_count) ? raw : d.level_count - 1u;
        return d.level_pct[idx];
    }
    if (d.max_brightness == 0u)
        return 0u;
    return static_cast<u8>(BacklightRescale(raw, d.max_brightness, kBacklightPctMax));
}

/// Percent [0, 100] -> raw device brightness.
///  - Discrete: index of the nearest table entry (ties pick the brighter one).
///  - Continuous: rounded linear scale clamped to [min_safe_raw, max].
constexpr u32 BacklightPercentToRaw(const BacklightDeviceDesc& d, u32 pct)
{
    const u32 p = (pct > kBacklightPctMax) ? kBacklightPctMax : pct;
    if (BacklightDescIsDiscrete(d))
    {
        u32 best = 0u;
        u32 best_diff = 0xFFFFFFFFu;
        for (u32 i = 0u; i < d.level_count; ++i)
        {
            const u32 lv = d.level_pct[i];
            const u32 diff = (lv >= p) ? lv - p : p - lv;
            if (diff <= best_diff)
            {
                best = i;
                best_diff = diff;
            }
        }
        return best;
    }
    u32 raw = BacklightRescale(p, kBacklightPctMax, d.max_brightness);
    if (raw < d.min_safe_raw)
        raw = d.min_safe_raw;
    if (raw > d.max_brightness)
        raw = d.max_brightness;
    return raw;
}

/// Fill `out` with the ascending percent levels the UI may select for `d`.
///  - Discrete: the device table verbatim.
///  - Continuous: every integer percent from the first one whose raw value
///    is >= min_safe_raw (at least 1%) up to 100.
/// Returns the number of entries written (<= cap).
constexpr u32 BacklightPercentLevels(const BacklightDeviceDesc& d, u32* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
        return 0u;
    u32 n = 0u;
    if (BacklightDescIsDiscrete(d))
    {
        for (u32 i = 0u; i < d.level_count && n < cap; ++i)
            out[n++] = d.level_pct[i];
        return n;
    }
    if (d.max_brightness == 0u)
        return 0u;
    // ceil(min_safe_raw * 100 / max), floored at 1% so continuous devices
    // never offer 0% (blank panel) as a selectable level.
    u32 first = static_cast<u32>((static_cast<u64>(d.min_safe_raw) * 100ull + d.max_brightness - 1ull) /
                                 static_cast<u64>(d.max_brightness));
    if (first < 1u)
        first = 1u;
    for (u32 p = first; p <= kBacklightPctMax && n < cap; ++p)
        out[n++] = p;
    return n;
}

/// Default continuous-device floor: ceil(1% of max), at least 1 raw step.
/// DuetOS policy (no VBT minimum is parsed): software never writes 0 duty.
constexpr u32 BacklightDefaultMinSafeRaw(u32 max_brightness)
{
    if (max_brightness == 0u)
        return 0u;
    const u32 m = static_cast<u32>((static_cast<u64>(max_brightness) + 99ull) / 100ull);
    return (m == 0u) ? 1u : m;
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

struct BacklightDeviceRecord
{
    BacklightDeviceDesc desc;
    u32 id;          // stable, non-zero while registered
    u32 last_raw;    // last value read or written
    bool last_valid; // `last_raw` is meaningful
    bool used;
    u8 _pad[2];
    u64 hw_changes; // count of NoteHwChange events
};

inline constexpr u32 kBacklightInvalidId = 0u;

struct BacklightRegistry
{
    BacklightDeviceRecord slots[kBacklightMaxDevices];
    u32 next_id;

    constexpr void Reset()
    {
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
            slots[i] = BacklightDeviceRecord{};
        next_id = 1u;
    }

    /// Register `d`. Returns the new id, or kBacklightInvalidId on invalid
    /// descriptor, duplicate (same provider + name), or full registry.
    constexpr u32 Register(const BacklightDeviceDesc& d)
    {
        if (!BacklightDescValid(d))
            return kBacklightInvalidId;
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
        {
            if (slots[i].used && slots[i].desc.provider == d.provider && SameName(slots[i].desc.name, d.name))
                return kBacklightInvalidId;
        }
        if (next_id == kBacklightInvalidId)
            next_id = 1u;
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
        {
            if (!slots[i].used)
            {
                slots[i] = BacklightDeviceRecord{};
                slots[i].desc = d;
                slots[i].used = true;
                slots[i].id = next_id++;
                if (next_id == kBacklightInvalidId)
                    next_id = 1u;
                return slots[i].id;
            }
        }
        return kBacklightInvalidId;
    }

    constexpr bool Unregister(u32 id)
    {
        BacklightDeviceRecord* r = FindMut(id);
        if (r == nullptr)
            return false;
        *r = BacklightDeviceRecord{};
        return true;
    }

    constexpr BacklightDeviceRecord* FindMut(u32 id)
    {
        if (id == kBacklightInvalidId)
            return nullptr;
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
        {
            if (slots[i].used && slots[i].id == id)
                return &slots[i];
        }
        return nullptr;
    }

    constexpr const BacklightDeviceRecord* Find(u32 id) const
    {
        if (id == kBacklightInvalidId)
            return nullptr;
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
        {
            if (slots[i].used && slots[i].id == id)
                return &slots[i];
        }
        return nullptr;
    }

    constexpr const BacklightDeviceRecord* FindByProvider(BacklightProvider p) const
    {
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
        {
            if (slots[i].used && slots[i].desc.provider == p)
                return &slots[i];
        }
        return nullptr;
    }

    constexpr u32 Count() const
    {
        u32 n = 0u;
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
            n += slots[i].used ? 1u : 0u;
        return n;
    }

    /// The `nth` used record in slot order (0-based), or nullptr.
    constexpr const BacklightDeviceRecord* Nth(u32 nth) const
    {
        u32 seen = 0u;
        for (u32 i = 0u; i < kBacklightMaxDevices; ++i)
        {
            if (!slots[i].used)
                continue;
            if (seen == nth)
                return &slots[i];
            ++seen;
        }
        return nullptr;
    }

    /// Record a hardware-originated brightness change (hotkey handled by
    /// firmware, ACPI notify). Returns false for an unknown id or a raw value
    /// outside the device range.
    constexpr bool NoteHwChange(u32 id, u32 raw)
    {
        BacklightDeviceRecord* r = FindMut(id);
        if (r == nullptr || raw > r->desc.max_brightness)
            return false;
        r->last_raw = raw;
        r->last_valid = true;
        ++r->hw_changes;
        return true;
    }

  private:
    static constexpr bool SameName(const char* a, const char* b)
    {
        if (a == nullptr || b == nullptr)
            return a == b;
        u32 i = 0u;
        while (a[i] != '\0' && a[i] == b[i])
            ++i;
        return a[i] == b[i];
    }
};

// ---------------------------------------------------------------------------
// Selection policy
// ---------------------------------------------------------------------------

// Linux enum acpi_backlight_type subset that DuetOS implements.
enum class BacklightSelection : u8
{
    Auto = 0, // "undef": no override, autodetect
    None = 1,
    AcpiVideo = 2,
    Native = 3,
    AppleGmux = 4,
};

constexpr const char* BacklightSelectionName(BacklightSelection s)
{
    switch (s)
    {
    case BacklightSelection::Auto:
        return "auto";
    case BacklightSelection::None:
        return "none";
    case BacklightSelection::AcpiVideo:
        return "video";
    case BacklightSelection::Native:
        return "native";
    case BacklightSelection::AppleGmux:
        return "apple_gmux";
    }
    return "unknown";
}

struct BacklightPolicyInputs
{
    BacklightSelection override_sel; // Auto unless forced (Linux acpi_backlight=)
    bool apple_gmux_present;         // apple_gmux_detect() equivalent succeeded
    bool acpi_video_backlight;       // some video output has _BCL + _BCM (ACPI_VIDEO_BACKLIGHT)
    bool native_probed;              // a native (Intel PWM / eDP DPCD) device registered
    bool internal_panel;             // chassis is mobile/AIO or an eDP DPCD answered
    bool prefer_native;              // Linux prefer_native_over_acpi_video(): _OSI Win8+
};

/// Summary of Linux drivers/acpi/video_detect.c __acpi_video_get_backlight_type():
///   1. explicit override wins (cmdline / DMI quirk in Linux);
///   2. apple gmux present -> apple_gmux (nvidia_wmi_ec and dell_uart are not
///      implemented in DuetOS);
///   3. ACPI video backlight present and NOT (native available and prefer
///      native, i.e. Win8+ firmware) -> video;
///   4. native available -> native;
///   5. otherwise none (Linux returns `vendor` only for pre-Win8 firmware with
///      vendor drivers; DuetOS has no vendor WMI/EC backlight drivers).
/// DuetOS adds one guard: a native device only counts as "available" when
/// there is evidence of an internal panel (mobile/AIO chassis or an eDP DPCD
/// response). In Linux the GPU driver only registers native backlight for an
/// internal eDP/LVDS connector, so desktops end up on ACPI video; this guard
/// reproduces that without VBT/connector parsing.
constexpr BacklightSelection BacklightSelectType(const BacklightPolicyInputs& in)
{
    if (in.override_sel != BacklightSelection::Auto)
        return in.override_sel;
    if (in.apple_gmux_present)
        return BacklightSelection::AppleGmux;
    const bool native_available = in.native_probed && in.internal_panel;
    if (in.acpi_video_backlight && !(native_available && in.prefer_native))
        return BacklightSelection::AcpiVideo;
    if (native_available)
        return BacklightSelection::Native;
    return BacklightSelection::None;
}

/// Stand-in for Linux acpi_osi_is_win8() (acpi_gbl_osi_data >= ACPI_OSI_WIN_8,
/// set when firmware evaluates _OSI("Windows 2012") or a later string; see
/// ACPICA utosi.c). DuetOS's AML interpreter has no _OSI, so instead scan the
/// AML bytes for a Windows 2012+ _OSI string literal ("Windows 20YY" with
/// YY >= 12), i.e. firmware that *would* query it.
constexpr bool BacklightAmlMentionsWin8Osi(const u8* aml, u32 len)
{
    if (aml == nullptr)
        return false;
    constexpr char kPrefix[] = "Windows 20";
    constexpr u32 kPrefixLen = sizeof(kPrefix) - 1u;
    if (len < kPrefixLen + 2u)
        return false;
    for (u32 i = 0u; i + kPrefixLen + 2u <= len; ++i)
    {
        u32 k = 0u;
        while (k < kPrefixLen && aml[i + k] == static_cast<u8>(kPrefix[k]))
            ++k;
        if (k != kPrefixLen)
            continue;
        const u8 d1 = aml[i + kPrefixLen];
        const u8 d2 = aml[i + kPrefixLen + 1u];
        if (d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9')
            continue;
        const u32 yy = static_cast<u32>(d1 - '0') * 10u + static_cast<u32>(d2 - '0');
        if (yy >= 12u)
            return true;
    }
    return false;
}

/// Parse a policy override token ("auto", "none", "video", "native",
/// "apple_gmux"), the Linux `acpi_backlight=` vocabulary subset.
constexpr bool BacklightParseSelection(const char* s, BacklightSelection* out)
{
    if (s == nullptr || out == nullptr)
        return false;
    constexpr const char* kNames[] = {"auto", "none", "video", "native", "apple_gmux"};
    constexpr BacklightSelection kVals[] = {BacklightSelection::Auto, BacklightSelection::None,
                                            BacklightSelection::AcpiVideo, BacklightSelection::Native,
                                            BacklightSelection::AppleGmux};
    for (u32 k = 0u; k < 5u; ++k)
    {
        const char* n = kNames[k];
        u32 i = 0u;
        while (n[i] != '\0' && s[i] == n[i])
            ++i;
        if (n[i] == '\0' && s[i] == '\0')
        {
            *out = kVals[k];
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Persistence (SESSION.CFG key `display.brightness=<0..100>`)
// ---------------------------------------------------------------------------

inline constexpr const char* kBacklightPersistKey = "display.brightness";
// DuetOS policy: a restored level is never below 5% so a saved "0" (or a
// corrupt file) cannot boot into a black panel.
inline constexpr u8 kBacklightRestoreFloorPct = 5u;

/// Strict decimal parse of a persisted percent: 1..3 ASCII digits, value
/// 0..100, no sign/whitespace/trailing bytes.
constexpr bool BacklightParsePersistValue(const char* s, u8* out)
{
    if (s == nullptr || out == nullptr || s[0] == '\0')
        return false;
    u32 v = 0u;
    u32 i = 0u;
    for (; s[i] != '\0'; ++i)
    {
        if (i >= 3u || s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10u + static_cast<u32>(s[i] - '0');
    }
    if (v > kBacklightPctMax)
        return false;
    *out = static_cast<u8>(v);
    return true;
}

/// Format `pct` (clamped to 100) as decimal. Always NUL-terminates when
/// cap > 0. Returns characters written (excluding NUL); 0 if it does not fit.
constexpr u32 BacklightFormatPersistValue(u8 pct, char* out, u32 cap)
{
    if (out == nullptr || cap == 0u)
        return 0u;
    const u32 v = (pct > kBacklightPctMax) ? kBacklightPctMax : pct;
    char digits[3]{};
    u32 n = 0u;
    u32 t = v;
    do
    {
        digits[n++] = static_cast<char>('0' + static_cast<char>(t % 10u));
        t /= 10u;
    } while (t != 0u && n < 3u);
    if (n + 1u > cap)
    {
        out[0] = '\0';
        return 0u;
    }
    for (u32 i = 0u; i < n; ++i)
        out[i] = digits[n - 1u - i];
    out[n] = '\0';
    return n;
}

/// Level to apply at boot/driver restart: the saved value floored at
/// kBacklightRestoreFloorPct; `fallback_pct` (also floored) when nothing
/// valid was saved.
constexpr u8 BacklightRestorePercent(bool saved_valid, u8 saved_pct, u8 fallback_pct)
{
    u8 v = saved_valid ? saved_pct : fallback_pct;
    if (v > kBacklightPctMax)
        v = kBacklightPctMax;
    if (v < kBacklightRestoreFloorPct)
        v = kBacklightRestoreFloorPct;
    return v;
}

} // namespace duetos::drivers::video::backlight
