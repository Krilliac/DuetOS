/*
 * DuetOS -- ACPI video extension backlight: runtime half.
 *
 * Discovery mirrors Linux drivers/acpi/acpi_video.c + video_detect.c:
 *   - an output device is a backlight candidate when it has both `_BCL` and
 *     `_BCM` (acpi_backlight_cap_match / acpi_video_device_find_cap);
 *   - among candidates the internal LCD is preferred, identified through the
 *     parent video bus `_DOD` list and the child `_ADR`
 *     (acpi_video_bus_get_one_device);
 *   - `_DOS(lcd_flag << 2)` is evaluated on the video bus
 *     (acpi_video_bus_start_devices: bit 2 set on Win8+ firmware);
 *   - acpi_video_init_brightness(): read `_BQC`, run the `_BQC` quirk probe
 *     (`_BCM(test)` then `_BQC`), fall back to max for an invalid `_BQC`
 *     value, and re-apply the level.
 *
 * Concurrency: all entry points run in process context (AML evaluation may
 * Sleep/Stall) and are serialised by the caller's backlight I/O mutex in
 * kernel/drivers/power/backlight.cpp. `g_av` is only touched under it.
 */

#include "drivers/video/backlight/acpi_video_bl.h"

#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "arch/x86_64/serial.h"
#include "log/klog.h"

namespace duetos::drivers::video::backlight
{

namespace
{

using ::duetos::acpi::AmlEvaluate;
using ::duetos::acpi::AmlEvaluateInteger;
using ::duetos::acpi::AmlEvaluatePackageInts;
using ::duetos::acpi::AmlNamespaceCount;
using ::duetos::acpi::AmlNamespaceEntry;
using ::duetos::acpi::AmlNamespaceEntryAt;
using ::duetos::acpi::AmlNamespaceFind;
using ::duetos::acpi::AmlObjectKind;
using ::duetos::acpi::AmlValue;

constexpr u32 kPathCap = 64u; // == sizeof(AmlNamespaceEntry::path)
constexpr u32 kMaxDodEntries = 32u;

struct AcpiVideoState
{
    char dev[kPathCap]; // output device, e.g. "\_SB.PCI0.GFX0.DD1F"
    char bus[kPathCap]; // its parent video bus
    AcpiBclTable table;
    AcpiBclView view;
    AcpiBqcQuirk bqc;
    bool bqc_is_bcq; // firmware only provides the _BCQ spelling
    bool detected;   // dev/bus/table/view valid (Detect succeeded)
    bool probed;     // Init succeeded: get/set thunks live
};

constinit AcpiVideoState g_av{};

u32 SLen(const char* s)
{
    u32 n = 0u;
    while (s[n] != '\0')
        ++n;
    return n;
}

bool StrEq(const char* a, const char* b)
{
    u32 i = 0u;
    while (a[i] != '\0' && a[i] == b[i])
        ++i;
    return a[i] == b[i];
}

bool CopyStr(char* out, u32 cap, const char* in)
{
    const u32 n = SLen(in);
    if (n + 1u > cap)
        return false;
    for (u32 i = 0u; i <= n; ++i)
        out[i] = in[i];
    return true;
}

// "parent" + "." + "leaf" (no dot after the bare root "\").
bool ChildPath(char* out, u32 cap, const char* parent, const char* leaf)
{
    u32 w = 0u;
    for (; parent[w] != '\0'; ++w)
    {
        if (w + 1u >= cap)
            return false;
        out[w] = parent[w];
    }
    if (w > 0u && out[w - 1u] != '\\')
    {
        if (w + 1u >= cap)
            return false;
        out[w++] = '.';
    }
    for (u32 i = 0u; leaf[i] != '\0'; ++i)
    {
        if (w + 1u >= cap)
            return false;
        out[w++] = leaf[i];
    }
    out[w] = '\0';
    return true;
}

// Strip the last ".NAME" segment. Returns false for a root-level object.
bool ParentPath(char* out, u32 cap, const char* path)
{
    const u32 n = SLen(path);
    u32 dot = n;
    while (dot > 0u && path[dot - 1u] != '.')
        --dot;
    if (dot <= 1u)
        return false;
    const u32 keep = dot - 1u;
    if (keep + 1u > cap)
        return false;
    for (u32 i = 0u; i < keep; ++i)
        out[i] = path[i];
    out[keep] = '\0';
    return true;
}

bool ObjectExists(const char* parent, const char* leaf)
{
    char p[kPathCap];
    if (!ChildPath(p, sizeof(p), parent, leaf))
        return false;
    return AmlNamespaceFind(p) != nullptr;
}

bool EvalInt(const char* parent, const char* leaf, u64* out)
{
    char p[kPathCap];
    if (!ChildPath(p, sizeof(p), parent, leaf))
        return false;
    return AmlEvaluateInteger(p, out);
}

bool EvalWithArg(const char* parent, const char* leaf, u64 arg)
{
    char p[kPathCap];
    if (!ChildPath(p, sizeof(p), parent, leaf))
        return false;
    const AmlValue a = AmlValue::Int(arg);
    AmlValue r{};
    return AmlEvaluate(p, &a, 1u, &r).has_value();
}

bool Bcm(u32 level)
{
    return EvalWithArg(g_av.dev, "_BCM", level);
}

bool Bqc(u64* out)
{
    return EvalInt(g_av.dev, g_av.bqc_is_bcq ? "_BCQ" : "_BQC", out);
}

// Is `dev` the internal LCD according to its bus `_DOD` + its `_ADR`?
bool IsLcdPerDod(const char* dev)
{
    char bus[kPathCap];
    if (!ParentPath(bus, sizeof(bus), dev))
        return false;
    char dod_path[kPathCap];
    if (!ChildPath(dod_path, sizeof(dod_path), bus, "_DOD"))
        return false;
    u64 dod[kMaxDodEntries]{};
    u32 n = 0u;
    if (!AmlEvaluatePackageInts(dod_path, dod, kMaxDodEntries, &n))
        return false;
    u64 adr = 0u;
    if (!EvalInt(dev, "_ADR", &adr))
        return false;
    return AcpiVideoDodIsLcd(dod, n, adr);
}

// Pick the output device: first `_BCL`+`_BCM` device that `_DOD` marks as
// the LCD, else the first `_BCL`+`_BCM` device.
bool FindOutputDevice(char* out, u32 cap)
{
    bool have_fallback = false;
    char fallback[kPathCap]{};
    const u32 count = AmlNamespaceCount();
    for (u32 i = 0u; i < count; ++i)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(i);
        if (e == nullptr || (e->kind != AmlObjectKind::Method && e->kind != AmlObjectKind::Name))
            continue;
        const u32 n = SLen(e->path);
        if (n < 6u || !StrEq(e->path + (n - 5u), "._BCL"))
            continue;
        char dev[kPathCap];
        if (!ParentPath(dev, sizeof(dev), e->path))
            continue;
        if (!ObjectExists(dev, "_BCM"))
            continue;
        if (IsLcdPerDod(dev))
            return CopyStr(out, cap, dev);
        if (!have_fallback)
        {
            have_fallback = CopyStr(fallback, sizeof(fallback), dev);
        }
    }
    if (!have_fallback)
        return false;
    return CopyStr(out, cap, fallback);
}

bool AcpiVideoGetThunk(void* /*ctx*/, u32* raw)
{
    if (!g_av.probed || raw == nullptr || g_av.bqc == AcpiBqcQuirk::Broken)
        return false;
    u64 bqc = 0u;
    if (!Bqc(&bqc))
        return false;
    u32 level = 0u;
    if (!AcpiVideoBqcValueToLevel(g_av.table, bqc, g_av.bqc == AcpiBqcQuirk::UseIndex, &level))
        return false;
    *raw = AcpiVideoViewIndexOf(g_av.view, level);
    return true;
}

bool AcpiVideoSetThunk(void* /*ctx*/, u32 raw)
{
    if (!g_av.probed || raw >= g_av.view.count)
        return false;
    return Bcm(g_av.view.value[raw]);
}

} // namespace

bool AcpiVideoBacklightDetect(AcpiVideoProbeInfo* out_info)
{
    AcpiVideoBacklightReset();
    AcpiVideoProbeInfo info{};
    info.bqc = AcpiBqcQuirk::Broken;
    if (out_info != nullptr)
        *out_info = info;

    if (!FindOutputDevice(g_av.dev, sizeof(g_av.dev)))
        return false;
    info.backlight_cap = true;
    if (!ParentPath(g_av.bus, sizeof(g_av.bus), g_av.dev))
        g_av.bus[0] = '\0';

    char bcl_path[kPathCap];
    u64 raw[kAcpiVideoMaxBclEntries]{};
    u32 n = 0u;
    if (ChildPath(bcl_path, sizeof(bcl_path), g_av.dev, "_BCL") &&
        AmlEvaluatePackageInts(bcl_path, raw, kAcpiVideoMaxBclEntries, &n))
    {
        g_av.table = AcpiVideoParseBcl(raw, n);
        g_av.view = AcpiVideoBuildView(g_av.table);
        info.table_ok = g_av.table.valid && g_av.view.count >= 2u;
        info.levels = g_av.view.count;
    }
    g_av.detected = true;
    if (out_info != nullptr)
        *out_info = info;

    arch::SerialWrite("[backlight/acpi-video] dev=");
    arch::SerialWrite(g_av.dev);
    arch::SerialWrite(" bcl_levels=");
    arch::SerialWriteHex(g_av.view.count);
    arch::SerialWrite(g_av.table.reversed ? " reversed" : "");
    arch::SerialWrite(g_av.table.no_ac_battery_levels ? " no-ac-batt" : "");
    arch::SerialWrite(g_av.table.unordered ? " unordered" : "");
    arch::SerialWrite(info.table_ok ? "\n" : " (unusable _BCL)\n");
    return true;
}

bool AcpiVideoTakeOwnership(bool win8_dos)
{
    if (!g_av.detected || g_av.bus[0] == '\0' || !ObjectExists(g_av.bus, "_DOS"))
        return false;
    return EvalWithArg(g_av.bus, "_DOS", AcpiVideoDosValue(0u, win8_dos));
}

bool AcpiVideoBacklightInit(BacklightDeviceDesc* out_desc, AcpiVideoProbeInfo* io_info)
{
    if (out_desc == nullptr || !g_av.detected || !g_av.table.valid || g_av.view.count < 2u)
        return false;

    g_av.bqc = AcpiBqcQuirk::Broken;
    g_av.bqc_is_bcq = false;
    if (ObjectExists(g_av.dev, "_BQC"))
    {
        g_av.bqc = AcpiBqcQuirk::Ok;
    }
    else if (ObjectExists(g_av.dev, "_BCQ"))
    {
        g_av.bqc = AcpiBqcQuirk::Ok;
        g_av.bqc_is_bcq = true;
    }

    // acpi_video_init_brightness(): default to max, trust _BQC only after
    // the quirk probe and only for a selectable, non-zero level.
    u32 level = g_av.table.max_level;
    if (g_av.bqc != AcpiBqcQuirk::Broken)
    {
        u64 level_old = 0u;
        if (!Bqc(&level_old))
        {
            g_av.bqc = AcpiBqcQuirk::Broken;
        }
        else
        {
            const u32 test_level = AcpiVideoBqcTestLevel(g_av.table, static_cast<u32>(level_old & 0xFFFFFFFFull));
            u64 readback = 0u;
            if (!Bcm(test_level) || !Bqc(&readback))
                g_av.bqc = AcpiBqcQuirk::Broken;
            else
                g_av.bqc = AcpiVideoClassifyBqc(g_av.table, test_level, readback);

            u32 lv = 0u;
            if (g_av.bqc != AcpiBqcQuirk::Broken &&
                AcpiVideoBqcValueToLevel(g_av.table, level_old, g_av.bqc == AcpiBqcQuirk::UseIndex, &lv) && lv != 0u &&
                AcpiVideoLevelIsSelectable(g_av.table, lv))
                level = lv;
        }
    }
    // Re-apply (Linux set_level). A failing _BCM here means the method is
    // unusable: refuse rather than register a dead control.
    if (!Bcm(level))
        return false;
    g_av.probed = true;

    BacklightDeviceDesc d{};
    d.name = "acpi_video0";
    d.type = BacklightType::Firmware;
    d.provider = BacklightProvider::AcpiVideo;
    d.max_brightness = g_av.view.count - 1u;
    d.min_safe_raw = 0u;
    d.level_pct = g_av.view.pct;
    d.level_count = g_av.view.count;
    d.ops = BacklightDeviceOps{AcpiVideoGetThunk, AcpiVideoSetThunk, nullptr};
    *out_desc = d;

    if (io_info != nullptr)
    {
        io_info->registered = true;
        io_info->bqc = g_av.bqc;
        io_info->levels = g_av.view.count;
    }
    if (g_av.bqc == AcpiBqcQuirk::UseIndex)
        arch::SerialWrite("[backlight/acpi-video] init bqc=index\n");
    else if (g_av.bqc == AcpiBqcQuirk::Ok)
        arch::SerialWrite("[backlight/acpi-video] init bqc=ok\n");
    else
        arch::SerialWrite("[backlight/acpi-video] init bqc=broken\n");
    return true;
}

bool AcpiVideoNotifyMatches(const char* device_path)
{
    if (!g_av.detected || device_path == nullptr)
        return false;
    return StrEq(device_path, g_av.dev) || (g_av.bus[0] != '\0' && StrEq(device_path, g_av.bus));
}

bool AcpiVideoNotifyTargetIndex(u32 event, u32 cur_index, u32* out_index)
{
    if (!g_av.probed || out_index == nullptr || !AcpiVideoIsBrightnessNotify(event) || g_av.view.count == 0u)
        return false;
    const u32 idx = (cur_index < g_av.view.count) ? cur_index : g_av.view.count - 1u;
    const u32 next = AcpiVideoNextLevel(g_av.table, g_av.view.value[idx], event);
    *out_index = AcpiVideoViewIndexOf(g_av.view, next);
    return true;
}

void AcpiVideoBacklightReset()
{
    g_av = AcpiVideoState{};
}

} // namespace duetos::drivers::video::backlight
