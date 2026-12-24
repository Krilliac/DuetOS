/*
 * DuetOS — ACPI power-device evaluators (v0): implementation.
 * See acpi_power.h for the device-discovery model and GAPs.
 */

#include "acpi/acpi_power.h"

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"

namespace duetos::acpi
{

namespace
{

u32 SLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

bool EndsWith(const char* s, const char* suffix)
{
    const u32 ls = SLen(s);
    const u32 lf = SLen(suffix);
    if (lf > ls)
        return false;
    for (u32 i = 0; i < lf; ++i)
        if (s[ls - lf + i] != suffix[i])
            return false;
    return true;
}

// Find the first Method whose leaf is `suffix` (e.g. "._BST") and
// copy its owning device path (path minus suffix) into `out`.
bool FindDeviceByMethod(const char* suffix, char* out, u32 cap)
{
    const u32 n = AmlNamespaceCount();
    const u32 lf = SLen(suffix);
    for (u32 i = 0; i < n; ++i)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(i);
        if (e == nullptr || e->kind != AmlObjectKind::Method)
            continue;
        if (!EndsWith(e->path, suffix))
            continue;
        const u32 lp = SLen(e->path);
        const u32 keep = lp - lf;
        if (keep + 1 > cap || keep == 0)
            return false;
        for (u32 k = 0; k < keep; ++k)
            out[k] = e->path[k];
        out[keep] = '\0';
        return true;
    }
    return false;
}

// dev + leaf → "dev.leaf" (leaf already includes its underscore,
// e.g. "_BIF"). Returns false on overflow.
bool MakePath(const char* dev, const char* leaf, char* out, u32 cap)
{
    u32 w = 0;
    for (; dev[w] != '\0'; ++w)
    {
        if (w + 1 >= cap)
            return false;
        out[w] = dev[w];
    }
    if (w + 1 >= cap)
        return false;
    out[w++] = '.';
    for (u32 i = 0; leaf[i] != '\0'; ++i)
    {
        if (w + 1 >= cap)
            return false;
        out[w++] = leaf[i];
    }
    out[w] = '\0';
    return true;
}

bool HasNamespaceSuffix(const char* suffix, bool allow_name)
{
    const u32 n = AmlNamespaceCount();
    for (u32 i = 0; i < n; ++i)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(i);
        if (e == nullptr)
            continue;
        if (e->kind != AmlObjectKind::Method && (!allow_name || e->kind != AmlObjectKind::Name))
            continue;
        if (EndsWith(e->path, suffix))
            return true;
    }
    return false;
}

constinit AcpiPowerEventRoutingStats g_power_routing_stats{};
constinit AcpiPowerRouteCallbacks g_power_route_callbacks{};
constinit bool g_power_has_custom_callbacks = false;

void AcpiPowerEcEventTrampoline(const EcQueryEvent& ev, void*)
{
    const AcpiPowerRouteCallbacks* cbs = g_power_has_custom_callbacks ? &g_power_route_callbacks : nullptr;
    (void)AcpiPowerRouteEcEvent(ev, &g_power_routing_stats, cbs);
}

} // namespace

bool AcpiReadBattery(AcpiBatteryReading* out)
{
    if (out == nullptr)
        return false;
    *out = AcpiBatteryReading{};
    out->status = AcpiBatStatus::Unknown;
    out->percent = 255;

    char dev[64];
    if (!FindDeviceByMethod("._BST", dev, sizeof(dev)))
        return false;

    char path[80];

    // _STA: bit 4 (0x10) = battery present. Absent _STA => present.
    if (MakePath(dev, "_STA", path, sizeof(path)))
    {
        u64 sta = 0;
        if (AmlEvaluateInteger(path, &sta) && (sta & 0x10) == 0)
        {
            out->status = AcpiBatStatus::NotPresent;
            out->percent = 0;
            return true;
        }
    }

    // Try legacy `_BIF` first, then fall back to ACPI 5.0+ extended `_BIX`
    // (many modern laptops expose only `_BIX`).
    AcpiBatteryInfoDecoded info{};
    bool have_info = false;
    u64 info_pkg[24] = {};
    u32 info_n = 0;
    if (MakePath(dev, "_BIF", path, sizeof(path)) && AmlEvaluatePackageInts(path, info_pkg, 24, &info_n))
        have_info = AcpiDecodeBatteryBif(info_pkg, info_n, &info);
    if (!have_info)
    {
        info_n = 0;
        if (MakePath(dev, "_BIX", path, sizeof(path)) && AmlEvaluatePackageInts(path, info_pkg, 24, &info_n))
            have_info = AcpiDecodeBatteryBix(info_pkg, info_n, &info);
    }
    if (!have_info)
        return false;

    u64 bst[8] = {};
    u32 bst_n = 0;
    if (!MakePath(dev, "_BST", path, sizeof(path)) || !AmlEvaluatePackageInts(path, bst, 8, &bst_n) || bst_n < 4)
        return false;

    return AcpiComposeBatteryReading(info, bst, bst_n, out);
}

bool AcpiReadThermalZoneDeciK(u32* out_deci_k)
{
    if (out_deci_k == nullptr)
        return false;

    const u32 n = AmlNamespaceCount();
    for (u32 i = 0; i < n; ++i)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(i);
        if (e == nullptr)
            continue;
        if (e->kind != AmlObjectKind::Method && e->kind != AmlObjectKind::Name)
            continue;
        if (!EndsWith(e->path, "._TMP"))
            continue;
        u64 raw_dk = 0;
        if (AmlEvaluateInteger(e->path, &raw_dk) && AcpiThermalDeciKelvinValid(raw_dk))
        {
            *out_deci_k = static_cast<u32>(raw_dk);
            return true;
        }
    }
    return false;
}

bool AcpiReadAcOnline(bool* online)
{
    if (online == nullptr)
        return false;
    char dev[64];
    if (!FindDeviceByMethod("._PSR", dev, sizeof(dev)))
        return false;
    char path[80];
    u64 v = 0;
    if (!MakePath(dev, "_PSR", path, sizeof(path)) || !AmlEvaluateInteger(path, &v))
        return false;
    *online = (v != 0);
    return true;
}

bool AcpiReadLid(bool* open)
{
    if (open == nullptr)
        return false;
    char dev[64];
    if (!FindDeviceByMethod("._LID", dev, sizeof(dev)))
        return false;
    char path[80];
    u64 v = 0;
    if (!MakePath(dev, "_LID", path, sizeof(path)) || !AmlEvaluateInteger(path, &v))
        return false;
    *open = (v != 0);
    return true;
}

drivers::power::PowerEventKind AcpiPowerClassifyDevice(const char* dev_path)
{
    using drivers::power::PowerEventKind;
    if (dev_path == nullptr)
        return PowerEventKind::None;
    static const char* const kIdNames[] = {"_HID", "_CID"};
    for (const char* leaf : kIdNames)
    {
        char path[80];
        if (!MakePath(dev_path, leaf, path, sizeof(path)) || AmlNamespaceFind(path) == nullptr)
            continue;
        AmlValue id{};
        if (!AmlEvaluate(path, nullptr, 0, &id).has_value())
            continue;
        PowerEventKind kind = PowerEventKind::None;
        if (id.type == AmlType::Integer)
        {
            kind = drivers::power::PowerEventKindFromEisaId(id.integer);
        }
        else if (id.type == AmlType::String && id.len < sizeof(id.bytes))
        {
            id.bytes[id.len] = 0; // the longest id compared is 8 characters
            kind = drivers::power::PowerEventKindFromHid(reinterpret_cast<const char*>(id.bytes));
        }
        if (kind != PowerEventKind::None)
            return kind;
    }
    return PowerEventKind::None;
}

bool AcpiQueryPowerCapabilities(AcpiPowerCapabilities* out)
{
    if (out == nullptr)
        return false;
    *out = AcpiPowerCapabilities{};

    u64 fadt_phys = 0;
    u32 fadt_len = 0;
    if (AcpiFindTablePhys("FACP", &fadt_phys, &fadt_len) && fadt_len >= kAcpiFadtMinFlagsLen)
    {
        const void* mapped = AcpiMapTable(fadt_phys, fadt_len);
        if (mapped != nullptr)
        {
            const bool pm1_evt_present = (Pm1aEventPort() != 0u) && (Pm1EventLen() >= 4u);
            (void)AcpiDecodeFadtPowerFlags(static_cast<const u8*>(mapped), fadt_len, pm1_evt_present, out);
        }
    }

    out->lid_method_present = HasNamespaceSuffix("._LID", /*allow_name=*/false);
    out->thermal_zone_present = HasNamespaceSuffix("._TMP", /*allow_name=*/true);
    out->battery_present = HasNamespaceSuffix("._BST", /*allow_name=*/false);
    out->ac_adapter_present = HasNamespaceSuffix("._PSR", /*allow_name=*/false);

    return out->fadt_valid || out->lid_method_present || out->thermal_zone_present || out->battery_present ||
           out->ac_adapter_present;
}

bool AcpiIsS0ixCapable()
{
    AcpiPowerCapabilities caps{};
    return AcpiQueryPowerCapabilities(&caps) && caps.fadt_valid && caps.s0ix_capable;
}

bool AcpiFixedPowerButtonReady()
{
    AcpiPowerCapabilities caps{};
    return AcpiQueryPowerCapabilities(&caps) && caps.fadt_valid && caps.fixed_power_button_ready;
}

bool AcpiHasLidSwitch()
{
    AcpiPowerCapabilities caps{};
    return AcpiQueryPowerCapabilities(&caps) && caps.lid_method_present;
}

bool AcpiBacklightLevels(u32* levels, u32 cap, u32* count)
{
    if (levels == nullptr || count == nullptr)
        return false;
    *count = 0;
    char dev[64];
    if (!FindDeviceByMethod("._BCL", dev, sizeof(dev)))
        return false;
    char path[80];
    u64 raw[64] = {};
    u32 n = 0;
    if (!MakePath(dev, "_BCL", path, sizeof(path)) || !AmlEvaluatePackageInts(path, raw, 64, &n))
        return false;
    // _BCL: [0]=level on full power, [1]=level on battery, [2..]=the
    // actual selectable levels. Surface only the selectable list.
    u32 w = 0;
    for (u32 i = 2; i < n && w < cap; ++i)
        levels[w++] = u32(raw[i]);
    *count = w;
    return w != 0;
}

bool AcpiBacklightGet(u32* level)
{
    if (level == nullptr)
        return false;
    char dev[64];
    if (!FindDeviceByMethod("._BQC", dev, sizeof(dev)))
        return false;
    char path[80];
    u64 v = 0;
    if (!MakePath(dev, "_BQC", path, sizeof(path)) || !AmlEvaluateInteger(path, &v))
        return false;
    *level = u32(v);
    return true;
}

bool AcpiBacklightSet(u32 level)
{
    char dev[64];
    if (!FindDeviceByMethod("._BCM", dev, sizeof(dev)))
        return false;
    char path[80];
    if (!MakePath(dev, "_BCM", path, sizeof(path)))
        return false;
    AmlValue arg = AmlValue::Int(level);
    AmlValue r;
    return AmlEvaluate(path, &arg, 1, &r).has_value();
}

bool AcpiPowerInstallEcRouting(const AcpiPowerRouteCallbacks* callbacks)
{
    if (callbacks != nullptr)
    {
        g_power_route_callbacks = *callbacks;
        g_power_has_custom_callbacks = true;
    }
    else
    {
        g_power_route_callbacks = AcpiPowerRouteCallbacks{};
        g_power_has_custom_callbacks = false;
    }
    return AcpiEcRegisterEventHandler("acpi/power", EcQueryEventKind::Unknown, /*match_all=*/true,
                                      &AcpiPowerEcEventTrampoline, nullptr);
}

bool AcpiPowerUninstallEcRouting()
{
    g_power_has_custom_callbacks = false;
    g_power_route_callbacks = AcpiPowerRouteCallbacks{};
    return AcpiEcUnregisterEventHandler("acpi/power");
}

AcpiPowerEventRoutingStats AcpiPowerGetRoutingStats()
{
    return g_power_routing_stats;
}

u32 AcpiPowerDrainEcWakeSources(u32 max_events, u8* out_last_query_code)
{
    u32 combined_mask = kAcpiPowerWakeNone;
    u8 last_code = 0u;

    auto consume_latched = [&]()
    {
        EcQueryEvent ev{};
        if (AcpiEcConsumePendingWakeEvent(&ev))
        {
            const u32 mask = AcpiEcEventToWakeSourceMask(ev.kind);
            if (mask != kAcpiPowerWakeNone)
            {
                combined_mask |= mask;
                last_code = ev.query_code;
            }
        }
    };

    // First harvest any wake event already latched by an earlier EC drain.
    consume_latched();

    const u32 cap = (max_events == 0u) ? 1u : max_events;
    if (AcpiEcPresent())
    {
        for (u32 i = 0u; i < cap; ++i)
        {
            if (!AcpiEcDispatchPendingQuery())
            {
                break;
            }
            consume_latched();
        }
    }

    // Drain any queued/injected events in the EC router (one-by-one so every
    // wake trigger in a burst contributes to `combined_mask`).
    for (u32 i = 0u; i < cap; ++i)
    {
        if (AcpiEcDrainEventQueue(1u) == 0u)
        {
            break;
        }
        consume_latched();
    }

    if (out_last_query_code != nullptr)
    {
        *out_last_query_code = last_code;
    }
    return combined_mask;
}

#if defined(DUETOS_HOST_TEST)
void AcpiPowerResetRoutingForHostTest()
{
    (void)AcpiEcUnregisterEventHandler("acpi/power");
    g_power_routing_stats = AcpiPowerEventRoutingStats{};
    g_power_route_callbacks = AcpiPowerRouteCallbacks{};
    g_power_has_custom_callbacks = false;
}
#endif

void AcpiPowerSelfTest()
{
    // Verify pure _TMP deci-Kelvin and _BIX decode helpers deterministically.
    i32 tmp_mc = 0;
    if (!AcpiDeciKelvinToMilliC(3182ULL, &tmp_mc) || tmp_mc != 45000)
        core::PanicWithValue("acpi/power", "selftest: _TMP deci-Kelvin decode mismatch", static_cast<u64>(tmp_mc));
    if (AcpiDeciKelvinToMilliC(0ULL, &tmp_mc) || AcpiDeciKelvinToMilliC(0xFFFFFFFFULL, &tmp_mc))
        core::PanicWithValue("acpi/power", "selftest: _TMP accepted sentinel value", 0);

    const u64 bix_sample[9] = {0, 0, 50000, 45000, 1, 11400, 5000, 2000, 42};
    AcpiBatteryInfoDecoded bix_info{};
    if (!AcpiDecodeBatteryBix(bix_sample, 9u, &bix_info) || !bix_info.from_bix || bix_info.design_cap != 50000u ||
        bix_info.last_full_cap != 45000u || bix_info.design_voltage_mv != 11400u || bix_info.cycle_count != 42u)
    {
        core::PanicWithValue("acpi/power", "selftest: _BIX decode mismatch", bix_info.design_cap);
    }

    // The live decode path must run without faulting whether or not the
    // firmware declares power/thermal devices. On QEMU all of these return
    // false (no _BST/_PSR/_LID/_TMP) and leave their outputs untouched.
    AcpiBatteryReading b{};
    const bool have_bat = AcpiReadBattery(&b);
    bool ac = false, lid = false;
    const bool have_ac = AcpiReadAcOnline(&ac);
    const bool have_lid = AcpiReadLid(&lid);
    u32 tz_dk = 0;
    const bool have_tz = AcpiReadThermalZoneDeciK(&tz_dk);
    AcpiPowerCapabilities caps{};
    (void)AcpiQueryPowerCapabilities(&caps);

    if (have_bat && b.percent != 255 && b.percent > 100)
        core::PanicWithValue("acpi/power", "selftest: battery percent out of range", b.percent);

    // Verify EC _Qxx -> power-action routing deterministically.
    AcpiPowerEventRoutingStats rt{};
    if (AcpiPowerRouteEcEvent(EcQueryEvent{0x30u, EcQueryEventKind::BatteryThreshold, 1ULL, true}, &rt) !=
            AcpiPowerActionKind::RefreshBattery ||
        AcpiPowerRouteEcEvent(EcQueryEvent{0x11u, EcQueryEventKind::BrightnessUp, 2ULL, true}, &rt) !=
            AcpiPowerActionKind::StepBrightnessUp ||
        rt.battery_refreshes != 1ULL || rt.brightness_up != 1ULL || rt.total_routed != 2ULL)
    {
        core::PanicWithValue("acpi/power", "selftest: EC power routing mismatch", rt.total_routed);
    }

    arch::SerialWrite("[acpi/power] selftest PASS (battery=");
    arch::SerialWrite(have_bat ? "read" : "absent");
    arch::SerialWrite(" ac=");
    arch::SerialWrite(have_ac ? "read" : "absent");
    arch::SerialWrite(" lid=");
    arch::SerialWrite(have_lid ? "read" : "absent");
    arch::SerialWrite(" tz=");
    arch::SerialWrite(have_tz ? "read" : "absent");
    arch::SerialWrite(" s0ix=");
    arch::SerialWrite(caps.s0ix_capable ? "yes" : "no");
    arch::SerialWrite(")\n");
    KLOG_INFO_V("acpi/power", "selftest PASS — battery readable?", have_bat ? 1 : 0);
}

} // namespace duetos::acpi
