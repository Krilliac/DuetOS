/*
 * DuetOS -- display backlight controller runtime.
 *
 * Owns the live `video::backlight::BacklightRegistry`, runs the providers in
 * kernel/drivers/video/backlight/ (ACPI video, Intel PWM / eDP DPCD AUX,
 * Apple gmux), selects the active device with `BacklightSelectType` (Linux
 * drivers/acpi/video_detect.c summary) and drives it in percent through the
 * freestanding `BacklightController` in `backlight.h`.
 *
 * Concurrency & lock discipline:
 *   - `g_backlight_io_mutex` (`sched::Mutex`) serializes every provider call
 *     (AML, MMIO, AUX, port I/O) and all mutation of `g_rt` (registry,
 *     controller, policy, restore state).
 *   - `g_backlight_lock` (`sync::SpinLock`) guards ONLY `g_initialized`, the
 *     small `g_cached_snapshot` copy, the persisted level mirror and the
 *     change-listener table. It is NEVER held across provider calls, log
 *     output or listener callbacks (`check-spinlock-log-order.py` clean).
 *     Lock order: io mutex -> spinlock.
 *   - `BacklightSnapshotRead()` takes only `g_backlight_lock`, so UI repaint
 *     paths under `CompositorLock()` never block or touch hardware.
 *   - Change listeners run in the caller's process context after both locks
 *     are released; they may call back into this API.
 */

#include "drivers/power/backlight.h"

#include "acpi/acpi.h"
#include "acpi/acpi_power.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smbios.h"
#include "core/boot_cmdline.h"
#include "core/init.h"
#include "drivers/video/backlight/acpi_video_bl.h"
#include "drivers/video/backlight/apple_gmux_bl.h"
#include "drivers/video/backlight/intel_backlight.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"

namespace duetos::drivers::power
{

namespace
{

namespace vbl = ::duetos::drivers::video::backlight;

sync::SpinLock g_backlight_lock{};
constinit sched::Mutex g_backlight_io_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

// ---- guarded by g_backlight_lock -------------------------------------------
constinit bool g_initialized = false;
constinit BacklightSnapshot g_cached_snapshot = {BacklightStatus::Unavailable, kBacklightLevelUnknown, false,
                                                 BacklightLevelTable{{}, 0u}};
// Last level the user (or a restore) applied: what session save writes.
constinit bool g_persist_valid = false;
constinit u8 g_persist_pct = 0u;

struct ListenerSlot
{
    BacklightChangeFn fn;
    void* ctx;
};
constinit ListenerSlot g_listeners[kBacklightMaxChangeListeners]{};

// ---- guarded by g_backlight_io_mutex ---------------------------------------
struct BacklightRuntime
{
    vbl::BacklightRegistry registry;
    BacklightController controller;
    vbl::BacklightPolicyInputs inputs;
    vbl::BacklightSelection selection;
    vbl::BacklightSelection override_sel;
    bool override_from_cmdline_done;
    bool win8;
    // Firmware or another agent changed the brightness behind our back (a
    // read disagreed with the last value read/written). Consumed by the
    // entry point that publishes, which notifies listeners (Firmware).
    bool hw_change_seen;
    u32 active_id;
    // Level requested by session restore; applied once a device is active.
    bool restore_pending;
    u8 restore_pct;
};

constinit BacklightRuntime g_rt{};

class BacklightIoGuard
{
  public:
    BacklightIoGuard()
    {
        sched::Task* me = sched::CurrentTask();
        // `owner` is written by other tasks' MutexLock / MutexUnlock: read
        // it atomically (only "is it me" matters).
        if (me == nullptr || __atomic_load_n(&g_backlight_io_mutex.owner, __ATOMIC_ACQUIRE) == me)
        {
            m_owns = false;
            return;
        }
        sched::MutexLock(&g_backlight_io_mutex);
        m_owns = true;
    }

    ~BacklightIoGuard()
    {
        if (m_owns)
        {
            sched::MutexUnlock(&g_backlight_io_mutex);
        }
    }

    BacklightIoGuard(const BacklightIoGuard&) = delete;
    BacklightIoGuard& operator=(const BacklightIoGuard&) = delete;

  private:
    bool m_owns = false;
};

// ---- active-device thunks for BacklightController (percent domain) --------

vbl::BacklightDeviceRecord* ActiveRecord()
{
    return (g_rt.active_id == vbl::kBacklightInvalidId) ? nullptr : g_rt.registry.FindMut(g_rt.active_id);
}

bool ActiveReadLevels(void* /*ctx*/, u32* levels, u32 cap, u32* count)
{
    const vbl::BacklightDeviceRecord* r = ActiveRecord();
    if (r == nullptr || levels == nullptr || count == nullptr)
        return false;
    *count = vbl::BacklightPercentLevels(r->desc, levels, cap);
    return *count > 0u;
}

bool ActiveGetLevel(void* /*ctx*/, u32* level)
{
    vbl::BacklightDeviceRecord* r = ActiveRecord();
    if (r == nullptr || level == nullptr)
        return false;
    u32 raw = 0u;
    if (r->desc.ops.get != nullptr)
    {
        if (!r->desc.ops.get(r->desc.ops.ctx, &raw))
            return false;
        if (raw > r->desc.max_brightness)
            raw = r->desc.max_brightness;
        if (r->last_valid && raw != r->last_raw)
        {
            (void)g_rt.registry.NoteHwChange(r->id, raw);
            g_rt.hw_change_seen = true;
        }
        r->last_raw = raw;
        r->last_valid = true;
    }
    else
    {
        if (!r->last_valid)
            return false;
        raw = r->last_raw;
    }
    *level = vbl::BacklightRawToPercent(r->desc, raw);
    return true;
}

bool ActiveSetLevel(void* /*ctx*/, u32 level)
{
    vbl::BacklightDeviceRecord* r = ActiveRecord();
    if (r == nullptr)
        return false;
    const u32 raw = vbl::BacklightPercentToRaw(r->desc, level);
    if (!r->desc.ops.set(r->desc.ops.ctx, raw))
        return false;
    r->last_raw = raw;
    r->last_valid = true;
    return true;
}

constexpr BacklightOps kActiveOps = {ActiveReadLevels, ActiveGetLevel, ActiveSetLevel, nullptr};

// ---- policy inputs ---------------------------------------------------------

bool AmlBlobMentionsWin8(u64 phys, u32 len)
{
    if (phys == 0u || len == 0u)
        return false;
    const auto* bytes = static_cast<const u8*>(acpi::AcpiMapTable(phys, len));
    return bytes != nullptr && vbl::BacklightAmlMentionsWin8Osi(bytes, len);
}

// prefer_native_over_acpi_video() input: Win8+ _OSI strings in the firmware
// (see BacklightAmlMentionsWin8Osi for why this is an approximation).
bool FirmwareIsWin8()
{
    if (AmlBlobMentionsWin8(acpi::DsdtAddress(), acpi::DsdtLength()))
        return true;
    const u64 n = acpi::SsdtCount();
    for (u64 i = 0u; i < n; ++i)
    {
        if (AmlBlobMentionsWin8(acpi::SsdtAddress(i), acpi::SsdtLength(i)))
            return true;
    }
    return false;
}

bool ChassisHasInternalPanel()
{
    if (arch::SmbiosIsLaptopChassis())
        return true;
    const arch::SmbiosSummary& s = arch::SmbiosGet();
    return s.present && s.chassis_type == arch::kChassisAllInOne;
}

// Linux `acpi_backlight=` equivalent, read once from the boot cmdline.
void LoadCmdlineOverrideOnce()
{
    if (g_rt.override_from_cmdline_done)
        return;
    g_rt.override_from_cmdline_done = true;
    char value[16]{};
    if (!core::CmdlineValue(core::FindBootCmdline(0), "acpi_backlight", value, sizeof(value)))
        return;
    vbl::BacklightSelection sel = vbl::BacklightSelection::Auto;
    if (vbl::BacklightParseSelection(value, &sel))
        g_rt.override_sel = sel;
    else
        arch::SerialWrite("[backlight] ignoring unknown acpi_backlight= value\n");
}

// ---- probe -----------------------------------------------------------------

void ResetProvidersUnlocked()
{
    vbl::AcpiVideoBacklightReset();
    vbl::IntelBacklightReset();
    vbl::AppleGmuxBacklightReset();
    g_rt.registry.Reset();
    g_rt.controller.Reset();
    g_rt.active_id = vbl::kBacklightInvalidId;
    g_rt.selection = vbl::BacklightSelection::None;
    g_rt.inputs = vbl::BacklightPolicyInputs{};
    g_rt.hw_change_seen = false;
}

void ProbeBacklightUnlocked()
{
    LoadCmdlineOverrideOnce();
    ResetProvidersUnlocked();
    g_rt.win8 = FirmwareIsWin8();

    vbl::BacklightDeviceDesc gmux{};
    vbl::AppleGmuxProbeInfo ginfo{};
    const bool have_gmux = vbl::AppleGmuxBacklightProbe(&gmux, &ginfo);

    vbl::AcpiVideoProbeInfo ainfo{};
    if (vbl::AcpiVideoBacklightDetect(&ainfo))
        ainfo.dos_set = vbl::AcpiVideoTakeOwnership(g_rt.win8);

    vbl::BacklightDeviceDesc pwm{};
    vbl::BacklightDeviceDesc aux{};
    vbl::IntelBacklightProbeInfo iinfo{};
    (void)vbl::IntelBacklightProbe(&pwm, &aux, &iinfo);
    const vbl::BacklightProvider native =
        vbl::IntelPickNativeProvider(iinfo.pwm_ready, iinfo.edp_aux_ready, iinfo.edp_rev_ge_15);

    g_rt.inputs.override_sel = g_rt.override_sel;
    g_rt.inputs.apple_gmux_present = have_gmux;
    g_rt.inputs.acpi_video_backlight = ainfo.backlight_cap && ainfo.table_ok;
    g_rt.inputs.native_probed = native != vbl::BacklightProvider::None;
    g_rt.inputs.internal_panel = ChassisHasInternalPanel() || iinfo.edp_dpcd_seen;
    g_rt.inputs.prefer_native = g_rt.win8;
    g_rt.selection = vbl::BacklightSelectType(g_rt.inputs);

    // The probes above have no brightness side effects, so every candidate
    // is registered (visible in `brightness devices`). ACPI video is only
    // initialised when selected: acpi_video_init_brightness() changes the
    // level while testing _BQC.
    const u32 gmux_id = have_gmux ? g_rt.registry.Register(gmux) : vbl::kBacklightInvalidId;
    const u32 pwm_id = iinfo.pwm_ready ? g_rt.registry.Register(pwm) : vbl::kBacklightInvalidId;
    const u32 aux_id = iinfo.edp_aux_ready ? g_rt.registry.Register(aux) : vbl::kBacklightInvalidId;

    u32 active = vbl::kBacklightInvalidId;
    switch (g_rt.selection)
    {
    case vbl::BacklightSelection::AppleGmux:
        active = gmux_id;
        break;
    case vbl::BacklightSelection::Native:
        active = (native == vbl::BacklightProvider::EdpDpcdAux) ? aux_id : pwm_id;
        if (active == vbl::kBacklightInvalidId)
            active = (pwm_id != vbl::kBacklightInvalidId) ? pwm_id : aux_id;
        break;
    case vbl::BacklightSelection::AcpiVideo:
        if (ainfo.table_ok)
        {
            vbl::BacklightDeviceDesc video{};
            if (vbl::AcpiVideoBacklightInit(&video, &ainfo))
                active = g_rt.registry.Register(video);
        }
        break;
    case vbl::BacklightSelection::Auto:
    case vbl::BacklightSelection::None:
        break;
    }
    g_rt.active_id = active;

    const vbl::BacklightDeviceRecord* rec = ActiveRecord();
    const BacklightStatus status =
        (rec != nullptr) ? BacklightStatusForProvider(rec->desc.provider) : BacklightStatus::Unavailable;
    (void)g_rt.controller.Probe(kActiveOps, status);
    g_rt.hw_change_seen = false;
}

// Apply a pending session-restore level (floor kBacklightRestoreFloorPct).
// Returns true when a level was written.
bool ApplyRestoreUnlocked(u8* out_applied)
{
    if (!g_rt.restore_pending || !BacklightIsAvailable(g_rt.controller.status))
        return false;
    g_rt.restore_pending = false;
    const u8 fallback = g_rt.controller.level_valid ? g_rt.controller.level_pct : kBacklightMaxPercent;
    const u8 want = vbl::BacklightRestorePercent(true, g_rt.restore_pct, fallback);
    return g_rt.controller.SetPercent(static_cast<i32>(want), out_applied) == BacklightOpResult::Ok;
}

void PublishSnapshot(const BacklightSnapshot& snap, bool initialized)
{
    sync::SpinLockGuard guard(g_backlight_lock);
    g_cached_snapshot = snap;
    g_initialized = initialized;
}

void PublishPersist(u8 pct)
{
    sync::SpinLockGuard guard(g_backlight_lock);
    g_persist_pct = pct;
    g_persist_valid = true;
}

bool ReadPersist(u8* out_pct)
{
    sync::SpinLockGuard guard(g_backlight_lock);
    if (!g_persist_valid)
        return false;
    *out_pct = g_persist_pct;
    return true;
}

bool FastCheckUnavailable()
{
    sync::SpinLockGuard guard(g_backlight_lock);
    return g_initialized && (g_cached_snapshot.status == BacklightStatus::Unavailable);
}

// Call every listener with no lock held (copy the table under the spinlock).
void FireListeners(u8 pct, vbl::BacklightUpdateReason reason)
{
    ListenerSlot copy[kBacklightMaxChangeListeners]{};
    {
        sync::SpinLockGuard guard(g_backlight_lock);
        for (u32 i = 0u; i < kBacklightMaxChangeListeners; ++i)
            copy[i] = g_listeners[i];
    }
    for (u32 i = 0u; i < kBacklightMaxChangeListeners; ++i)
    {
        if (copy[i].fn != nullptr)
            copy[i].fn(pct, reason, copy[i].ctx);
    }
}

void LogProbeResult(const BacklightSnapshot& snap, vbl::BacklightSelection sel, const vbl::BacklightPolicyInputs& in)
{
    arch::SerialWrite("[backlight] policy=");
    arch::SerialWrite(vbl::BacklightSelectionName(sel));
    arch::SerialWrite(in.override_sel != vbl::BacklightSelection::Auto ? " (override)" : "");
    arch::SerialWrite(" gmux=");
    arch::SerialWrite(in.apple_gmux_present ? "1" : "0");
    arch::SerialWrite(" acpi_video=");
    arch::SerialWrite(in.acpi_video_backlight ? "1" : "0");
    arch::SerialWrite(" native=");
    arch::SerialWrite(in.native_probed ? "1" : "0");
    arch::SerialWrite(" internal_panel=");
    arch::SerialWrite(in.internal_panel ? "1" : "0");
    arch::SerialWrite(" win8=");
    arch::SerialWrite(in.prefer_native ? "1\n" : "0\n");
    if (!BacklightIsAvailable(snap.status))
    {
        arch::SerialWrite("[backlight] source=unavailable (no usable backlight device)\n");
        KLOG_INFO("drivers/backlight", "no usable backlight device on this platform");
        return;
    }
    arch::SerialWrite("[backlight] source=");
    arch::SerialWrite(BacklightStatusName(snap.status));
    arch::SerialWrite(" levels=");
    arch::SerialWriteHex(snap.table.count);
    if (snap.level_valid)
    {
        arch::SerialWrite(" current=");
        arch::SerialWriteHex(snap.level_pct);
    }
    else
    {
        arch::SerialWrite(" current=unknown");
    }
    arch::SerialWrite("\n");
    KLOG_INFO_V("drivers/backlight", "backlight ready; level count", snap.table.count);
}

// Run a controller operation under the I/O mutex, publish the snapshot, then
// (with no lock held) persist the result and notify listeners.
template <typename Op> BacklightOpResult RunControllerOp(Op op, vbl::BacklightUpdateReason reason, u8* out_applied)
{
    if (FastCheckUnavailable())
    {
        if (out_applied != nullptr)
            *out_applied = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }
    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 applied = kBacklightLevelUnknown;
    bool hw_change = false;
    {
        BacklightIoGuard io_guard;
        if (!g_rt.controller.probed)
            ProbeBacklightUnlocked();
        res = op(&applied);
        hw_change = g_rt.hw_change_seen;
        g_rt.hw_change_seen = false;
        PublishSnapshot(g_rt.controller.Snapshot(), true);
    }
    if (out_applied != nullptr)
        *out_applied = applied;
    if (res == BacklightOpResult::Ok)
    {
        PublishPersist(applied);
        FireListeners(applied, reason);
    }
    else if (hw_change)
    {
        const BacklightSnapshot snap = BacklightSnapshotRead();
        if (snap.level_valid)
            FireListeners(snap.level_pct, vbl::BacklightUpdateReason::Firmware);
    }
    return res;
}

} // namespace

void BacklightInit()
{
    BacklightSnapshot snap{};
    vbl::BacklightSelection sel = vbl::BacklightSelection::None;
    vbl::BacklightPolicyInputs inputs{};
    bool did_probe = false;
    bool restored = false;
    u8 restored_pct = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        bool already_init = false;
        {
            sync::SpinLockGuard guard(g_backlight_lock);
            already_init = g_initialized;
        }
        if (!already_init)
        {
            ProbeBacklightUnlocked();
            restored = ApplyRestoreUnlocked(&restored_pct);
            snap = g_rt.controller.Snapshot();
            sel = g_rt.selection;
            inputs = g_rt.inputs;
            PublishSnapshot(snap, true);
            did_probe = true;
        }
    }

    if (!did_probe)
        return;
    LogProbeResult(snap, sel, inputs);
    if (restored)
    {
        PublishPersist(restored_pct);
        KLOG_INFO_V("drivers/backlight", "restored saved level_pct", restored_pct);
        FireListeners(restored_pct, vbl::BacklightUpdateReason::Restore);
    }
}

void BacklightTeardown()
{
    {
        BacklightIoGuard io_guard;
        // Keep the operator override, the pending restore level and the
        // persisted mirror across a fault-domain restart; drop every
        // hardware binding.
        ResetProvidersUnlocked();
        PublishSnapshot(g_rt.controller.Snapshot(), false);
    }
    KLOG_INFO("drivers/backlight", "backlight fault domain torn down");
}

BacklightSnapshot BacklightSnapshotRead()
{
    sync::SpinLockGuard guard(g_backlight_lock);
    return g_cached_snapshot;
}

BacklightOpResult BacklightRefresh(u8* out_pct)
{
    if (FastCheckUnavailable())
    {
        if (out_pct != nullptr)
            *out_pct = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }
    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 pct = kBacklightLevelUnknown;
    bool hw_change = false;
    {
        BacklightIoGuard io_guard;
        if (!g_rt.controller.probed)
            ProbeBacklightUnlocked();
        res = g_rt.controller.Refresh(&pct);
        hw_change = g_rt.hw_change_seen;
        g_rt.hw_change_seen = false;
        PublishSnapshot(g_rt.controller.Snapshot(), true);
    }
    if (out_pct != nullptr)
        *out_pct = pct;
    if (hw_change && res == BacklightOpResult::Ok)
        FireListeners(pct, vbl::BacklightUpdateReason::Firmware);
    return res;
}

BacklightOpResult BacklightGetPercent(u8* out_pct)
{
    if (FastCheckUnavailable())
    {
        if (out_pct != nullptr)
            *out_pct = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }
    const BacklightSnapshot snap = BacklightSnapshotRead();
    if (BacklightIsAvailable(snap.status) && snap.level_valid)
    {
        if (out_pct != nullptr)
            *out_pct = snap.level_pct;
        return BacklightOpResult::Ok;
    }
    return BacklightRefresh(out_pct);
}

BacklightOpResult BacklightSetPercent(i32 requested_pct, u8* out_applied)
{
    const BacklightOpResult res =
        RunControllerOp([requested_pct](u8* applied) { return g_rt.controller.SetPercent(requested_pct, applied); },
                        vbl::BacklightUpdateReason::Software, out_applied);
    if (res == BacklightOpResult::Ok && out_applied != nullptr)
        KLOG_INFO_V("drivers/backlight", "backlight set level_pct", *out_applied);
    else if (res == BacklightOpResult::HardwareError)
        KLOG_WARN_V("drivers/backlight", "backlight set failed; requested_pct", BacklightClampPercent(requested_pct));
    return res;
}

BacklightOpResult BacklightStepUp(u8* out_applied)
{
    const BacklightOpResult res = RunControllerOp([](u8* applied) { return g_rt.controller.StepUp(applied); },
                                                  vbl::BacklightUpdateReason::Hotkey, out_applied);
    if (res == BacklightOpResult::HardwareError)
        KLOG_WARN("drivers/backlight", "backlight step up failed");
    return res;
}

BacklightOpResult BacklightStepDown(u8* out_applied)
{
    const BacklightOpResult res = RunControllerOp([](u8* applied) { return g_rt.controller.StepDown(applied); },
                                                  vbl::BacklightUpdateReason::Hotkey, out_applied);
    if (res == BacklightOpResult::HardwareError)
        KLOG_WARN("drivers/backlight", "backlight step down failed");
    return res;
}

bool BacklightAcpiNotify(const char* device_path, u32 notify_value)
{
    if (!vbl::AcpiVideoIsBrightnessNotify(notify_value))
        return false;
    {
        // AcpiVideoNotifyMatches reads provider state owned by the I/O mutex.
        BacklightIoGuard io_guard;
        if (!vbl::AcpiVideoNotifyMatches(device_path))
            return false;
    }
    if (notify_value == vbl::kAcpiVideoNotifyDisplayOff)
        return true; // Linux acpi_video_switch_brightness(): display off is a no-op

    const auto op = [notify_value](u8* applied) -> BacklightOpResult
    {
        const vbl::BacklightDeviceRecord* r = ActiveRecord();
        if (r == nullptr)
            return BacklightOpResult::Unavailable;
        if (r->desc.provider == vbl::BacklightProvider::AcpiVideo)
        {
            // acpi_video_switch_brightness() on the firmware's own table.
            u32 cur = 0u;
            if (r->desc.ops.get == nullptr || !r->desc.ops.get(r->desc.ops.ctx, &cur))
                cur = r->last_valid ? r->last_raw : r->desc.max_brightness;
            u32 target = 0u;
            if (!vbl::AcpiVideoNotifyTargetIndex(notify_value, cur, &target))
                return BacklightOpResult::Unavailable;
            return g_rt.controller.SetPercent(static_cast<i32>(vbl::BacklightRawToPercent(r->desc, target)), applied);
        }
        // Native / platform device active: translate the ACPI hotkey into a
        // percent step (Linux reports KEY_BRIGHTNESS* to the desktop, which
        // then adjusts the active backlight).
        switch (notify_value)
        {
        case vbl::kAcpiVideoNotifyIncBrightness:
            return g_rt.controller.StepUp(applied);
        case vbl::kAcpiVideoNotifyDecBrightness:
            return g_rt.controller.StepDown(applied);
        case vbl::kAcpiVideoNotifyZeroBrightness:
            return g_rt.controller.SetPercent(0, applied);
        case vbl::kAcpiVideoNotifyCycleBrightness:
        {
            const bool at_top = g_rt.controller.level_valid && g_rt.controller.level_pct >= kBacklightMaxPercent;
            return at_top ? g_rt.controller.SetPercent(0, applied) : g_rt.controller.StepUp(applied);
        }
        default:
            return BacklightOpResult::Unavailable;
        }
    };
    (void)RunControllerOp(op, vbl::BacklightUpdateReason::Hotkey, nullptr);
    return true;
}

bool BacklightAddChangeListener(BacklightChangeFn fn, void* ctx)
{
    if (fn == nullptr)
        return false;
    sync::SpinLockGuard guard(g_backlight_lock);
    for (u32 i = 0u; i < kBacklightMaxChangeListeners; ++i)
    {
        if (g_listeners[i].fn == fn && g_listeners[i].ctx == ctx)
            return true;
    }
    for (u32 i = 0u; i < kBacklightMaxChangeListeners; ++i)
    {
        if (g_listeners[i].fn == nullptr)
        {
            g_listeners[i] = ListenerSlot{fn, ctx};
            return true;
        }
    }
    return false;
}

void BacklightRemoveChangeListener(BacklightChangeFn fn, void* ctx)
{
    sync::SpinLockGuard guard(g_backlight_lock);
    for (u32 i = 0u; i < kBacklightMaxChangeListeners; ++i)
    {
        if (g_listeners[i].fn == fn && g_listeners[i].ctx == ctx)
            g_listeners[i] = ListenerSlot{};
    }
}

void BacklightPersistLoad(u8 saved_pct)
{
    bool restored = false;
    u8 applied = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        bool initialized = false;
        {
            sync::SpinLockGuard guard(g_backlight_lock);
            initialized = g_initialized;
        }
        g_rt.restore_pending = true;
        g_rt.restore_pct = (saved_pct > kBacklightMaxPercent) ? kBacklightMaxPercent : saved_pct;
        if (initialized && g_rt.controller.probed)
        {
            restored = ApplyRestoreUnlocked(&applied);
            PublishSnapshot(g_rt.controller.Snapshot(), true);
        }
    }
    if (restored)
    {
        PublishPersist(applied);
        FireListeners(applied, vbl::BacklightUpdateReason::Restore);
    }
}

bool BacklightPersistGet(u8* out_pct)
{
    if (out_pct == nullptr)
        return false;
    return ReadPersist(out_pct);
}

u32 BacklightDeviceCount()
{
    BacklightIoGuard io_guard;
    return g_rt.registry.Count();
}

bool BacklightDeviceAt(u32 nth, BacklightDeviceInfo* out)
{
    if (out == nullptr)
        return false;
    BacklightIoGuard io_guard;
    const vbl::BacklightDeviceRecord* r = g_rt.registry.Nth(nth);
    if (r == nullptr)
        return false;
    out->name = r->desc.name;
    out->type = r->desc.type;
    out->provider = r->desc.provider;
    out->max_brightness = r->desc.max_brightness;
    out->last_raw = r->last_raw;
    out->last_valid = r->last_valid;
    out->hw_changes = r->hw_changes;
    out->active = (r->id == g_rt.active_id);
    return true;
}

BacklightAcpiRawSetResult BacklightAcpiRawSet(u32 raw, bool force)
{
    constexpr u32 kMaxRawLevels = 64u;
    u32 levels[kMaxRawLevels] = {};
    u32 count = 0u;
    BacklightIoGuard io_guard;
    if (!acpi::AcpiBacklightLevels(levels, kMaxRawLevels, &count))
        count = 0u;
    const BacklightAcpiRawSetResult chk = BacklightAcpiRawSetCheck(levels, count, raw, force);
    if (chk != BacklightAcpiRawSetResult::Ok)
        return chk;
    return acpi::AcpiBacklightSet(raw) ? BacklightAcpiRawSetResult::Ok : BacklightAcpiRawSetResult::AmlFailed;
}

void BacklightAcpiRawRead(BacklightAcpiRawView* out)
{
    if (out == nullptr)
        return;
    *out = BacklightAcpiRawView{};
    BacklightIoGuard io_guard;
    out->have_levels = acpi::AcpiBacklightLevels(out->levels, BacklightAcpiRawView::kMaxLevels, &out->count);
    if (!out->have_levels)
        out->count = 0u;
    out->have_current = acpi::AcpiBacklightGet(&out->current);
}

BacklightPolicyInfo BacklightPolicyRead()
{
    BacklightIoGuard io_guard;
    BacklightPolicyInfo info{};
    info.selection = g_rt.selection;
    info.inputs = g_rt.inputs;
    info.override_sel = g_rt.override_sel;
    return info;
}

BacklightOpResult BacklightSetPolicyOverride(vbl::BacklightSelection sel)
{
    BacklightSnapshot snap{};
    vbl::BacklightSelection chosen = vbl::BacklightSelection::None;
    vbl::BacklightPolicyInputs inputs{};
    bool restored = false;
    u8 restored_pct = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        LoadCmdlineOverrideOnce();
        g_rt.override_sel = sel;
        // Re-select from scratch and carry the user's last level over to the
        // newly selected device.
        u8 last = 0u;
        if (ReadPersist(&last))
        {
            g_rt.restore_pending = true;
            g_rt.restore_pct = last;
        }
        ProbeBacklightUnlocked();
        restored = ApplyRestoreUnlocked(&restored_pct);
        snap = g_rt.controller.Snapshot();
        chosen = g_rt.selection;
        inputs = g_rt.inputs;
        PublishSnapshot(snap, true);
    }
    LogProbeResult(snap, chosen, inputs);
    if (restored)
    {
        PublishPersist(restored_pct);
        FireListeners(restored_pct, vbl::BacklightUpdateReason::Restore);
    }
    return BacklightIsAvailable(snap.status) ? BacklightOpResult::Ok : BacklightOpResult::Unavailable;
}

namespace
{

::duetos::core::Result<void> InitBacklightModule()
{
    BacklightInit();
    (void)::duetos::security::RegisterDriverDomain(
        "drivers/power.backlight",
        []() -> ::duetos::core::Result<void>
        {
            BacklightInit();
            return {};
        },
        []() -> ::duetos::core::Result<void>
        {
            BacklightTeardown();
            return {};
        });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/power.backlight", InitBacklightModule)

} // namespace duetos::drivers::power
