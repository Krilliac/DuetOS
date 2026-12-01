/*
 * DuetOS — ACPI display backlight controller runtime wrapper.
 *
 * Wires the freestanding `BacklightController` policy in `backlight.h` to the
 * AML evaluators (`AcpiBacklightLevels`, `AcpiBacklightGet`, `AcpiBacklightSet`)
 * in `kernel/acpi/acpi_power.h`.
 *
 * Concurrency & lock discipline:
 *   - `g_backlight_io_mutex` (`sched::Mutex`) serializes ACPI AML calls and
 *     mutations to `g_controller`.
 *   - `g_backlight_lock` (`sync::SpinLock`) guards ONLY `g_initialized` and the
 *     small `g_cached_snapshot` copy. It is NEVER held across AML calls or log
 *     output (`check-spinlock-log-order.py` clean).
 *   - `BacklightSnapshotRead()` takes only `g_backlight_lock`, so UI repaint
 *     paths under `CompositorLock()` never block or evaluate AML.
 */

#include "drivers/power/backlight.h"

#include "acpi/acpi_power.h"
#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "sync/lockdep.h"
#include "sync/spinlock.h"

namespace duetos::drivers::power
{

namespace
{

sync::SpinLock g_backlight_lock{};
constinit sched::Mutex g_backlight_io_mutex = {
    .owner = nullptr, .waiters = {}, .class_id = duetos::sync::kLockClassUnclassified};

constinit bool g_initialized = false;
constinit BacklightController g_controller{};
constinit BacklightSnapshot g_cached_snapshot = {BacklightStatus::Unavailable, kBacklightLevelUnknown, false,
                                                 BacklightLevelTable{{}, 0u}};

class BacklightIoGuard
{
  public:
    BacklightIoGuard()
    {
        sched::Task* me = sched::CurrentTask();
        if (me == nullptr || g_backlight_io_mutex.owner == me)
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

bool AcpiReadLevelsThunk(void* /*ctx*/, u32* levels, u32 cap, u32* count)
{
    return acpi::AcpiBacklightLevels(levels, cap, count);
}

bool AcpiGetLevelThunk(void* /*ctx*/, u32* level)
{
    return acpi::AcpiBacklightGet(level);
}

bool AcpiSetLevelThunk(void* /*ctx*/, u32 level)
{
    return acpi::AcpiBacklightSet(level);
}

constexpr BacklightOps kAcpiBacklightOps = {
    AcpiReadLevelsThunk,
    AcpiGetLevelThunk,
    AcpiSetLevelThunk,
    nullptr,
};

void PublishSnapshot(const BacklightSnapshot& snap, bool initialized)
{
    sync::SpinLockGuard guard(g_backlight_lock);
    g_cached_snapshot = snap;
    g_initialized = initialized;
}

bool FastCheckUnavailable()
{
    sync::SpinLockGuard guard(g_backlight_lock);
    return g_initialized && (g_cached_snapshot.status == BacklightStatus::Unavailable);
}

} // namespace

void BacklightInit()
{
    BacklightSnapshot snap{};
    bool did_probe = false;
    {
        BacklightIoGuard io_guard;
        bool already_init = false;
        {
            sync::SpinLockGuard guard(g_backlight_lock);
            already_init = g_initialized;
        }
        if (!already_init)
        {
            (void)g_controller.Probe(kAcpiBacklightOps);
            snap = g_controller.Snapshot();
            PublishSnapshot(snap, true);
            did_probe = true;
        }
    }

    if (!did_probe)
        return;

    if (snap.status == BacklightStatus::AvailableAcpi)
    {
        arch::SerialWrite("[backlight] source=acpi-bcl levels=");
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
        KLOG_INFO_V("drivers/backlight", "ACPI _BCL backlight ready; level count", snap.table.count);
    }
    else
    {
        arch::SerialWrite("[backlight] source=unavailable (no ACPI _BCL)\n");
        KLOG_INFO("drivers/backlight", "no ACPI _BCL backlight device on this platform");
    }
}

void BacklightTeardown()
{
    {
        BacklightIoGuard io_guard;
        g_controller.Reset();
        PublishSnapshot(g_controller.Snapshot(), false);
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

    BacklightIoGuard io_guard;
    if (!g_controller.probed)
    {
        (void)g_controller.Probe(kAcpiBacklightOps);
    }
    const BacklightOpResult res = g_controller.Refresh(out_pct);
    PublishSnapshot(g_controller.Snapshot(), true);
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
    if (snap.status == BacklightStatus::AvailableAcpi && snap.level_valid)
    {
        if (out_pct != nullptr)
            *out_pct = snap.level_pct;
        return BacklightOpResult::Ok;
    }
    return BacklightRefresh(out_pct);
}

BacklightOpResult BacklightSetPercent(i32 requested_pct, u8* out_applied)
{
    if (FastCheckUnavailable())
    {
        if (out_applied != nullptr)
            *out_applied = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }

    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 applied = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        if (!g_controller.probed)
        {
            (void)g_controller.Probe(kAcpiBacklightOps);
        }
        res = g_controller.SetPercent(requested_pct, &applied);
        PublishSnapshot(g_controller.Snapshot(), true);
    }

    if (out_applied != nullptr)
        *out_applied = applied;
    if (res == BacklightOpResult::Ok)
    {
        KLOG_INFO_V("drivers/backlight", "ACPI _BCM set level_pct", applied);
    }
    else if (res == BacklightOpResult::HardwareError)
    {
        KLOG_WARN_V("drivers/backlight", "ACPI _BCM set failed; requested_pct", BacklightClampPercent(requested_pct));
    }
    return res;
}

BacklightOpResult BacklightStepUp(u8* out_applied)
{
    if (FastCheckUnavailable())
    {
        if (out_applied != nullptr)
            *out_applied = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }

    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 applied = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        if (!g_controller.probed)
        {
            (void)g_controller.Probe(kAcpiBacklightOps);
        }
        res = g_controller.StepUp(&applied);
        PublishSnapshot(g_controller.Snapshot(), true);
    }

    if (out_applied != nullptr)
        *out_applied = applied;
    if (res == BacklightOpResult::Ok)
    {
        KLOG_INFO_V("drivers/backlight", "ACPI _BCM step up -> level_pct", applied);
    }
    else if (res == BacklightOpResult::HardwareError)
    {
        KLOG_WARN("drivers/backlight", "ACPI _BCM step up failed");
    }
    return res;
}

BacklightOpResult BacklightStepDown(u8* out_applied)
{
    if (FastCheckUnavailable())
    {
        if (out_applied != nullptr)
            *out_applied = kBacklightLevelUnknown;
        return BacklightOpResult::Unavailable;
    }

    BacklightOpResult res = BacklightOpResult::Unavailable;
    u8 applied = kBacklightLevelUnknown;
    {
        BacklightIoGuard io_guard;
        if (!g_controller.probed)
        {
            (void)g_controller.Probe(kAcpiBacklightOps);
        }
        res = g_controller.StepDown(&applied);
        PublishSnapshot(g_controller.Snapshot(), true);
    }

    if (out_applied != nullptr)
        *out_applied = applied;
    if (res == BacklightOpResult::Ok)
    {
        KLOG_INFO_V("drivers/backlight", "ACPI _BCM step down -> level_pct", applied);
    }
    else if (res == BacklightOpResult::HardwareError)
    {
        KLOG_WARN("drivers/backlight", "ACPI _BCM step down failed");
    }
    return res;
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
