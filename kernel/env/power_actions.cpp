#include "env/power_actions.h"

#include "acpi/acpi_notify.h"
#include "acpi/acpi_power.h"
#include "arch/x86_64/serial.h"
#include "diag/boot_observe.h"
#include "drivers/gpu/dpms.h"
#include "drivers/power/power.h"
#include "drivers/power/power_events.h"
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "power/reboot.h"
#include "power/suspend.h"
#include "security/auth.h"
#include "security/login.h"
#include "time/timekeeper.h"
#include "util/types.h"

namespace duetos::env
{

namespace
{

using drivers::power::PowerActions;
using drivers::power::PowerEventKind;

// Kinds with an event waiting, one bit per PowerEventKind. Atomic: EC queries
// are also drained by the suspend path, on another task.
constinit u32 g_pending_kinds = 0;

// env-monitor only.
constinit drivers::power::PowerEventGate g_gate{};
constinit drivers::power::PowerActionState g_state{};
constinit u64 g_last_sample_ns = 0;
constinit u64 g_display_off_ticks = 0; // InputLastActivityTicks() when the lid darkened the screen

// Written by the suspend path (another task), read by env-monitor.
constinit bool g_asleep = false;
constinit bool g_wake_unseen = false; // a sleep ended and env-monitor has not run since
// env-monitor only: its first pass after the last sleep. 0 = never slept.
constinit u64 g_resumed_ns = 0;

constexpr u64 kSampleMaxAgeNs = 2000000000ULL; // the monitor's poll period
constexpr u32 kPowerToastTicks = 10;           // seconds

void Post(PowerEventKind kind)
{
    (void)__atomic_fetch_or(&g_pending_kinds, 1u << static_cast<u32>(kind), __ATOMIC_RELAXED);
}

bool OnAcpiNotify(const char* path, u32 value, void*)
{
    const PowerEventKind kind = acpi::AcpiPowerClassifyDevice(path);
    if (!drivers::power::PowerEventIsRelevant(kind, value))
        return false;
    Post(kind);
    return true;
}

power::SuspendVerdict SleepBegins()
{
    __atomic_store_n(&g_asleep, true, __ATOMIC_RELEASE);
    return power::SuspendVerdict::Ready;
}

// Also runs when a sleep attempt is rolled back.
void SleepEnded()
{
    // A press latched before or during the sleep belongs to it. The press
    // that woke the machine may still be on its way: its Notify is queued
    // when env-monitor next evaluates the GPE method, and after S3 that can
    // be seconds from now. So the grace time starts at env-monitor's first
    // pass (NoteWakePass), not here.
    (void)__atomic_fetch_and(&g_pending_kinds, ~(1u << static_cast<u32>(PowerEventKind::PowerButton)),
                             __ATOMIC_ACQ_REL);
    __atomic_store_n(&g_wake_unseen, true, __ATOMIC_RELEASE);
    __atomic_store_n(&g_asleep, false, __ATOMIC_RELEASE);
}

// env-monitor, at the start of every pass and before it judges a press.
void NoteWakePass(u64 now_ns)
{
    if (__atomic_exchange_n(&g_wake_unseen, false, __ATOMIC_ACQ_REL))
        g_resumed_ns = now_ns != 0 ? now_ns : 1;
}

void OnEcBattery(u8, void*)
{
    Post(PowerEventKind::Battery);
}

void OnEcAc(u8, void*)
{
    Post(PowerEventKind::AcAdapter);
}

void OnEcLid(u8, void*)
{
    Post(PowerEventKind::Lid);
}

void Toast(const char* text, drivers::video::NotifyKind kind)
{
    drivers::video::CompositorLock();
    drivers::video::NotifyShowKindFor(text, kind, kPowerToastTicks);
    drivers::video::CompositorUnlock();
}

void BatteryToast(drivers::power::BatteryNotice notice, u8 percent, drivers::video::NotifyKind kind)
{
    char text[drivers::video::kNotifyMaxText + 1];
    drivers::power::BatteryNoticeText(notice, percent, text, sizeof(text));
    Toast(text, kind);
}

// An unlocked desktop is on screen, so a notification will be seen. No session
// check: a lab autologin=1 boot shows the desktop without one. The last boot
// phase starts after the login gate went up (or was skipped).
bool DesktopVisible()
{
    return diag::BootPhaseCurrent() == core::Phase::Userland && !core::LoginIsActive() &&
           drivers::video::GetDisplayMode() == drivers::video::DisplayMode::Desktop;
}

// True when the lock screen is up afterwards. False: nobody is signed in and
// no sign-in is showing (lab autologin=1), so there is nothing to lock.
bool LockForLid()
{
    // A sign-in holds this lock from the password check to the lowered gate.
    // Asked outside it, one that finishes in between would leave the desktop
    // open behind the closed lid.
    drivers::video::CompositorLock();
    if (core::AuthIsAuthenticated() && !core::LoginIsActive())
        core::LoginLock();
    const bool locked = core::LoginIsActive();
    drivers::video::CompositorUnlock();
    return locked;
}

void Act(const PowerActions& a, const drivers::power::PowerSnapshot& s)
{
    using drivers::gpu::DpmsSetState;
    using drivers::gpu::DpmsState;
    using drivers::power::BatteryNotice;
    using drivers::video::NotifyKind;

    if (a.charger_plugged)
    {
        KLOG_INFO("env/power", "charger connected");
        Toast("Charger connected", NotifyKind::Success);
    }
    if (a.charger_unplugged)
    {
        KLOG_INFO("env/power", "charger disconnected");
        BatteryToast(BatteryNotice::Unplugged, s.battery.percent, NotifyKind::Info);
    }
    // After the charger line: the toast has one slot and this one matters more.
    if (a.battery_low)
    {
        KLOG_WARN_V("env/power", "low battery shown to the user, percent", s.battery.percent);
        BatteryToast(BatteryNotice::Low, s.battery.percent, NotifyKind::Warning);
    }
    if (a.battery_critical)
    {
        KLOG_WARN_V("env/power", "critical battery shown to the user, percent", s.battery.percent);
        BatteryToast(BatteryNotice::Critical, s.battery.percent, NotifyKind::Error);
    }
    // Raw action lines, like the power button's: rare, and the smoke greps
    // them.
    if (a.lock_screen)
        arch::SerialWrite(LockForLid() ? "[env/power] lid closed -> locked\n"
                                       : "[env/power] lid closed -> not locked, nobody signed in\n");
    if (a.display_off)
    {
        const u64 ticks = core::InputLastActivityTicks();
        const bool off = DpmsSetState(DpmsState::Off);
        if (off)
        {
            g_display_off_ticks = ticks;
            g_state.display_off_by_lid = true;
        }
        arch::SerialWrite(off ? "[env/power] lid closed -> display off\n"
                              : "[env/power] lid closed -> display stays on (refused)\n");
    }
    if (a.display_on && DpmsSetState(DpmsState::On))
    {
        g_state.display_off_by_lid = false;
        arch::SerialWrite("[env/power] lid open or input -> display on\n");
    }
}

} // namespace

void PowerActionsInstall()
{
    acpi::AcpiPowerRouteCallbacks cb{};
    cb.on_battery = &OnEcBattery;
    cb.on_ac = &OnEcAc;
    cb.on_lid = &OnEcLid;
    if (acpi::AcpiPowerInstallEcRouting(&cb))
        arch::SerialWrite("[acpi/power] EC _Qxx power routing installed\n");
    else
        KLOG_WARN("acpi/power", "EC _Qxx power routing install failed (router handler table full)");
    if (!acpi::AcpiNotifyAddHandler(&OnAcpiNotify, nullptr))
        KLOG_WARN("acpi/power", "device Notify handler install failed (handler table full)");
    if (!power::PowerSuspendRegister("power-button", &SleepBegins, &SleepEnded))
        KLOG_WARN("acpi/power", "no suspend slot: a power button press that wakes the machine may shut it down");
}

void PowerButtonPressed(bool control_method)
{
    const u64 now = time::MonotonicNs();
    NoteWakePass(now);
    const bool asleep = __atomic_load_n(&g_asleep, __ATOMIC_ACQUIRE);
    if (!drivers::power::PowerButtonIsRequest(asleep, g_resumed_ns, now))
    {
        arch::SerialWrite("[env/sci] power button press belongs to a wake -> ignored\n");
        return;
    }
    // Raw structural sentinels (terminal, rare): the boot-log analyzer and the
    // power button smokes gate on them. The power-off flushes storage first
    // (power/shutdown.h) and then evaluates `\_S5` AML, legal on this task.
    // On QEMU that exits the guest; without a usable S5 the CPU is parked,
    // because storage is offline by then.
    arch::SerialWrite(control_method ? "[env/sci] control-method power button -> ACPI shutdown\n"
                                     : "[env/sci] power button -> ACPI shutdown\n");
    core::KernelHalt();
}

void PowerActionsRun(bool poll_due)
{
    const u32 pending = __atomic_exchange_n(&g_pending_kinds, 0u, __ATOMIC_RELAXED);
    const u64 now = time::MonotonicNs();
    NoteWakePass(now);
    bool sample = poll_due || now < g_last_sample_ns || now - g_last_sample_ns >= kSampleMaxAgeNs;
    for (u32 i = 1; i < drivers::power::kPowerEventKindCount; ++i)
    {
        if ((pending & (1u << i)) == 0)
            continue;
        const PowerEventKind kind = static_cast<PowerEventKind>(i);
        if (!drivers::power::PowerEventAccept(&g_gate, kind, now))
            continue;
        if (kind == PowerEventKind::PowerButton)
        {
            PowerButtonPressed(/*control_method=*/true);
            continue;
        }
        sample = true;
    }
    if (sample)
    {
        (void)drivers::power::PowerPolicyEvaluate();
        g_last_sample_ns = now;
    }

    const drivers::power::PowerSnapshot s = drivers::power::PowerSnapshotRead();
    const bool input_since_off = g_state.display_off_by_lid && core::InputLastActivityTicks() != g_display_off_ticks;
    const PowerActions a = drivers::power::PowerActionsStep(&g_state, s, DesktopVisible(), input_since_off);
    if (!(a == PowerActions{}))
        Act(a, s);
}

} // namespace duetos::env
