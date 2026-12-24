// See boot_tasks.h. Mechanical extraction of the kernel_main
// boot-task lambdas; bodies are byte-identical.

#include "core/boot_tasks.h"

#include "apps/about.h"
#include "apps/browser.h"
#include "apps/calculator.h"
#include "apps/calendar.h"
#include "apps/charmap.h"
#include "apps/clock.h"
#include "apps/dbg.h"
#include "apps/devicemgr.h"
#include "apps/files.h"
#include "apps/firewall.h"
#include "apps/gfxdemo.h"
#include "apps/help.h"
#include "apps/hexview.h"
#include "apps/imageview.h"
#include "apps/netstatus.h"
#include "apps/notes.h"
#include "apps/notify_center.h"
#include "apps/screenshot.h"
#include "apps/settings.h"
#include "apps/sysmon.h"
#include "apps/taskman.h"
#include "apps/terminal.h"
#include "apps/trash.h"
#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "core/ctrl_c.h"
#include "core/menu_dispatch.h"
#include "core/session_restore.h"
#include "diag/fix_journal_persist.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/pointer_abs.h"
#include "drivers/input/pointer_line_guard.h"
#include "drivers/input/press_series.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/iommu/iommu.h"
#include "drivers/net/net.h"
#include "drivers/power/backlight.h"
#include "drivers/usb/xhci.h"
#include "i18n/live_ui_hooks.h"
#include "drivers/video/aero_start_menu.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/alt_tab_hud_core.h"
#include "drivers/video/calendar.h"
#include "drivers/video/console.h"
#include "drivers/video/cursor.h"
#include "drivers/video/desktop_icons.h"
#include "drivers/video/dialog.h"
#include "drivers/video/dnd.h"
#include "drivers/video/drive_index.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/magnifier.h"
#include "drivers/video/menu.h"
#include "drivers/video/modal_input.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/notify.h"
#include "drivers/video/osk.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/quake_shell.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/render_stats.h"
#include "drivers/video/scrollbar.h"
#include "drivers/video/snap_zone_core.h"
#include "drivers/video/start_menu_apps.h"
#include "drivers/video/svg.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/theme.h"
#include "drivers/video/titlebar_buttons.h"
#include "drivers/video/top_strip.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/ttf.h"
#include "drivers/video/ttf_raster.h"
#include "drivers/video/ui_cadence.h"
#include "drivers/video/volume_flyout.h"
#include "drivers/video/wallpaper.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu_heads.h"
#include "drivers/video/widget.h"
#include "drivers/video/window_held_keys.h"
#include "log/klog.h"
#include "log/klog_persist.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "net/wireguard.h"
#include "power/suspend.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sched/sched_sample_ring.h"
#include "security/auth.h"
#include "security/broker.h"
#include "security/guard.h"
#include "security/login.h"
#include "security/secure_attention.h"
#include "shell/shell.h"
#include "shell/shell_interrupt.h"
#include "subsystems/audio/audio_backend.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "subsystems/win32/foreground_policy.h"
#include "subsystems/win32/keycode_vk.h"
#include "subsystems/win32/window_syscall.h"

namespace duetos::core
{

namespace
{

// Scheduler self-test shared state, worker-only. Moved with
// SchedDemoWorkerTask out of kernel_main; must outlive each
// spawn so it keeps static storage duration.
duetos::sched::Mutex s_demo_mutex{};
duetos::u64 s_shared_counter = 0;

// Forward decl — defined further down in a sibling anonymous
// namespace. KbdReaderTask above MouseReaderTask uses it to
// implement the Ctrl+Esc shortcut.
void StartMenuToggle();

duetos::u32 CcListAudioStreams(duetos::drivers::video::ControlCenterAudioStream* out, duetos::u32 max_streams)
{
    if (out == nullptr || max_streams == 0u)
    {
        return 0u;
    }
    duetos::subsystems::audio::AudioOwnerMixerEntry raw[4]{};
    const duetos::u32 cap = (max_streams < 4u) ? max_streams : 4u;
    const duetos::u32 got = duetos::subsystems::audio::AudioListOwnerMixers(raw, cap);
    for (duetos::u32 i = 0u; i < got; ++i)
    {
        out[i] = {};
        out[i].pid = raw[i].pid;
        out[i].volume = raw[i].volume_pct;
        out[i].muted = raw[i].muted;
        out[i].abi_kind = raw[i].abi_kind;
        for (duetos::u32 c = 0u; c + 1u < sizeof(out[i].name) && raw[i].name[c] != '\0'; ++c)
        {
            out[i].name[c] = raw[i].name[c];
        }
    }
    return got;
}

bool CcSetAudioStreamVol(duetos::u64 pid, duetos::u8 pct)
{
    return duetos::subsystems::audio::AudioSetOwnerVolume(pid, pct);
}

bool CcToggleAudioStreamMute(duetos::u64 pid)
{
    return duetos::subsystems::audio::AudioToggleOwnerMute(pid);
}

void EnsureControlCenterCallbacksWired()
{
    static constinit bool s_cc_wired = false;
    if (!__atomic_load_n(&s_cc_wired, __ATOMIC_ACQUIRE))
    {
        duetos::drivers::video::ControlCenterSetAudioCallbacks(&CcListAudioStreams, &CcSetAudioStreamVol,
                                                               &CcToggleAudioStreamMute);
        __atomic_store_n(&s_cc_wired, true, __ATOMIC_RELEASE);
    }
}

void SyncControlCenterTelemetryOutsideLock(bool* out_guard_on, bool* out_wg_on, bool* out_vtd_on)
{
    *out_guard_on = (duetos::security::GuardMode() != duetos::security::Mode::Off);
    // Live session state, not cumulative counters: the boot selftest leaves those nonzero.
    *out_wg_on = duetos::net::wireguard::AnyPeerActiveSession();
    *out_vtd_on = duetos::drivers::iommu::IommuTranslationActive();
}

void ApplyControlCenterStatusLocked(bool guard_on, bool wg_on, bool vtd_on)
{
    using namespace duetos::drivers::video;
    const bool bsp_on = (ShellStyleCurrent().tiling_mode == ShellTilingMode::AutoBsp);
    const bool aero_dark = (ThemeCurrentId() == ThemeId::DuetAero);
    ControlCenterSyncStatus(guard_on, wg_on, vtd_on, bsp_on, aero_dark);
}

void NotifyShowKindSafe(const char* text, duetos::drivers::video::NotifyKind kind)
{
    duetos::drivers::video::CompositorLock();
    duetos::drivers::video::NotifyShowKind(text, kind);
    duetos::drivers::video::CompositorUnlock();
}

// Every UI "Sleep" entry point (quick launcher, control center, Start
// menu). PowerSuspendSystem picks S3 or S0ix from the platform's ACPI
// tables, so an S0ix-only laptop sleeps instead of being refused. Task
// context, compositor lock NOT held (the suspend path quiesces drivers
// and may block). Shows the outcome as a notification.
void SleepFromUi()
{
    const auto res = duetos::power::PowerSuspendSystem();
    const char* outcome = res.used_s0ix ? duetos::power::S0ixOutcomeName(res.s0ix_outcome)
                                        : duetos::power::SuspendOutcomeName(res.s3_outcome);
    // Say in words why Sleep did nothing and name the driver that refused; the
    // log keeps the outcome's own name. NotifyShowKind copies the text, so a
    // stack buffer is enough.
    char text[96];
    duetos::u32 n = 0;
    auto append = [&](const char* s)
    {
        for (duetos::u32 i = 0; s != nullptr && s[i] != '\0' && n + 1 < sizeof(text); ++i)
            text[n++] = s[i];
    };
    const char* refuser = res.succeeded ? nullptr : duetos::power::PowerSuspendLastRefuser();
    if (res.succeeded)
    {
        append("Awake again.");
    }
    else if (refuser != nullptr)
    {
        // A veto (no support) and a busy device both end up here.
        append("This computer can't sleep right now. Refused by: ");
        append(refuser);
    }
    else
    {
        append("This computer can't sleep (");
        append(outcome);
        append(").");
    }
    text[n] = '\0';
    NotifyShowKindSafe(text, res.succeeded ? duetos::drivers::video::NotifyKind::Success
                                           : duetos::drivers::video::NotifyKind::Warning);
}

// Deferred dialog and drag-and-drop callbacks run outside the compositor
// lock, on whichever reader drains them. One that a drsh desktop client
// (Remote line) opened, fed or dropped must run on the Remote line, so the
// commit-point checks in the callback (admin, session owner) never see the
// local console: a reader dispatching a Local event binds Remote around the
// drain. A failed bind leaves it pending (the drivers refuse to drain it on
// the Local line); the next drain retries. Task context, no lock held.
bool DrainResolvedDialogOnItsLine()
{
    if (duetos::drivers::video::DialogPendingNeedsRemoteLine() &&
        duetos::core::DesktopInputChannel() == duetos::core::AuthChannel::Local)
    {
        duetos::core::DesktopInputLine remote_line(true);
        return remote_line.ok() && duetos::drivers::video::DialogDrainResolved();
    }
    return duetos::drivers::video::DialogDrainResolved();
}

bool DrainResolvedDropOnItsLine()
{
    if (duetos::drivers::video::DndPendingNeedsRemoteLine() &&
        duetos::core::DesktopInputChannel() == duetos::core::AuthChannel::Local)
    {
        duetos::core::DesktopInputLine remote_line(true);
        return remote_line.ok() && duetos::drivers::video::DndDrainResolved();
    }
    return duetos::drivers::video::DndDrainResolved();
}

} // namespace

void UiTickerTask(void*)
{
    duetos::i18n::UiArmHardwareAudioCues(true);
    auto desktop_bg = []() { return duetos::drivers::video::ThemeCurrent().desktop_bg; };
    duetos::u64 prev_cpu_total = 0;
    duetos::u64 prev_cpu_idle = 0;
    bool cpu_seeded = false;
    bool prev_tel_valid = false;
    duetos::u32 prev_cpu_pct = 0u;
    duetos::u32 prev_ram_used_mb = 0u;
    duetos::u64 prev_tasks_live = 0ULL;
    duetos::u64 prev_tasks_blocked = 0ULL;
    duetos::u8 prev_rtc_hour = 0xFFu;
    duetos::u8 prev_rtc_minute = 0xFFu;
    bool prev_vtd = false;
    bool prev_wg0 = false;
    bool prev_guard = false;
    // The 1 Hz housekeeping pass is split into sub-slices so Browser JS
    // timers (setTimeout / setInterval) fire at ~50 ms resolution when the
    // Browser window is visible. A hidden Browser is throttled to one tick
    // per pass (background-tab behaviour), not frozen: its timers and loads
    // go on, and the 250 ms slice only notices when the window comes back.
    // The pass itself runs at a deadline, so neither the work above nor a
    // late wake-up stretches the second.
    constexpr duetos::u64 kBrowserActiveSliceTicks = 5; // 50 ms
    constexpr duetos::u64 kBrowserIdleSliceTicks = 25;  // 250 ms
    constexpr duetos::u64 kOneSecondTicks = duetos::drivers::video::kUiTicksPerSecond;
    duetos::u64 pass_due = duetos::sched::SchedNowTicks() + kOneSecondTicks;
    for (;;)
    {
        bool pass_reached = false;
        while (!pass_reached)
        {
            const auto browser_win = duetos::apps::browser::BrowserWindow();
            const bool browser_exists = browser_win != duetos::drivers::video::kWindowInvalid;
            const bool browser_open = browser_exists && duetos::drivers::video::WindowIsVisible(browser_win);
            duetos::sched::SchedSleepTicks(
                duetos::drivers::video::UiSleepTicks(duetos::sched::SchedNowTicks(), pass_due,
                                                     browser_open ? kBrowserActiveSliceTicks : kBrowserIdleSliceTicks));
            pass_reached = duetos::sched::SchedNowTicks() >= pass_due;
            if (browser_open || (browser_exists && pass_reached))
            {
                duetos::drivers::video::CompositorLock();
                const duetos::u64 slice_ms = duetos::time::MonotonicNs() / 1000000ULL;
                const bool relaid = duetos::apps::browser::BrowserTick(slice_ms);
                if (relaid && browser_open && !duetos::core::LoginIsActive() &&
                    duetos::drivers::video::GetDisplayMode() != duetos::drivers::video::DisplayMode::Tty)
                {
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                duetos::drivers::video::CompositorUnlock();
            }
        }
        pass_due = duetos::drivers::video::UiNextDeadline(duetos::sched::SchedNowTicks(), pass_due, kOneSecondTicks);
        // Drain buffered log chunks to KERNEL.LOG once per
        // tick. Outside the compositor lock so a slow FAT32
        // append never stalls the desktop redraw.
        duetos::core::KlogPersistFlush();
        // Mirror the in-RAM fix journal to KERNEL.FIX on the
        // same cadence. Dirty-gated inside WriteRingSnapshot so
        // an idle system with no new records performs zero disk I/O.
        duetos::diag::FixJournalPersistPeriodicTick();
        // Autosave the theme + window-position session state.
        // Internally throttled — bytewise-equal payloads skip
        // the FAT32 write, so a stable session writes once
        // and then idles.
        duetos::core::SessionRestoreSave();
        // Re-walk the main drive's names for the start menu and Quick
        // Launcher search. Here, with no compositor lock held: the walk
        // reads the volume, and the overlays only copy the published table.
        duetos::drivers::video::DriveIndexRefresh();
        // Sweep idle xHCI host controllers / USB devices and wired NICs
        // for surprise-removal or link-state changes (1 Hz ticker hook).
        duetos::drivers::usb::xhci::XhciHealthPoll();
        duetos::drivers::net::NetHealthPoll();
        // Compute instantaneous 1-second CPU utilization delta first so the
        // global CPU sparkline ring and TopStrip telemetry share one honest
        // live reading (rather than a stale since-boot cumulative average).
        const auto sched_st = duetos::sched::SchedStatsRead();
        duetos::u32 cpu_pct = 0u;
        if (cpu_seeded && sched_st.total_ticks > prev_cpu_total)
        {
            const duetos::u64 td = sched_st.total_ticks - prev_cpu_total;
            const duetos::u64 id = (sched_st.idle_ticks > prev_cpu_idle) ? (sched_st.idle_ticks - prev_cpu_idle) : 0ULL;
            const duetos::u64 bd = (td > id) ? (td - id) : 0ULL;
            cpu_pct = static_cast<duetos::u32>((bd * 100ULL) / td);
            if (cpu_pct > 100u)
                cpu_pct = 100u;
        }
        prev_cpu_total = sched_st.total_ticks;
        prev_cpu_idle = sched_st.idle_ticks;
        cpu_seeded = true;
        duetos::sched::g_cpu_sample_ring.Push(static_cast<duetos::u8>(cpu_pct));
        // Push one sample into Sysmon's rolling ring. Cheap —
        // a heap stats read + a registry walk. No-op when the
        // app hasn't been initialised yet.
        duetos::apps::sysmon::SysmonTick();
        duetos::apps::dbg::DbgTick();
        (void)duetos::i18n::UiDrainNarrationsToCue(true);
        if (duetos::i18n::UiHasPendingAudioCue())
        {
            (void)duetos::i18n::UiFlushPendingAudioCues();
        }
        const auto mem_st = duetos::mm::SystemMemoryStatsRead();
        duetos::drivers::video::TopStripTelemetry strip_tel{};
        strip_tel.cpu_pct = cpu_pct;
        strip_tel.ram_total_mb = static_cast<duetos::u32>(mem_st.total_bytes >> 20);
        strip_tel.ram_used_mb = static_cast<duetos::u32>(mem_st.active_used_bytes >> 20);
        strip_tel.vtd_active = duetos::drivers::iommu::IommuTranslationActive();
        strip_tel.wg0_up = duetos::net::wireguard::AnyPeerActiveSession();
        strip_tel.guard_enforcing = (duetos::security::GuardMode() == duetos::security::Mode::Enforce);

        duetos::arch::RtcTime rtc_now{};
        duetos::arch::RtcRead(&rtc_now);
        const bool telemetry_changed =
            !prev_tel_valid || (strip_tel.cpu_pct != prev_cpu_pct) || (strip_tel.ram_used_mb != prev_ram_used_mb) ||
            (sched_st.tasks_live != prev_tasks_live) || (sched_st.tasks_blocked != prev_tasks_blocked) ||
            (rtc_now.hour != prev_rtc_hour) || (rtc_now.minute != prev_rtc_minute) ||
            (strip_tel.vtd_active != prev_vtd) || (strip_tel.wg0_up != prev_wg0) ||
            (strip_tel.guard_enforcing != prev_guard);
        prev_tel_valid = true;
        prev_cpu_pct = strip_tel.cpu_pct;
        prev_ram_used_mb = strip_tel.ram_used_mb;
        prev_tasks_live = sched_st.tasks_live;
        prev_tasks_blocked = sched_st.tasks_blocked;
        prev_rtc_hour = rtc_now.hour;
        prev_rtc_minute = rtc_now.minute;
        prev_vtd = strip_tel.vtd_active;
        prev_wg0 = strip_tel.wg0_up;
        prev_guard = strip_tel.guard_enforcing;

        duetos::drivers::video::CompositorLock();
        const duetos::u64 tick_ms = duetos::time::MonotonicNs() / 1000000ULL;
        const bool svga2_repaint = duetos::drivers::gpu::Svga2Poll();
        const bool heads_changed = duetos::drivers::gpu::VirtioGpuHeadsPoll(tick_ms) || svga2_repaint;
        duetos::drivers::video::TopStripUpdateTelemetry(strip_tel);
        duetos::drivers::video::RenderStatsOnUiTickerPass();
        // F-029: drive the Display panel's timed resolution changes
        // here — OUTSIDE the compose pass (DesktopCompose below) but
        // under the compositor lock, so the framebuffer rebind +
        // compose-shadow drop they perform can't race a live compose.
        // No-op unless a change is past its 10 s Keep deadline or the
        // saved resolution is still to be restored after boot. True
        // when the screen lost its picture (a switch, or a refused one
        // that put the old mode back), so whichever
        // branch below owns the screen must paint this tick.
        const bool display_mode_changed = duetos::apps::settings::SettingsDisplayRevertTick();
        // Window rectangles saved for the kept resolution go on screen once
        // that resolution is live (one atomic load when none are held).
        duetos::core::SessionRestoreApplyHeldWindows();
        const duetos::u32 pty_pumped = duetos::apps::terminal::TerminalPumpPtySessions();
        // While the login gate is up the full-screen login
        // panel owns the framebuffer. Repaint it from its
        // own canonical state so the 1 Hz compose doesn't
        // clobber the field bounds / title bar.
        if (duetos::core::LoginIsActive() && duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui)
        {
            if (telemetry_changed || heads_changed || display_mode_changed)
            {
                duetos::core::LoginRepaint();
            }
            duetos::drivers::video::CompositorUnlock();
            continue;
        }
        if (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty)
        {
            if (telemetry_changed || heads_changed || pty_pumped > 0u || display_mode_changed)
            {
                duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
            }
        }
        else
        {
            // Windows whose content follows the clock ask for their repaint
            // (WindowSetRepaintPeriod); the tray flyout shows a live uptime,
            // the network panel link and lease state.
            const bool repaint_due =
                duetos::drivers::video::WindowRepaintDue(duetos::sched::SchedNowTicks()) ||
                duetos::drivers::video::TrayFlyoutIsOpen() || duetos::drivers::video::NetPanelIsOpen() ||
                duetos::drivers::video::NotifyNeedsCompose() || duetos::i18n::UiNarrationCaptionNeedsCompose();
            if (telemetry_changed || heads_changed || pty_pumped > 0u || repaint_due || display_mode_changed)
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
        }
        duetos::drivers::video::CompositorUnlock();
    }
}

namespace
{

inline constexpr duetos::u32 kMenuCtxTaskbarTab = 0x54424152u; // 'TBAR'
inline constexpr duetos::u32 kMenuActionTabRestore = 73u;
inline constexpr duetos::u32 kMenuActionTabMinimize = 74u;
inline constexpr duetos::u32 kMenuActionTabMaximize = 75u;
inline constexpr duetos::u32 kMenuActionTabClose = 76u;
inline constexpr duetos::u32 kMenuActionCycleTheme = 77u;

duetos::drivers::video::AltTabAbi ResolveProcessAbiOutsideLock(duetos::u64 owner_pid)
{
    using duetos::drivers::video::AltTabAbi;
    if (owner_pid == 0)
    {
        return AltTabAbi::Native;
    }
    duetos::core::ScopedProcessRef proc(duetos::sched::SchedFindProcessByPidRetained(owner_pid));
    if (!proc)
    {
        return AltTabAbi::Native;
    }
    const bool is_pe = (proc->pe_image_base != 0);
    const bool is_linux = (proc->abi_flavor == duetos::core::kAbiLinux);
    return duetos::drivers::video::ClassifyWindowAbi(owner_pid, is_pe, is_linux);
}

void CopyAsciiBounded(char* dst, duetos::u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0)
    {
        return;
    }
    if (src == nullptr || src[0] == '\0')
    {
        src = "(window)";
    }
    duetos::u32 i = 0;
    while (src[i] != '\0' && i + 1u < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

// Close every flyout (OverlayIsFlyout) but `keep`. True when one was open.
// Caller MUST hold CompositorLock().
bool CloseFlyoutsExceptLocked(duetos::drivers::video::OverlaySurface keep)
{
    using namespace duetos::drivers::video;
    bool closed = false;
    if (keep != OverlaySurface::SnapGrid && DesktopSnapGridIsOpen())
    {
        DesktopSnapGridHide();
        closed = true;
    }
    if (keep != OverlaySurface::Calendar && CalendarIsOpen())
    {
        CalendarClose();
        closed = true;
    }
    if (keep != OverlaySurface::NetPanel && NetPanelCurrentMode() != NetPanelMode::Closed)
    {
        NetPanelClose();
        closed = true;
    }
    if (keep != OverlaySurface::VolumeFlyout && VolumeFlyoutIsOpen())
    {
        VolumeFlyoutClose();
        closed = true;
    }
    if (keep != OverlaySurface::TrayFlyout && TrayFlyoutIsOpen())
    {
        TrayFlyoutClose();
        closed = true;
    }
    if (keep != OverlaySurface::TrayFlyout && ControlCenterIsOpen())
    {
        ControlCenterClose();
        closed = true;
    }
    if (keep != OverlaySurface::QuakeShell && QuakeShellIsTargetOpen())
    {
        QuakeShellClose();
        closed = true;
    }
    return closed;
}

// Close every other shell overlay: each of them calls this before it opens,
// so there is one at a time. Caller MUST hold CompositorLock().
void CloseOverlaysForQuickLauncher()
{
    using namespace duetos::drivers::video;
    if (MenuIsOpen())
    {
        if (MenuContext() == duetos::subsystems::win32::kTrackPopupSentinelCtx)
        {
            duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
        }
        MenuClose();
    }
    if (AltTabHudIsOpen())
    {
        AltTabHudClose();
    }
    if (AeroStartMenuIsOpen())
    {
        AeroStartMenuClose();
    }
    if (DuetStartMenuIsOpen())
    {
        DuetStartMenuClose();
    }
    if (TopStripIsMenuOpen())
    {
        TopStripCloseMenu();
    }
    // The drop-down console is one of them. It is drawn over all of the above:
    // left open, it would keep the keys of the overlay that opens now.
    (void)CloseFlyoutsExceptLocked(OverlaySurface::Desktop);
}

void OpenAltTabHudFromKbd(bool reverse)
{
    using namespace duetos::drivers::video;
    struct PendingWindowSnapshot
    {
        WindowHandle handle;
        u32 public_hwnd;
        duetos::u64 owner_pid;
        bool minimized;
        char title[kAltTabTitleCap];
    };
    PendingWindowSnapshot snap[kAltTabMaxEntries]{};
    duetos::u32 snap_count = 0;

    CompositorLock();
    QuickLauncherClose();
    CloseOverlaysForQuickLauncher();
    AltTabHudPruneMinimized();

    bool seen[kMaxWindows]{};
    auto append_window = [&](WindowHandle w)
    {
        if (w == kWindowInvalid || w >= kMaxWindows || seen[w] || snap_count >= kAltTabMaxEntries)
        {
            return;
        }
        if (!WindowIsAlive(w) || WindowGetParent(w) != kWindowInvalid)
        {
            return;
        }
        const duetos::u32 pub = WindowPublicHandle(w);
        if (pub == 0)
        {
            return;
        }
        const bool animating_min = WindowAnimateActive(w) && AltTabHudIsMinimized(pub);
        const bool visible = WindowIsVisible(w) && !animating_min;
        const bool minimized = animating_min || (!WindowIsVisible(w) && AltTabHudIsMinimized(pub));
        if (!visible && !minimized)
        {
            return;
        }
        seen[w] = true;
        PendingWindowSnapshot& dst = snap[snap_count++];
        dst.handle = w;
        dst.public_hwnd = pub;
        dst.owner_pid = WindowOwnerPid(w);
        dst.minimized = minimized;
        CopyAsciiBounded(dst.title, kAltTabTitleCap, WindowTitle(w));
    };

    // Walk top-to-bottom (Last -> Prev) so items appear in true MRU z-order.
    duetos::u32 guard = 0;
    for (WindowHandle w = WindowGetRelated(kWindowInvalid, WindowRel::Last); w != kWindowInvalid && guard < kMaxWindows;
         w = WindowGetRelated(w, WindowRel::Prev), ++guard)
    {
        append_window(w);
    }
    const duetos::u32 reg_count = WindowRegistryCount();
    for (WindowHandle w = 0; w < reg_count && w < kMaxWindows; ++w)
    {
        append_window(w);
    }
    CompositorUnlock();

    if (snap_count == 0)
    {
        return;
    }

    // Resolve process ABI outside CompositorLock() to avoid lock-order inversion
    // against SchedFindProcessByPidRetained / ProcessRelease -> WindowReapByOwner.
    AltTabHudItem items[kAltTabMaxEntries]{};
    for (duetos::u32 i = 0; i < snap_count; ++i)
    {
        items[i].window = snap[i].handle;
        items[i].public_hwnd = snap[i].public_hwnd;
        items[i].abi = ResolveProcessAbiOutsideLock(snap[i].owner_pid);
        items[i].minimized = snap[i].minimized;
        CopyAsciiBounded(items[i].title, kAltTabTitleCap, snap[i].title);
    }

    CompositorLock();
    duetos::u32 live_count = 0;
    for (duetos::u32 i = 0; i < snap_count; ++i)
    {
        const WindowHandle resolved = WindowResolvePublicHandle(items[i].public_hwnd);
        if (resolved == kWindowInvalid)
        {
            continue;
        }
        items[i].window = resolved;
        if (live_count != i)
        {
            items[live_count] = items[i];
        }
        ++live_count;
    }
    if (live_count > 0)
    {
        AltTabHudOpen(items, live_count, reverse ? -1 : 1);
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
    }
    CompositorUnlock();
}

void DispatchBootMenuAction(duetos::u32 action, duetos::u32 ctx, duetos::u32 window_identity)
{
    using namespace duetos::drivers::video;
    if (ctx == duetos::subsystems::win32::kTrackPopupSentinelCtx)
    {
        duetos::subsystems::win32::TrackPopupCompleteFromKernel(action);
        return;
    }
    if (action == kMenuActionCycleTheme)
    {
        ThemeCycle();
        ThemeApplyToAll();
        NotifyShow(ThemeIdName(ThemeCurrentId()));
        duetos::arch::SerialWrite("[ui] ctx cycle-theme\n");
        return;
    }
    if (ctx == kMenuCtxTaskbarTab || (action >= kMenuActionTabRestore && action <= kMenuActionTabClose))
    {
        const WindowHandle target = WindowResolvePublicHandle(window_identity);
        if (target == kWindowInvalid)
        {
            return;
        }
        switch (action)
        {
        case kMenuActionTabRestore:
            if (!WindowIsVisible(target))
            {
                WindowSetVisible(target, true);
            }
            if (WindowIsMaximized(target))
            {
                WindowRestore(target);
            }
            WindowRaise(target);
            AltTabHudMarkMinimized(window_identity, false);
            duetos::arch::SerialWrite("[ui] tab-menu restore window=");
            duetos::arch::SerialWriteHex(target);
            duetos::arch::SerialWrite("\n");
            break;
        case kMenuActionTabMinimize:
            WindowMinimize(target);
            AltTabHudMarkMinimized(window_identity, true);
            duetos::arch::SerialWrite("[ui] tab-menu minimize window=");
            duetos::arch::SerialWriteHex(target);
            duetos::arch::SerialWrite("\n");
            break;
        case kMenuActionTabMaximize:
            if (!WindowIsVisible(target))
            {
                WindowSetVisible(target, true);
            }
            WindowMaximize(target);
            WindowRaise(target);
            AltTabHudMarkMinimized(window_identity, false);
            duetos::arch::SerialWrite("[ui] tab-menu maximize window=");
            duetos::arch::SerialWriteHex(target);
            duetos::arch::SerialWrite("\n");
            break;
        case kMenuActionTabClose:
            if (WindowOwnerPid(target) > 0)
            {
                constexpr duetos::u32 kWmClose = 0x0010;
                WindowPostMessage(target, kWmClose, 0, 0);
            }
            else
            {
                WindowSetVisible(target, false);
            }
            AltTabHudMarkMinimized(window_identity, false);
            duetos::arch::SerialWrite("[ui] tab-menu close window=");
            duetos::arch::SerialWriteHex(target);
            duetos::arch::SerialWrite("\n");
            break;
        default:
            break;
        }
        return;
    }

    if (action == 50u)
    {
        // Compose after closing the popup menu so SCREENSHOT captures the clean desktop.
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
    }
    DispatchMenuAction(action, ctx, window_identity);
    if (action == 23u)
    {
        AltTabHudMarkMinimized(window_identity, true);
    }
    else if (action == 10u || action == 20u || action == 24u || action == 11u || action == 25u)
    {
        AltTabHudMarkMinimized(window_identity, false);
    }
    else if (action >= 100u && action < 100u + static_cast<duetos::u32>(ThemeRole::kCount))
    {
        const WindowHandle rw = ThemeRoleWindow(static_cast<ThemeRole>(action - 100u));
        if (rw != kWindowInvalid)
        {
            AltTabHudMarkMinimized(WindowPublicHandle(rw), false);
        }
    }
}

// A classic popup menu action (start menu, context menus) runs on the Remote
// line when Remote input opened, navigated or re-highlighted the menu, even
// if a Local Enter or click fires it: the panel stack, the context and the
// highlighted row are shared state, so a row a drsh desktop client staged
// must not fire as the console (shut down, log out, debugger, the Files row
// actions, paste). The action is dropped when the Remote bind fails (fail
// closed). A TrackPopupMenu result goes back to its ring-3 caller and
// carries no line authority; it is always completed, with cancel instead of
// the staged item when it could not be delivered on its line, so the waiting
// syscall never hangs. Reader task, under the compositor lock (a mutex; the
// bind takes two spinlocks in turn, the same nesting as the ShellSubmit bind).
void DispatchBootMenuActionOnItsLine(duetos::u32 action, duetos::u32 ctx, duetos::u32 window_identity,
                                     bool needs_remote_line)
{
    duetos::core::DesktopInputLine remote_line(needs_remote_line &&
                                               duetos::core::DesktopInputChannel() == duetos::core::AuthChannel::Local);
    if (!remote_line.ok())
    {
        duetos::arch::SerialWrite("[ui] menu action dropped: remote line bind failed\n");
        if (ctx == duetos::subsystems::win32::kTrackPopupSentinelCtx)
        {
            duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
        }
        return;
    }
    DispatchBootMenuAction(action, ctx, window_identity);
}

// Win+` and the palette's console command. The console and the other
// overlays are never up together (overlay_order.h): opening it closes them,
// and CloseOverlaysForQuickLauncher closes it when one of them opens.
// Caller MUST hold CompositorLock().
void QuakeShellToggleExclusive()
{
    using namespace duetos::drivers::video;
    if (QuakeShellIsTargetOpen())
    {
        QuakeShellClose();
        return;
    }
    CloseOverlaysForQuickLauncher();
    QuickLauncherClose();
    QuakeShellOpen();
}

// Execute a pending action activated from the Quick-Search overlay.
// Caller MUST NOT hold CompositorLock() — actions like LockScreen
// perform FAT32 session saves outside the compositor lock.
void ExecuteQuickLaunchAction(const duetos::drivers::video::QuickLaunchAction& act)
{
    using namespace duetos::drivers::video;
    using duetos::arch::SerialWrite;
    if (!act.IsValid())
    {
        return;
    }

    auto compose_desktop_locked = []()
    {
        if (GetDisplayMode() == DisplayMode::Tty)
        {
            DesktopCompose(0x00000000u, nullptr);
        }
        else
        {
            CursorHide();
            DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
            CursorShow();
        }
    };

    switch (act.cmd)
    {
    case QuickLaunchCommand::OpenRoleApp:
    {
        const duetos::u32 action_id = (act.menu_action_id != 0u) ? act.menu_action_id : (100u + act.target);
        CompositorLock();
        DispatchBootMenuAction(action_id, 0u, 0u);
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] quick-launch app\n");
        break;
    }
    case QuickLaunchCommand::OpenSettingsPanel:
    {
        CompositorLock();
        if (act.target < static_cast<duetos::u32>(duetos::apps::settings::Panel::kCount))
        {
            duetos::apps::settings::SettingsSetActivePanel(static_cast<duetos::apps::settings::Panel>(act.target));
        }
        DispatchBootMenuAction(100u + static_cast<duetos::u32>(ThemeRole::Settings), 0u, 0u);
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] quick-launch settings panel\n");
        break;
    }
    case QuickLaunchCommand::DispatchMenuActionId:
    {
        const duetos::u32 action_id = (act.menu_action_id != 0u) ? act.menu_action_id : act.target;
        if (action_id != 0u)
        {
            CompositorLock();
            DispatchBootMenuAction(action_id, 0u, 0u);
            compose_desktop_locked();
            CompositorUnlock();
            SerialWrite("[ui] quick-launch menu action\n");
        }
        break;
    }
    case QuickLaunchCommand::FocusWindow:
    {
        CompositorLock();
        const WindowHandle h = WindowResolvePublicHandle(act.target);
        if (h != kWindowInvalid && WindowIsAlive(h))
        {
            if (!WindowIsVisible(h))
            {
                WindowSetVisible(h, true);
            }
            WindowRaise(h);
            AltTabHudMarkMinimized(act.target, false);
        }
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] quick-launch focus window\n");
        break;
    }
    case QuickLaunchCommand::ToggleMagnifier:
    {
        CompositorLock();
        const bool on = MagnifierToggle();
        NotifyShow(on ? "magnifier on" : "magnifier off");
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite(on ? "[ui] quick-launch magnifier on\n" : "[ui] quick-launch magnifier off\n");
        break;
    }
    case QuickLaunchCommand::ToggleVolumeFlyout:
    {
        CompositorLock();
        if (VolumeFlyoutIsOpen())
        {
            VolumeFlyoutClose();
        }
        else
        {
            CloseOverlaysForQuickLauncher();
            duetos::u32 vx = 0, vy = 0, vw = 0, vh = 0;
            TaskbarVolumeBounds(&vx, &vy, &vw, &vh);
            if (vw == 0u)
            {
                // The Aero dock has the Control Center pill in this place.
                TaskbarControlCenterBounds(&vx, &vy, &vw, &vh);
            }
            const duetos::u32 fw = VolumeFlyoutWidth();
            const duetos::u32 fh = VolumeFlyoutHeight();
            const duetos::u32 ax = (vx + vw > fw) ? (vx + vw - fw) : 0u;
            const duetos::u32 ay = (vy > fh) ? (vy - fh) : 0u;
            VolumeFlyoutOpen(ax, ay);
        }
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] quick-launch volume flyout\n");
        break;
    }
    case QuickLaunchCommand::ToggleNetPanel:
    {
        CompositorLock();
        if (NetPanelCurrentMode() == NetPanelMode::Full)
        {
            NetPanelClose();
        }
        else
        {
            CloseOverlaysForQuickLauncher();
            duetos::u32 nx = 0, ny = 0, nw = 0, nh = 0;
            TaskbarNetCellBounds(&nx, &ny, &nw, &nh);
            if (nw == 0u)
            {
                // The Aero dock has the Control Center pill in this place.
                TaskbarControlCenterBounds(&nx, &ny, &nw, &nh);
            }
            constexpr duetos::u32 kFullW = 320u;
            NetPanelOpen(0u, 0u, NetPanelMode::Full);
            const duetos::u32 fh = NetPanelHeight();
            const duetos::u32 ax = (nx + nw > kFullW) ? (nx + nw - kFullW) : 0u;
            const duetos::u32 ay = (ny > fh) ? (ny - fh) : 0u;
            NetPanelOpen(ax, ay, NetPanelMode::Full);
        }
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] quick-launch net panel\n");
        break;
    }
    case QuickLaunchCommand::ToggleCalendarPopup:
    {
        CompositorLock();
        if (CalendarIsOpen())
        {
            CalendarClose();
        }
        else
        {
            CloseOverlaysForQuickLauncher();
            duetos::u32 kx = 0, ky = 0, kw = 0, kh = 0;
            TaskbarClockBounds(&kx, &ky, &kw, &kh);
            const duetos::u32 ph = CalendarPanelHeight();
            const duetos::u32 pw = CalendarPanelWidth();
            const duetos::u32 ax = (kx + kw > pw) ? (kx + kw - pw) : 0u;
            const duetos::u32 ay = (ky > ph) ? (ky - ph) : 0u;
            CalendarOpen(ax, ay);
        }
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] quick-launch calendar popup\n");
        break;
    }
    case QuickLaunchCommand::ThemeAuroraDark:
    case QuickLaunchCommand::ThemeAuroraLight:
    case QuickLaunchCommand::ThemeClassic:
    {
        const ThemeId tid =
            (act.cmd == QuickLaunchCommand::ThemeAuroraDark)
                ? ThemeId::Duet
                : ((act.cmd == QuickLaunchCommand::ThemeAuroraLight) ? ThemeId::DuetLight : ThemeId::Classic);
        CompositorLock();
        ThemeSet(tid);
        ThemeApplyToAll();
        NotifyShow(ThemeIdName(ThemeCurrentId()));
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] quick-launch theme -> ");
        SerialWrite(ThemeIdName(ThemeCurrentId()));
        SerialWrite("\n");
        break;
    }
    case QuickLaunchCommand::ShowDesktop:
    {
        CompositorLock();
        const bool now_active = WindowShowDesktopToggle();
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite(now_active ? "[ui] quick-launch show-desktop ON\n" : "[ui] quick-launch show-desktop OFF\n");
        break;
    }
    case QuickLaunchCommand::Screenshot:
    {
        CompositorLock();
        compose_desktop_locked();
        const bool ok = duetos::apps::screenshot::ScreenshotCapture();
        CompositorUnlock();
        NotifyShowKindSafe(ok ? "screenshot saved" : "screenshot failed", ok ? NotifyKind::Success : NotifyKind::Error);
        SerialWrite(ok ? "[ui] quick-launch screenshot saved\n" : "[ui] quick-launch screenshot FAILED\n");
        break;
    }
    case QuickLaunchCommand::LockScreen:
    {
        duetos::core::SessionRestoreSave();
        CompositorLock();
        if (duetos::core::AuthIsAuthenticated())
        {
            duetos::core::LoginLock();
        }
        else
        {
            // No session to end. No AuthLogout here: one could only end a
            // session another console opened after the check above.
            duetos::core::LoginStart(duetos::core::LoginMode::Gui);
        }
        CompositorUnlock();
        SerialWrite("[ui] quick-launch screen locked\n");
        break;
    }
    case QuickLaunchCommand::TileLeft:
    case QuickLaunchCommand::TileRight:
    {
        CompositorLock();
        const WindowHandle active = WindowActive();
        if (active != kWindowInvalid)
        {
            if (act.cmd == QuickLaunchCommand::TileLeft)
            {
                WindowSnapLeft(active);
            }
            else
            {
                WindowSnapRight(active);
            }
        }
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite(act.cmd == QuickLaunchCommand::TileLeft ? "[ui] quick-launch tile-left\n"
                                                            : "[ui] quick-launch tile-right\n");
        break;
    }
    case QuickLaunchCommand::OpenPath:
    {
        // Raise Files and take it to the folder, or to the file in its
        // folder. FilesOpenPath says what happened in a toast of its own
        // (opened, file selected, not found, not a main-drive path).
        CompositorLock();
        DispatchBootMenuAction(100u + static_cast<duetos::u32>(ThemeRole::Files), 0u, 0u);
        (void)duetos::apps::files::FilesOpenPath(act.label);
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette open-path\n");
        break;
    }
    case QuickLaunchCommand::RunShellCommand:
    {
        // Open QuakeShell and buffer the command characters under
        // CompositorLock(), then DROP CompositorLock() before submitting
        // '\n' (ShellSubmit). Shell commands such as `theme duetaero`
        // (CmdTheme -> ApplyThemeAndRepaint) acquire CompositorLock()
        // themselves; submitting while holding CompositorLock() causes a
        // lockdep self-deadlock panic on kbd-reader.
        CompositorLock();
        if (!QuakeShellIsTargetOpen())
        {
            QuakeShellToggleExclusive();
        }
        duetos::u32 start = (act.label[0] == '>') ? 1u : 0u;
        while (act.label[start] == ' ' || act.label[start] == '\t')
        {
            ++start;
        }
        for (duetos::u32 i = start; act.label[i] != '\0'; ++i)
        {
            if (act.label[i] == '\r' || act.label[i] == '\n')
            {
                continue;
            }
            (void)duetos::apps::terminal::TerminalFeedCharDirect(act.label[i]);
        }
        CompositorUnlock();

        (void)duetos::apps::terminal::TerminalFeedCharDirect('\n');

        CompositorLock();
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette run-shell\n");
        break;
    }
    case QuickLaunchCommand::CopyMathResult:
    {
        char num_buf[32]{};
        duetos::i64 val = act.math_value;
        duetos::u32 pos = 0u;
        if (val < 0)
        {
            num_buf[pos++] = '-';
        }
        duetos::u64 mag = (val < 0) ? (static_cast<duetos::u64>(-(val + 1)) + 1ULL) : static_cast<duetos::u64>(val);
        char rev[24]{};
        duetos::u32 ri = 0u;
        if (mag == 0ULL)
        {
            rev[ri++] = '0';
        }
        else
        {
            while (mag > 0ULL && ri < 24u)
            {
                rev[ri++] = static_cast<char>('0' + (mag % 10ULL));
                mag /= 10ULL;
            }
        }
        while (ri > 0u && pos + 1u < sizeof(num_buf))
        {
            num_buf[pos++] = rev[--ri];
        }
        num_buf[pos] = '\0';
        char toast[48] = "Copied ";
        duetos::u32 out = 7u;
        for (duetos::u32 i = 0u; num_buf[i] != '\0' && out + 1u < sizeof(toast); ++i)
        {
            toast[out++] = num_buf[i];
        }
        toast[out] = '\0';
        CompositorLock();
        WindowClipboardSetText(num_buf);
        NotifyShow(toast);
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette copy-math\n");
        break;
    }
    case QuickLaunchCommand::ThemeDuetAero:
    case QuickLaunchCommand::ThemeDuetAeroLight:
    {
        const ThemeId target_id =
            (act.cmd == QuickLaunchCommand::ThemeDuetAeroLight) ? ThemeId::DuetAeroLight : ThemeId::DuetAero;
        CompositorLock();
        ThemeSet(target_id);
        ThemeApplyToAll();
        NotifyShow(ThemeIdName(target_id));
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette theme-aero\n");
        break;
    }
    case QuickLaunchCommand::ToggleBspTiling:
    {
        CompositorLock();
        DesktopToggleBspTiling();
        NotifyShow((ShellStyleCurrent().tiling_mode == ShellTilingMode::AutoBsp) ? "bsp tiling on" : "floating wm");
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette toggle-bsp\n");
        break;
    }
    case QuickLaunchCommand::SwitchWorkspace:
    {
        CompositorLock();
        DesktopSetActiveWorkspace(act.target);
        NotifyShow((act.target < 4u) ? (act.label[0] != '\0' ? act.label : "workspace") : "workspace");
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette workspace\n");
        break;
    }
    case QuickLaunchCommand::ToggleQuakeShell:
    {
        CompositorLock();
        QuakeShellToggleExclusive();
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette quake-shell\n");
        break;
    }
    case QuickLaunchCommand::ToggleControlCenter:
    {
        bool guard_on = false, wg_on = false, vtd_on = false;
        SyncControlCenterTelemetryOutsideLock(&guard_on, &wg_on, &vtd_on);
        CompositorLock();
        if (ControlCenterIsOpen())
        {
            ControlCenterClose();
        }
        else
        {
            CloseOverlaysForQuickLauncher();
            ApplyControlCenterStatusLocked(guard_on, wg_on, vtd_on);
            const auto fb = FramebufferGet();
            const duetos::u32 fb_w = fb.width ? fb.width : 1024u;
            const duetos::u32 fb_h = fb.height ? fb.height : 768u;
            duetos::u32 ax = (fb_w > 16u) ? (fb_w - 16u) : fb_w;
            duetos::u32 ay = (fb_h > 48u) ? (fb_h - 48u) : fb_h;
            duetos::u32 cw = 0, ch = 0;
            TaskbarControlCenterBounds(&ax, &ay, &cw, &ch);
            ControlCenterOpen(ax + cw, ay, false);
        }
        compose_desktop_locked();
        CompositorUnlock();
        SerialWrite("[ui] palette control-center\n");
        break;
    }
    case QuickLaunchCommand::SleepS3:
    {
        CompositorLock();
        CloseOverlaysForQuickLauncher();
        compose_desktop_locked();
        CompositorUnlock();
        SleepFromUi();
        SerialWrite("[ui] s3 trigger complete\n");
        break;
    }
    case QuickLaunchCommand::None:
    default:
        break;
    }
}

// An overlay action (Quick Launcher, Aero start menu) runs on the Remote
// line when Remote input opened or fed the overlay, even if a Local Enter or
// click activates it: the query and the selection are shared state, so a
// command a drsh desktop client typed must not run as the console. The
// action is dropped when the Remote bind fails (fail closed). Task context,
// outside the compositor lock (DesktopInputLine).
void ExecuteQuickLaunchActionOnItsLine(const duetos::drivers::video::QuickLaunchAction& act, bool needs_remote_line)
{
    duetos::core::DesktopInputLine remote_line(needs_remote_line &&
                                               duetos::core::DesktopInputChannel() == duetos::core::AuthChannel::Local);
    if (!remote_line.ok())
    {
        duetos::arch::SerialWrite("[ui] quick-launch action dropped: remote line bind failed\n");
        return;
    }
    ExecuteQuickLaunchAction(act);
}

void ExecuteControlCenterAction(const duetos::drivers::video::ControlCenterAction& act)
{
    using namespace duetos::drivers::video;
    using duetos::arch::SerialWrite;
    if (!act.IsValid())
    {
        return;
    }
    auto recompose = [](const char* toast = nullptr)
    {
        bool guard_on = false, wg_on = false, vtd_on = false;
        SyncControlCenterTelemetryOutsideLock(&guard_on, &wg_on, &vtd_on);
        CompositorLock();
        ApplyControlCenterStatusLocked(guard_on, wg_on, vtd_on);
        if (toast != nullptr)
        {
            NotifyShow(toast);
        }
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
    };
    switch (act.kind)
    {
    case ControlCenterActionKind::ToggleGuard:
    {
        // Same authority as the shell `guard advisory|enforce` path
        // (RequireCap kCapDebug, satisfied by an admin session): the
        // Control Center must not let a non-admin or session-less
        // desktop turn image-load enforcement off. The Control Center is
        // driven from the local desktop, so only a Local admin session
        // counts (a COM1 / drsh admin session does not).
        if (!duetos::core::AuthLocalConsoleIsAdmin())
        {
            recompose("guard: admin required");
            SerialWrite("[ui] cc toggle guard refused (not admin)\n");
            break;
        }
        const auto cur = duetos::security::GuardMode();
        const auto next = (cur == duetos::security::Mode::Enforce) ? duetos::security::Mode::Advisory
                                                                   : duetos::security::Mode::Enforce;
        duetos::security::SetGuardMode(next);
        recompose(next == duetos::security::Mode::Enforce ? "guard: enforce" : "guard: advisory");
        SerialWrite("[ui] cc toggle guard\n");
        break;
    }
    case ControlCenterActionKind::ToggleWireGuard:
    {
        recompose("wg0 status refreshed");
        SerialWrite("[ui] cc wireguard\n");
        break;
    }
    case ControlCenterActionKind::ToggleVtd:
    {
        recompose(duetos::drivers::iommu::IommuTranslationActive() ? "VT-d IOMMU: active" : "VT-d IOMMU: inactive");
        SerialWrite("[ui] cc vtd\n");
        break;
    }
    case ControlCenterActionKind::ToggleAutoBsp:
    {
        bool bsp_now = false;
        CompositorLock();
        DesktopToggleBspTiling();
        bsp_now = (ShellStyleCurrent().tiling_mode == ShellTilingMode::AutoBsp);
        CompositorUnlock();
        recompose(bsp_now ? "bsp tiling on" : "floating wm");
        SerialWrite("[ui] cc bsp\n");
        break;
    }
    case ControlCenterActionKind::ToggleAeroTheme:
    {
        ThemeId next = ThemeId::DuetAero;
        CompositorLock();
        const ThemeId cur = ThemeCurrentId();
        next = (cur == ThemeId::DuetAero) ? ThemeId::DuetAeroLight : ThemeId::DuetAero;
        ThemeSet(next);
        ThemeApplyToAll();
        CompositorUnlock();
        recompose(ThemeIdName(next));
        SerialWrite("[ui] cc aero theme\n");
        break;
    }
    case ControlCenterActionKind::SetBrightness:
        (void)duetos::drivers::power::BacklightSetPercent(static_cast<duetos::i32>(act.value), nullptr);
        recompose();
        break;
    case ControlCenterActionKind::SetMasterVolume:
        duetos::subsystems::audio::AudioSetMasterVolume(act.value);
        duetos::subsystems::audio::AudioSetMuted(false);
        recompose();
        break;
    case ControlCenterActionKind::ToggleMasterMute:
        duetos::subsystems::audio::AudioSetMuted(act.bool_val);
        recompose();
        break;
    case ControlCenterActionKind::SetStreamVolume:
        (void)duetos::subsystems::audio::AudioSetOwnerVolume(act.pid, act.value);
        recompose();
        break;
    case ControlCenterActionKind::ToggleStreamMute:
        (void)duetos::subsystems::audio::AudioSetOwnerMute(act.pid, act.bool_val);
        recompose();
        break;
    case ControlCenterActionKind::SleepS3:
    {
        CompositorLock();
        ControlCenterClose();
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        SleepFromUi();
        SerialWrite("[ui] cc s3 complete\n");
        break;
    }
    case ControlCenterActionKind::None:
    default:
        break;
    }
}

void ExecuteAeroStartAction(const duetos::drivers::video::AeroStartAction& act)
{
    using namespace duetos::drivers::video;
    using duetos::arch::SerialWrite;
    if (!act.IsValid())
    {
        return;
    }
    switch (act.kind)
    {
    case AeroStartActionKind::LaunchRoleApp:
    {
        CompositorLock();
        DispatchBootMenuAction(100u + act.target, 0u, 0u);
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case AeroStartActionKind::DispatchMenuAction:
    {
        CompositorLock();
        if (act.target == kAeroStartActionPe64Prompt)
        {
            DispatchBootMenuAction(100u + static_cast<duetos::u32>(ThemeRole::Files), 0u, 0u);
            NotifyShow("Browse /APPS or press Ctrl+Space for .exe");
        }
        else if (act.target == kAeroStartActionElfShell)
        {
            DispatchBootMenuAction(100u + static_cast<duetos::u32>(ThemeRole::Terminal), 0u, 0u);
        }
        else
        {
            DispatchBootMenuAction(act.target, 0u, 0u);
        }
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case AeroStartActionKind::OpenPath:
    {
        CompositorLock();
        DispatchBootMenuAction(100u + static_cast<duetos::u32>(ThemeRole::Files), 0u, 0u);
        // A recent item that names a main-drive folder takes Files there,
        // and one that names a file selects it in its folder. A missing
        // one leaves Files in the deepest folder that exists (the drive
        // root at worst); a row that is no main-drive path (a window
        // title, an APPS/ name) leaves Files where it was. FilesOpenPath
        // shows which of these happened; this used to toast the path as
        // if it had opened.
        (void)duetos::apps::files::FilesOpenPath(act.path);
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case AeroStartActionKind::OpenCommandPalette:
    {
        CompositorLock();
        CloseOverlaysForQuickLauncher();
        QuickLauncherOpenPalette(act.label);
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case AeroStartActionKind::LockScreen:
    {
        duetos::core::SessionRestoreSave();
        CompositorLock();
        if (!duetos::core::LoginIsActive())
        {
            // Desktop logout rule (LoginDesktopLogout): only a session
            // opened at the local console, only the one checked; a COM1 /
            // drsh session stays and the refusal is shown. GUI gate, never
            // the stored (possibly stale Tty) mode.
            const char* refusal =
                duetos::core::DesktopLogoutRefusalText(duetos::core::LoginDesktopLogout(duetos::core::LoginMode::Gui));
            if (refusal != nullptr)
                NotifyShowKind(refusal, NotifyKind::Warning);
            else
                duetos::i18n::UiClearNarrationCaption();
        }
        CompositorUnlock();
        SerialWrite("[ui] aero-start lock\n");
        break;
    }
    case AeroStartActionKind::Restart:
        CompositorLock();
        DispatchBootMenuAction(40u, 0u, 0u);
        CompositorUnlock();
        break;
    case AeroStartActionKind::SleepS3:
    {
        SleepFromUi();
        break;
    }
    case AeroStartActionKind::Shutdown:
        CompositorLock();
        DispatchBootMenuAction(41u, 0u, 0u);
        CompositorUnlock();
        break;
    case AeroStartActionKind::None:
    default:
        break;
    }
}

// Same rule as ExecuteQuickLaunchActionOnItsLine, for the Aero start menu.
void ExecuteAeroStartActionOnItsLine(const duetos::drivers::video::AeroStartAction& act, bool needs_remote_line)
{
    duetos::core::DesktopInputLine remote_line(needs_remote_line &&
                                               duetos::core::DesktopInputChannel() == duetos::core::AuthChannel::Local);
    if (!remote_line.ok())
    {
        duetos::arch::SerialWrite("[ui] start-menu action dropped: remote line bind failed\n");
        return;
    }
    ExecuteAeroStartAction(act);
}

void ExecuteTopStripAction(const duetos::drivers::video::TopStripAction& act)
{
    using namespace duetos::drivers::video;
    if (!act.IsValid())
    {
        return;
    }
    switch (act.kind)
    {
    case TopStripActionKind::OpenStart:
    {
        CompositorLock();
        CloseOverlaysForQuickLauncher();
        AeroStartMenuToggle(8u);
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case TopStripActionKind::OpenPalette:
    {
        CompositorLock();
        CloseOverlaysForQuickLauncher();
        QuickLauncherOpenPalette();
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case TopStripActionKind::SwitchWorkspace:
    {
        CompositorLock();
        DesktopSetActiveWorkspace(act.arg0);
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case TopStripActionKind::ToggleTiling:
    {
        CompositorLock();
        DesktopToggleBspTiling();
        NotifyShow((ShellStyleCurrent().tiling_mode == ShellTilingMode::AutoBsp) ? "bsp tiling on" : "floating wm");
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case TopStripActionKind::OpenControlCenter:
    {
        bool guard_on = false, wg_on = false, vtd_on = false;
        SyncControlCenterTelemetryOutsideLock(&guard_on, &wg_on, &vtd_on);
        CompositorLock();
        if (ControlCenterIsOpen())
        {
            ControlCenterClose();
        }
        else
        {
            CloseOverlaysForQuickLauncher();
            ApplyControlCenterStatusLocked(guard_on, wg_on, vtd_on);
            const auto fb = FramebufferGet();
            const duetos::u32 fb_w = fb.width ? fb.width : 1024u;
            ControlCenterOpen((fb_w > 24u) ? (fb_w - 24u) : fb_w, kTopStripHeight + 2u, true);
        }
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case TopStripActionKind::ToggleCalendar:
    {
        CompositorLock();
        if (CalendarIsOpen())
        {
            CalendarClose();
        }
        else
        {
            CloseOverlaysForQuickLauncher();
            const auto fb = FramebufferGet();
            const duetos::u32 fb_w = fb.width ? fb.width : 1024u;
            const duetos::u32 pw = CalendarPanelWidth();
            CalendarOpen((fb_w > pw + 12u) ? (fb_w - pw - 12u) : 0u, kTopStripHeight + 2u);
        }
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case TopStripActionKind::GlobalMenuCommand:
    {
        CompositorLock();
        if (act.arg0 == 0u) // File
        {
            if (act.arg1 == 0u)
                DispatchBootMenuAction(117u, 0u, 0u);
            else if (act.arg1 == 1u)
                DispatchBootMenuAction(104u, 0u, 0u);
            else if (act.arg1 == 2u)
            {
                CloseOverlaysForQuickLauncher();
                QuickLauncherOpenPalette();
            }
            else if (act.arg1 == 3u)
            {
                const WindowHandle active = WindowActive();
                if (active != kWindowInvalid)
                {
                    if (WindowOwnerPid(active) > 0)
                        WindowPostMessage(active, 0x0010u, 0, 0);
                    else
                        WindowSetVisible(active, false);
                }
            }
        }
        else if (act.arg0 == 1u) // Edit
        {
            if (act.arg1 == 0u)
                DispatchBootMenuAction(70u, 0u, 0u);
            else if (act.arg1 == 1u)
                DispatchBootMenuAction(71u, 0u, 0u);
            else if (act.arg1 == 2u)
            {
                duetos::apps::settings::SettingsSetActivePanel(duetos::apps::settings::Panel::Display);
                DispatchBootMenuAction(107u, 0u, 0u);
            }
        }
        else if (act.arg0 == 2u) // View
        {
            if (act.arg1 == 0u)
            {
                const ThemeId next =
                    (ThemeCurrentId() == ThemeId::DuetAero) ? ThemeId::DuetAeroLight : ThemeId::DuetAero;
                ThemeSet(next);
                ThemeApplyToAll();
            }
            else if (act.arg1 == 1u)
                ShellStyleToggleTopStrip();
            else if (act.arg1 == 2u)
                ShellStyleToggleTaskbarAlign();
            else if (act.arg1 == 3u)
                (void)WindowShowDesktopToggle();
        }
        else if (act.arg0 == 3u) // Window
        {
            const WindowHandle active = WindowActive();
            if (act.arg1 == 0u)
                DesktopToggleBspTiling();
            else if (act.arg1 == 1u && active != kWindowInvalid)
                WindowSnapLeft(active);
            else if (act.arg1 == 2u && active != kWindowInvalid)
                WindowSnapRight(active);
            else if (act.arg1 == 3u && active != kWindowInvalid)
                WindowMaximize(active);
        }
        else if (act.arg0 == 4u) // Help
        {
            if (act.arg1 == 0u)
                DispatchBootMenuAction(110u, 0u, 0u);
            else if (act.arg1 == 1u)
                DispatchBootMenuAction(114u, 0u, 0u);
            else if (act.arg1 == 2u)
                DispatchBootMenuAction(109u, 0u, 0u);
        }
        CursorHide();
        DesktopCompose(ThemeCurrent().desktop_bg, nullptr);
        CursorShow();
        CompositorUnlock();
        break;
    }
    case TopStripActionKind::None:
    default:
        break;
    }
}

} // namespace

void ShellOverlaysCloseForGate()
{
    // Every transient overlay: the drop-down console (the closer's last
    // step), the Quick Launcher and the modal dialog included. Each close is
    // a no-op when its overlay is not up, so this is safe from the first
    // gate at boot, before any reader task exists.
    CloseOverlaysForQuickLauncher();
    duetos::drivers::video::QuickLauncherClose();
    duetos::drivers::video::DialogCancelForSessionChange();
}

namespace
{

// Lock the screen from the keyboard: Ctrl+Alt+K, or "lock" chosen on the
// Ctrl+Alt+Del secure screen. Re-opens the GUI login gate; the next
// successful login restores the desktop.
// This is the secure attention sequence: unlike the desktop logouts
// (LoginDesktopLogout: local-console sessions only, generation-checked)
// it ends ANY session, COM1 and drsh included, so a person at the
// keyboard can reclaim an UNLOCKED desktop. The Ctrl+Alt+K caller lets
// only a Local-sourced chord on the Local line through (a Remote or
// on-screen chord is refused before this runs); COM1 text and
// virtio-console cannot form it (no modifiers). The Ctrl+Alt+Del route
// is local keyboards only (drivers/input/secure_attention_key.h).
// Keyboard-reader task only; takes the compositor lock itself.
void LockScreenFromKeyboard()
{
    // Capture session state BEFORE the compositor lock —
    // SessionRestoreSave issues a FAT32 write and we don't want to
    // hold the lock across that I/O. State is read via
    // WindowGetBounds, which takes its own short-lived lock.
    duetos::core::SessionRestoreSave();
    duetos::drivers::video::CompositorLock();
    duetos::core::AuthLogout();
    // The narrator caption may hold this user's file names or text.
    duetos::i18n::UiClearNarrationCaption();
    // E-S4: clear the ended session's shell history before the next user logs in.
    duetos::core::ShellHistorySecureWipe();
    duetos::core::LoginStart(duetos::core::LoginMode::Gui);
    duetos::drivers::video::CompositorUnlock();
    duetos::arch::SerialWrite("[ui] screen locked\n");
}

// WM_KEYUP for a key whose WM_KEYDOWN `key.window` got; with Alt held it is
// WM_SYSKEYUP. Nothing when there is no such key or the window has closed.
// Compositor lock held.
void PostKeyUpLocked(const duetos::drivers::video::WindowHeldKeys::Key& key, bool alt_held)
{
    const auto window = duetos::drivers::video::WindowResolvePublicHandle(key.window);
    if (window == duetos::drivers::video::kWindowInvalid)
    {
        return;
    }
    // lParam: repeat count 1, bit 29 = Alt context, bit 30 (previous state)
    // and bit 31 (transition state) = 1.
    constexpr duetos::u32 kWmKeyUp = 0x0101;
    constexpr duetos::u32 kWmSysKeyUp = 0x0105;
    const duetos::u64 lp = 1ull | (alt_held ? (1ull << 29) : 0ull) | (1ull << 30) | (1ull << 31);
    duetos::drivers::video::WindowPostMessage(window, alt_held ? kWmSysKeyUp : kWmKeyUp, key.vk, lp);
}

// Something else has the keyboard now: every key a window still holds is up
// as far as that window is concerned. Compositor lock held.
void LetGoWindowKeysLocked(duetos::drivers::video::WindowHeldKeys& keys, bool alt_held)
{
    while (keys.Any())
    {
        PostKeyUpLocked(keys.TakeFirst(), alt_held);
    }
}

// The same for a caller that does not hold the compositor lock.
void LetGoWindowKeys(duetos::drivers::video::WindowHeldKeys& keys)
{
    if (keys.Any())
    {
        duetos::drivers::video::CompositorLock();
        LetGoWindowKeysLocked(keys, false);
        duetos::drivers::video::CompositorUnlock();
    }
}

} // namespace

// Keyboard reader task: consumes Ps2 KeyEvents, runs the
// global shortcut + window/app keyboard dispatch, mirrors
// printable input to the framebuffer console + COM1.
void KbdReaderTask(void*)
{
    using namespace duetos::arch;
    using namespace duetos::drivers::input;
    // Opt out of the hung-task detector — this task legitimately
    // sits in `TaskState::Blocked` inside `Ps2KeyboardReadEvent` for
    // arbitrarily long when no keys are pressed (the QEMU smoke runs
    // through a 60s boot with no input at all). The detector would
    // otherwise correctly report it as "blocked > 30s" every minute.
    duetos::sched::SchedExemptCurrentFromHungTask();
    // A line submitted here runs here, so the command looks for its own Ctrl+C.
    if (!duetos::core::ShellInterruptRegisterReader(&duetos::core::KbdReaderInterruptPoll))
        KLOG_WARN("input/kbd", "no slot for the Ctrl+C check of commands typed here");
    duetos::i18n::UiArmHardwareAudioCues(true);
    // Sample at each compose call so Ctrl+Alt+Y (theme cycle)
    // takes effect on the very next repaint — don't cache.
    auto desktop_bg = []() { return duetos::drivers::video::ThemeCurrent().desktop_bg; };

    // Software auto-repeat suppression — VirtualBox ONLY. A held key
    // auto-repeats; the ps2kbd typematic-rate set (0xF3) disables this
    // on real hardware, QEMU, KVM, and VMware, but VirtualBox ACKs that
    // command and ignores it, driving repeat from the HOST as make/BREAK
    // PAIRS — so a guard that keys off "a press with no intervening
    // release" can't catch it, and the press-to-press interval
    // (~180-330 ms observed) overlaps deliberate double-letter typing,
    // so a fixed time window can't either. The reliable discriminator is
    // the release->re-press GAP: VBox's auto-repeat re-presses the same
    // key only ~50-80 ms after its own release, which a human physically
    // cannot do (a deliberate same-key re-type — "ll", "ee" — is >120 ms
    // apart). So under VBox: when a key is re-pressed within kRepeatGapNs
    // of its OWN release, treat it as the start of an auto-repeat RUN and
    // suppress every further press of that key until a different key
    // arrives or the key goes idle for kRunBreakNs. Result: tap = one
    // char, held key = one char, genuine double-letters preserved.
    //
    // Why this is gated to VBox (F-002): the 50-80 ms release->re-press
    // window the heuristic keys off ALSO catches fast LEGITIMATE input —
    // an automation/test sendkey burst, or a real fast typist (and QEMU
    // sendkey delivers make+break instantaneously, so two back-to-back
    // commands look like a sub-ms re-press). Applying the suppressor
    // universally dropped genuine keys on every non-VBox host: typing
    // "peek" fast came out "PEK", and a 6-press start-menu nav landed 3
    // rows short, opening the wrong app. Since the 0xF3 typematic command
    // genuinely disables host auto-repeat everywhere EXCEPT VBox, the
    // suppressor is only ever needed under VBox — everywhere else it can
    // only do harm. Gate it on the cached hypervisor kind.
    //
    // The clock is time::MonotonicNs() (HPET / clocksource-backed real
    // time), NOT time::TickCount() (scheduler ticks): the scheduler
    // tick lags real time under load / TCG, so a 158 ms human gap can
    // register as <10 ticks and be wrongly eaten. MonotonicNs tracks
    // wall time on QEMU and VBox alike (falls back to TSC/PIT when HPET
    // is absent, as it is under VirtualBox).
    const bool vbox_auto_repeat = duetos::arch::HypervisorInfoGet().kind == duetos::arch::HypervisorKind::VirtualBox;
    constexpr duetos::u64 kRepeatGapNs = 100'000'000ull; // 100 ms release->re-press
    constexpr duetos::u64 kRunBreakNs = 450'000'000ull;  // 450 ms idle ends a run
    duetos::u16 last_press_code = kKeyNone;              // last accepted (delivered) press
    duetos::u16 last_release_code = kKeyNone;            // most recent release's key
    duetos::u64 last_release_ns = 0;                     // MonotonicNs of that release
    duetos::u16 repeat_run_code = kKeyNone;              // key whose auto-repeat run we're eating
    duetos::u64 repeat_run_ns = 0;                       // MonotonicNs of the last suppressed repeat
    // Keys the programs' windows were told are down, and which window.
    duetos::drivers::video::WindowHeldKeys window_keys{};
    for (;;)
    {
        const KeyEvent ev = Ps2KeyboardReadEvent();
        // An event the drsh desktop channel injected is dispatched on the
        // Remote line (bound before any lock is taken); if that bind fails
        // the event is dropped, never run as Local.
        duetos::core::DesktopInputLine input_line(ev.source == duetos::drivers::input::InputSource::Remote);
        if (!input_line.ok())
            continue;
        // Secure Attention Key (Ctrl+Alt+Del on a local keyboard, reserved
        // in Ps2KeyboardReadEvent). Handled before every other consumer:
        // no window, overlay, hotkey or deferred prompt below ever sees it.
        // The kernel takes the framebuffer and runs the secure screen
        // (security/secure_attention.h) on this task; "lock" chosen there
        // is the same lock as Ctrl+Alt+K.
        if (ev.code == kKeySecureAttention)
        {
            // It reads the keyboard itself: a held key comes up in there.
            LetGoWindowKeys(window_keys);
            if (duetos::security::SecureAttentionRun() == duetos::security::SakResult::LockRequested)
                LockScreenFromKeyboard();
            // It read the keys itself, releases included.
            duetos::drivers::video::WindowInputReleaseAllKeys();
            continue;
        }
        // Per-event diagnostic (DEBUG-gated): each line is one event
        // returned by the keyboard layer. A single physical keypress
        // that emits several "key press" lines points at hardware/
        // firmware typematic auto-repeat (see the keyboard init's
        // typematic-rate set). Greppable as `kbd-ev`.
        KLOG_DEBUG_V("input/kbd", ev.is_release ? "kbd-ev release code" : "kbd-ev press code",
                     static_cast<u64>(ev.code));
        // Elevation broker — if an off-thread broker request has
        // posted a deferred prompt, the kbd reader takes over the
        // prompt UI here (safe because we ARE the legal
        // Ps2KeyboardReadEvent consumer). On a real handled
        // prompt, skip the normal routing for the event that
        // brought us here (the synthetic kKeyNone wake, as a rule).
        // A request refused under the sign-in gate is not one: this
        // may be a key of the password.
        if (duetos::security::BrokerKbdReaderPumpDeferred())
        {
            // The prompt read the keyboard itself, held keys' releases too.
            LetGoWindowKeys(window_keys);
            continue;
        }
        // A real key PRESS voids every banked one-shot foreground grant.
        // Releases, modifier-only kKeyNone transitions and the broker's
        // synthetic wake must not: a launcher mints its grant on the press,
        // and the same key's release 50-150 ms later would void it before
        // the new app's first window is created.
        if (duetos::subsystems::win32::KeyEventVoidsForegroundGrant(ev.is_release, ev.code != kKeyNone))
            duetos::core::ProcessNoteUserInput();
        // Translate to Win32 virtual-key code ONCE per
        // event so every downstream consumer (key-state
        // tracker, WM_KEYDOWN, WM_KEYUP) sees VKs.
        const duetos::u16 vk = duetos::subsystems::win32::KeyCodeToVk(static_cast<duetos::u16>(ev.code));
        // Track async keyboard state BEFORE the early
        // release / kKeyNone filter so release edges are
        // recorded. Now correctly indexed by VK rather
        // than by raw KeyCode (previously ext keys at
        // 0x100+ wrapped to collide with low ASCII).
        // Never leak keystrokes or modifier edges into the
        // ring-3 key-state bitmap or active PE window while
        // the login gate or Secure Attention Screen is active.
        const bool auth_screen_active =
            duetos::core::LoginIsActive() || duetos::security::SecureAttentionScreenActive();
        if (!auth_screen_active)
        {
            duetos::drivers::video::WindowInputTrackKey(vk ? vk : static_cast<duetos::u16>(ev.code), !ev.is_release);
            // Shift / Ctrl / Alt arrive as modifier-only transitions with no
            // key code of their own, so the line above never records them.
            // Mirror the event's modifier mask onto VK_SHIFT (0x10),
            // VK_CONTROL (0x11) and VK_MENU (0x12): SYS_WIN_GET_KEYSTATE is the
            // only way a ring-3 window learns which modifier accompanies a
            // WM_KEYDOWN (a terminal emulator needs it for every Ctrl chord).
            duetos::drivers::video::WindowInputTrackKey(0x10, (ev.modifiers & kKeyModShift) != 0);
            duetos::drivers::video::WindowInputTrackKey(0x11, (ev.modifiers & kKeyModCtrl) != 0);
            duetos::drivers::video::WindowInputTrackKey(0x12, (ev.modifiers & kKeyModAlt) != 0);
        }
        else
        {
            // The gate keeps every edge to itself, so a key pressed before it
            // came up (the K of Ctrl+Alt+K) would read as held after sign-in.
            // (The windows' own keys are let go of below.)
            duetos::drivers::video::WindowInputReleaseAllKeys();
        }
        // Record a real key's release for the auto-repeat run detector
        // below (it keys off the release->re-press gap). Modifier-only
        // transitions (kKeyNone) carry no VK and are skipped.
        if (ev.is_release && ev.code != kKeyNone)
        {
            last_release_code = ev.code;
            last_release_ns = duetos::time::MonotonicNs();
        }
        // Key releases for programs. The press / char part below is skipped
        // for releases (the legacy reader contract is "press only"), but a
        // program that tracks WM_KEYUP / WM_SYSKEYUP - game input, shortcut
        // handlers, anything that distinguishes hold from tap - needs that
        // edge too. A release goes to the window that got the press and to no
        // other (window_held_keys.h): with an overlay up the active window is
        // still the program's, and its user is typing into the overlay. A
        // window that loses the keyboard is told at once that its keys are up.
        if (ev.is_release || window_keys.Any())
        {
            using namespace duetos::drivers::video;
            const bool alt_held = (ev.modifiers & kKeyModAlt) != 0;
            CompositorLock();
            if (auth_screen_active || OverlayKeyboardOwner() != OverlaySurface::Desktop)
            {
                LetGoWindowKeysLocked(window_keys, alt_held);
            }
            else if (ev.is_release && ev.code != kKeyNone)
            {
                PostKeyUpLocked(window_keys.Release(vk ? vk : static_cast<duetos::u16>(ev.code)), alt_held);
            }
            CompositorUnlock();
        }
        if (ev.is_release || ev.code == kKeyNone)
        {
            if (!auth_screen_active && (ev.modifiers & kKeyModAlt) == 0 && duetos::drivers::video::AltTabHudIsOpen())
            {
                duetos::drivers::video::CompositorLock();
                if (duetos::drivers::video::AltTabHudIsOpen())
                {
                    const auto switched = duetos::drivers::video::AltTabHudCommitSelection();
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                    SerialWrite("[ui] alt-tab commit window=");
                    SerialWriteHex(switched);
                    SerialWrite("\n");
                }
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
            continue;
        }

        // Software auto-repeat suppression — VirtualBox ONLY (see the
        // declaration block above for the full rationale / why hardware +
        // time-window approaches don't work under VirtualBox, and why
        // running this anywhere else drops genuine fast keystrokes, F-002).
        // On QEMU / KVM / VMware / real HW the 0xF3 typematic command
        // already disables host auto-repeat, so every press here is real.
        if (vbox_auto_repeat)
        {
            const duetos::u64 now_ns = duetos::time::MonotonicNs();
            // Already eating an auto-repeat run for this key: keep
            // eating until it changes key or goes idle.
            if (repeat_run_code != kKeyNone && ev.code == repeat_run_code && (now_ns - repeat_run_ns) < kRunBreakNs)
            {
                repeat_run_ns = now_ns;
                continue;
            }
            repeat_run_code = kKeyNone;
            // Detect the start of a run: this key was just released
            // (kRepeatGapNs ago or less) and re-pressed — a gap no
            // human achieves, so it is the emulator's host-driven
            // auto-repeat. Eat this press and enter run mode.
            if (ev.code == last_press_code && ev.code == last_release_code && (now_ns - last_release_ns) < kRepeatGapNs)
            {
                repeat_run_code = ev.code;
                repeat_run_ns = now_ns;
                // One line per run start (not per suppressed repeat) so a
                // VBox log shows the fix engaging without flooding.
                KLOG_DEBUG_V("input/kbd", "auto-repeat run suppressed; code", static_cast<duetos::u64>(ev.code));
                continue;
            }
            last_press_code = ev.code;
        }

        const bool alt = (ev.modifiers & kKeyModAlt) != 0;
        const bool ctrl = (ev.modifiers & kKeyModCtrl) != 0;
        const bool shift = (ev.modifiers & kKeyModShift) != 0;
        const bool meta = (ev.modifiers & kKeyModMeta) != 0;
        // Publish for non-kbd consumers (wheel handlers etc.)
        // so a Ctrl+wheel gesture can be detected without a
        // race against the kbd ring's own state. Suppress during
        // login / SAK screens so auth modifier state is never exposed.
        if (!auth_screen_active)
            duetos::drivers::video::WindowSetModifierState(ev.modifiers);
        bool dirty = false;

        // Ctrl+Shift+Esc — the Privileged-Origin kill switch (spec §13.5).
        // Highest-priority chord, handled here in the kernel input path (NOT
        // by the page), so a malicious armed page can never swallow it. It
        // atomically revokes ALL armed privilege (today: the browser's tab)
        // and is a no-op when nothing is armed. The `continue` is load-
        // bearing: the Start-menu toggle below matches `ctrl && !alt && Esc`
        // WITHOUT excluding shift, so without this earlier handler the chord
        // would fall through and open the Start menu instead.
        if (ctrl && shift && !alt && ev.code == kKeyEsc && !ev.is_release)
        {
            duetos::apps::browser::BrowserPrivKillSwitch();
            SerialWrite("[ui] ctrl+shift+esc privileged kill switch\n");
            continue;
        }

        // Login gate takes absolute priority — while a
        // session isn't open, EVERY keystroke is an auth
        // input. Modifier-held shortcuts (Ctrl+Alt+T, Alt+Tab,
        // ^C) are ignored here so a user can't side-step the
        // prompt by opening a window manager shortcut. The
        // gate draws its own framebuffer output; we bracket
        // with CompositorLock so it races neither the ui-
        // ticker nor the mouse reader.
        if (duetos::core::LoginIsActive())
        {
            // Ctrl+Alt+S on a LOCKED gate is the "switch user"
            // affordance: clears the lock, logs the locker out,
            // re-opens the gate so any account can sign in.
            // Available only while locked — on a fresh boot
            // (LoginIsActive but !LoginIsLocked) the chord
            // routes into LoginFeedKey along with everything
            // else.
            if (ctrl && alt && duetos::core::LoginIsLocked() && (ev.code == 's' || ev.code == 'S'))
            {
                duetos::drivers::video::CompositorLock();
                duetos::core::LoginSwitchUser();
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
            duetos::drivers::video::CompositorLock();
            const bool still_active = duetos::core::LoginFeedKey(ev.code);
            if (!still_active)
            {
                // Login succeeded — wipe the login panel and
                // paint the full desktop (or TTY) underneath.
                // Drop a one-line orientation banner into the
                // console too, so a fresh user sees something
                // pointing at the discovery surface (Start
                // menu + F1) before the bare "duetos>" prompt.
                duetos::drivers::video::ConsoleWriteln("");
                duetos::drivers::video::ConsoleWriteln(
                    "WELCOME TO DUETOS. CLICK [START] OR PRESS F1 FOR A SHORTCUT REFERENCE.");
                const bool is_tty =
                    (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty);
                if (is_tty)
                {
                    duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
                }
                else
                {
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                // First-run welcome toast. One-shot per boot
                // (the static gate fires only on the first
                // post-login transition); a longer TTL than
                // the default so a new user reads it before
                // it decays. Skipped in TTY mode where there
                // are no toasts.
                static bool s_welcome_shown = false;
                if (!is_tty && !s_welcome_shown)
                {
                    s_welcome_shown = true;
                    duetos::drivers::video::NotifyShowFor("Welcome to DuetOS - press F1 for shortcuts", 8);
                }
            }
            duetos::drivers::video::CompositorUnlock();
            // The gate came down. A dialog it cancelled when it came up still
            // owes its opener the Cancel callback: run it now, so the notice
            // about the closed box shows on the desktop the user returns to
            // and not beside whatever their next key opens.
            if (!still_active && DrainResolvedDialogOnItsLine() &&
                duetos::drivers::video::GetDisplayMode() != duetos::drivers::video::DisplayMode::Tty)
            {
                duetos::drivers::video::CompositorLock();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
            }
            continue;
        }

        // A dialog the sign-in gate or a desktop handover cancelled still owes
        // its opener the Cancel callback. The mouse reader runs it on its next
        // packet; this covers a desk where only the keyboard is used. No lock
        // is held here, and nothing is pending on almost every key.
        (void)DrainResolvedDialogOnItsLine();

        // Whose key this is: the topmost surface that takes keys
        // (overlay_order.h). Each block below acts only for its own surface,
        // and what an overlay's block does not take ends at the chord gate
        // after them. Read without the lock: the blocks look again under it.
        using duetos::drivers::video::OverlaySurface;
        const OverlaySurface keys = duetos::drivers::video::OverlayKeyboardOwner();
        if (duetos::drivers::video::OverlayTakesScreen(keys) && keys != OverlaySurface::Tty)
        {
            // A guard or elevation prompt reads its own keys.
            continue;
        }

        // DnD active: Esc cancels the drag, every other
        // key is consumed silently so a stray keypress
        // doesn't bleed through.
        if (keys == OverlaySurface::DragSession && duetos::drivers::video::DndIsActive())
        {
            duetos::drivers::video::CompositorLock();
            if (ev.code == kKeyEsc)
            {
                duetos::drivers::video::DndCancel();
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }

        // Modal-input session (window Move / Size). Esc
        // cancels and restores the anchor; everything else
        // is consumed silently so a stray key doesn't bleed
        // through to apps.
        if (keys == OverlaySurface::DragSession)
        {
            duetos::drivers::video::CompositorLock();
            if (ev.code == kKeyEsc)
            {
                duetos::drivers::video::ModalInputOnCancel();
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }

        // Esc during a snap-zone hover preview clears the
        // preview without affecting the in-flight drag-move —
        // the user keeps holding LMB, the translucent target
        // overlay vanishes, and a subsequent release commits
        // the window at the cursor position (no snap). Re-check
        // under CompositorLock() in case mouse release cleared it
        // concurrently.
        if (ev.code == kKeyEsc && !ev.is_release &&
            duetos::drivers::video::SnapPreviewArmed() != duetos::drivers::video::SnapZone::None)
        {
            duetos::drivers::video::CompositorLock();
            const bool still_armed =
                duetos::drivers::video::SnapPreviewArmed() != duetos::drivers::video::SnapZone::None;
            if (still_armed)
            {
                duetos::drivers::video::SnapPreviewArm(duetos::drivers::video::SnapZone::None);
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            if (still_armed)
            {
                continue;
            }
        }

        // Modal-dialog gate: when a MessageBox / InputBox is
        // up, route every keystroke into the dialog and skip
        // every downstream branch (menus, shortcuts, app
        // routing). The dialog consumes Enter / Esc, edits an
        // InputBox buffer on printable chars, and resolves
        // its callback when the user picks a button. Keeps
        // the modal contract simple: while a dialog is open,
        // nothing else hears keys. A chord is not an answer: Ctrl+Esc does
        // not cancel, Win+E types no letter. Two pass and are handled further
        // down: Ctrl+Alt+O shows the on-screen keyboard, the only way to
        // answer the box on a desk without a hardware keyboard, and Ctrl+Alt+K
        // locks the screen, which an open box must not prevent (the lock
        // cancels the box).
        const bool passes_dialog =
            ctrl && alt && !shift && !meta && (ev.code == 'o' || ev.code == 'O' || ev.code == 'k' || ev.code == 'K');
        if (keys == OverlaySurface::Dialog && (ctrl || alt || meta) && !passes_dialog)
        {
            continue;
        }
        if (keys == OverlaySurface::Dialog && !passes_dialog)
        {
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::DialogFeedKey(static_cast<duetos::u16>(ev.code), ev.is_release, ev.modifiers);
            if (ev.code == kKeyEnter)
            {
                duetos::drivers::video::DialogFeedChar('\n');
            }
            else if (ev.code == kKeyBackspace)
            {
                duetos::drivers::video::DialogFeedChar(0x08);
            }
            else if (ev.code >= 0x20 && ev.code <= 0x7E)
            {
                duetos::drivers::video::DialogFeedChar(static_cast<char>(ev.code));
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            // Fire any resolved dialog callback OUTSIDE the
            // compositor lock — it may do FAT32 I/O, and nesting
            // fat32 under compositor is the compositor<->fat32
            // lockdep cycle this defers to break.
            if (DrainResolvedDialogOnItsLine())
            {
                duetos::drivers::video::CompositorLock();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
            }
            continue;
        }

        // Aurora Alt+Tab HUD navigation: modal keyboard focus while open.
        if (keys == OverlaySurface::AltTabHud)
        {
            duetos::drivers::video::CompositorLock();
            if (!duetos::drivers::video::AltTabHudIsOpen())
            {
                duetos::drivers::video::CompositorUnlock();
            }
            else
            {
                if (ev.code == kKeyEsc)
                {
                    duetos::drivers::video::AltTabHudClose();
                    SerialWrite("[ui] alt-tab cancel\n");
                }
                else if (ev.code == kKeyEnter)
                {
                    const auto chosen = duetos::drivers::video::AltTabHudCommitSelection();
                    SerialWrite("[ui] alt-tab enter window=");
                    SerialWriteHex(chosen);
                    SerialWrite("\n");
                }
                else if (ev.code == kKeyTab)
                {
                    duetos::drivers::video::AltTabHudStep(shift ? -1 : 1);
                }
                else if (ev.code == kKeyArrowRight || ev.code == kKeyArrowDown)
                {
                    duetos::drivers::video::AltTabHudStep(1);
                }
                else if (ev.code == kKeyArrowLeft || ev.code == kKeyArrowUp)
                {
                    duetos::drivers::video::AltTabHudStep(-1);
                }
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
        }

        // Aurora Quick-Search / Command Palette modal keyboard capture:
        // Ctrl+Space toggles closed; non-modified keys filter, navigate,
        // activate (Enter), or dismiss (Esc) cleanly. Pending actions execute
        // outside CompositorLock() so FAT32/session-save work never nests.
        if (keys == OverlaySurface::QuickLauncher)
        {
            if (((ctrl && !alt) || (alt && !ctrl)) && !shift && !meta && ev.code == ' ')
            {
                duetos::drivers::video::CompositorLock();
                const bool still_open = duetos::drivers::video::QuickLauncherIsOpen();
                if (still_open)
                {
                    duetos::drivers::video::QuickLauncherClose();
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                duetos::drivers::video::CompositorUnlock();
                if (still_open)
                {
                    SerialWrite("[ui] quick-launcher close (^Space/Alt+Space)\n");
                    continue;
                }
            }
            else if (!ctrl && !alt && !meta)
            {
                duetos::drivers::video::CompositorLock();
                if (!duetos::drivers::video::QuickLauncherIsOpen())
                {
                    duetos::drivers::video::CompositorUnlock();
                }
                else
                {
                    bool consumed =
                        duetos::drivers::video::QuickLauncherFeedKey(static_cast<duetos::u16>(ev.code), ev.modifiers);
                    if (!consumed && ev.code >= 0x20 && ev.code <= 0x7E)
                    {
                        consumed = duetos::drivers::video::QuickLauncherFeedChar(static_cast<char>(ev.code));
                    }
                    const duetos::drivers::video::QuickLaunchAction pending_action =
                        duetos::drivers::video::QuickLauncherTakePendingAction();
                    const bool pending_remote = duetos::drivers::video::QuickLauncherNeedsRemoteLine();
                    if (consumed || pending_action.IsValid() || !duetos::drivers::video::QuickLauncherIsOpen())
                    {
                        duetos::drivers::video::CursorHide();
                        duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                        duetos::drivers::video::CursorShow();
                    }
                    duetos::drivers::video::CompositorUnlock();
                    if (pending_action.IsValid())
                    {
                        ExecuteQuickLaunchActionOnItsLine(pending_action, pending_remote);
                    }
                    continue;
                }
            }
        }

        // Aero Two-Column Start Menu keyboard navigation & type-to-filter.
        if (keys == OverlaySurface::AeroStart && !ctrl && !alt && !meta)
        {
            duetos::drivers::video::CompositorLock();
            if (!duetos::drivers::video::AeroStartMenuIsOpen())
            {
                duetos::drivers::video::CompositorUnlock();
            }
            else
            {
                bool consumed = duetos::drivers::video::AeroStartMenuFeedKey(static_cast<duetos::u16>(ev.code));
                if (!consumed && ev.code >= 0x20 && ev.code <= 0x7E)
                {
                    consumed = duetos::drivers::video::AeroStartMenuFeedChar(static_cast<char>(ev.code));
                }
                const auto pending = duetos::drivers::video::AeroStartMenuTakePendingAction();
                const bool pending_remote = duetos::drivers::video::AeroStartMenuNeedsRemoteLine();
                if (consumed || pending.IsValid() || !duetos::drivers::video::AeroStartMenuIsOpen())
                {
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                duetos::drivers::video::CompositorUnlock();
                if (pending.IsValid())
                {
                    ExecuteAeroStartActionOnItsLine(pending, pending_remote);
                }
                continue;
            }
        }

        // Duet start menu: the search field has the keyboard for as long as
        // the menu is open. Typing filters, arrows and Tab move, Enter
        // activates, Esc closes. The action is a QuickLaunchAction and runs
        // through the same executor and line rule as the launcher's.
        if (keys == OverlaySurface::DuetStart && !ctrl && !alt && !meta)
        {
            duetos::drivers::video::CompositorLock();
            if (!duetos::drivers::video::DuetStartMenuIsOpen())
            {
                duetos::drivers::video::CompositorUnlock();
            }
            else
            {
                bool consumed =
                    duetos::drivers::video::DuetStartMenuFeedKey(static_cast<duetos::u16>(ev.code), ev.modifiers);
                if (!consumed && ev.code >= 0x20 && ev.code <= 0x7E)
                {
                    consumed = duetos::drivers::video::DuetStartMenuFeedChar(static_cast<char>(ev.code));
                }
                const duetos::drivers::video::QuickLaunchAction pending =
                    duetos::drivers::video::DuetStartMenuTakePendingAction();
                const bool pending_remote = duetos::drivers::video::DuetStartMenuNeedsRemoteLine();
                if (consumed || pending.IsValid() || !duetos::drivers::video::DuetStartMenuIsOpen())
                {
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                duetos::drivers::video::CompositorUnlock();
                if (pending.IsValid())
                {
                    ExecuteQuickLaunchActionOnItsLine(pending, pending_remote);
                }
                continue;
            }
        }

        // Win+` Quake Shell Dropdown active key capture (toggles off on Win+` or Esc).
        if (keys == OverlaySurface::QuakeShell)
        {
            if (ctrl && !alt && !shift && !meta && (ev.code == 'c' || ev.code == 'C'))
            {
                // The console's own interrupt, not "copy" in the window under it.
                duetos::core::ShellInterruptLine();
                SerialWrite("[ui] ^C console\n");
                continue;
            }
            if (meta && !alt && !ctrl && (ev.code == '`' || ev.code == '~'))
            {
                duetos::drivers::video::CompositorLock();
                duetos::drivers::video::QuakeShellToggle();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
            if (!ctrl && !alt && !meta)
            {
                if (ev.code == kKeyEnter)
                {
                    // Submit outside CompositorLock() so shell commands like
                    // `theme duetaero` (ApplyThemeAndRepaint -> CompositorLock)
                    // never self-deadlock.
                    (void)duetos::apps::terminal::TerminalFeedCharDirect('\n');
                    duetos::drivers::video::CompositorLock();
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                    duetos::drivers::video::CompositorUnlock();
                    continue;
                }
                duetos::drivers::video::CompositorLock();
                bool consumed =
                    duetos::drivers::video::QuakeShellFeedKey(static_cast<duetos::u16>(ev.code), ev.modifiers);
                if (!consumed && ev.code == kKeyBackspace)
                {
                    consumed = duetos::drivers::video::QuakeShellFeedChar(static_cast<char>(0x08));
                }
                else if (!consumed && ev.code >= 0x20 && ev.code <= 0x7E)
                {
                    consumed = duetos::drivers::video::QuakeShellFeedChar(static_cast<char>(ev.code));
                }
                if (consumed || !duetos::drivers::video::QuakeShellIsTargetOpen())
                {
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                duetos::drivers::video::CompositorUnlock();
                if (consumed)
                {
                    continue;
                }
            }
        }

        // The flyouts and the top strip's drop-down take the keyboard while
        // they are up, as the user expects of what they just opened: Esc
        // closes them, and no key reaches the window below.
        if (!ctrl && !alt && !meta && ev.code == kKeyEsc &&
            (keys == OverlaySurface::Calendar || keys == OverlaySurface::NetPanel ||
             keys == OverlaySurface::VolumeFlyout || keys == OverlaySurface::TrayFlyout ||
             keys == OverlaySurface::TopStripMenu))
        {
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::TopStripCloseMenu();
            (void)CloseFlyoutsExceptLocked(OverlaySurface::Desktop);
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] flyout close (esc)\n");
            continue;
        }

        // Menu navigation: when a context / start menu is
        // open, arrow keys move the highlight, Enter activates
        // the hovered item, Esc closes, Right opens a submenu,
        // Left closes a submenu (or the whole menu at root).
        // Done before app shortcuts so the menu's modal UX
        // wins over per-app focus. Skipped on modifier-held
        // chords so Ctrl+C / Alt+Tab still reach the global
        // shortcuts below.
        if (keys == OverlaySurface::PopupMenu && !ctrl && !alt)
        {
            duetos::drivers::video::CompositorLock();
            // Capture context BEFORE feeding the key — Esc /
            // Left at the root close the menu and reset
            // MenuContext to 0, but we need the original ctx
            // to know whether to wake a TrackPopupMenu syscall.
            const duetos::u32 ctx_before = duetos::drivers::video::MenuContext();
            const duetos::u32 window_identity_before = duetos::drivers::video::MenuWindowIdentity();
            const duetos::u32 fired = duetos::drivers::video::MenuFeedKey(static_cast<duetos::u16>(ev.code));
            const bool menu_remote = duetos::drivers::video::MenuNeedsRemoteLine();
            const bool still_open = duetos::drivers::video::MenuIsOpen();
            if (fired != 0)
            {
                // The dispatch delivers the pick; a plain close reports "cancel".
                duetos::drivers::video::MenuCloseAfterPick();
                DispatchBootMenuActionOnItsLine(fired, ctx_before, window_identity_before, menu_remote);
            }
            else if (!still_open && ctx_before == duetos::subsystems::win32::kTrackPopupSentinelCtx)
            {
                // Esc / Left-at-root closed the popup without
                // firing — wake the syscall with cancel.
                duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }

        // Chord gate. While an overlay has the keyboard, only the shell's own
        // chords go on (anything with Win or Ctrl+Alt, Ctrl+Esc, Ctrl+Space,
        // Alt+Space, Alt+Tab). Most close or replace the overlay.
        // Some change what is under it (the theme, the taskbar, the workspace)
        // and leave it open. The rest act on the active window (Ctrl+X, Ctrl+S,
        // Alt+F4, F1, plain typing), which is not what the user is looking at.
        if (keys != OverlaySurface::Desktop && keys != OverlaySurface::Tty)
        {
            const bool shell_chord = meta || (ctrl && alt) || (ctrl && (ev.code == kKeyEsc || ev.code == ' ')) ||
                                     (alt && (ev.code == ' ' || ev.code == kKeyTab));
            if (!shell_chord)
            {
                continue;
            }
        }
        // Text mode shows the console alone. Plain keys are its own and so is
        // Ctrl+C. Of the chords only those go on whose effect is on the screen
        // there: leave text mode, lock, pick the console, brightness, a
        // picture, the theme. The rest are for windows, panels and workspaces,
        // and would act where nobody can see it.
        if (keys == OverlaySurface::Tty)
        {
            if (ctrl && !alt && !shift && !meta && (ev.code == 'c' || ev.code == 'C'))
            {
                // Like the plain keys below: for the user's shell while it has
                // the console, else for the kernel's.
                if (duetos::core::ProcessFeedStdinFocusChar('\x03'))
                    duetos::core::ShellInterrupt();
                else
                    duetos::core::ShellInterruptLine();
                SerialWrite("[ui] ^C console\n");
                continue;
            }
            const bool notice_history =
                ctrl && shift && !alt && !meta && (ev.code == 'n' || ev.code == 'N'); // printed there
            const bool text_mode_chord =
                ctrl && alt && !meta &&
                (ev.code == 't' || ev.code == 'T' || ev.code == 'k' || ev.code == 'K' || ev.code == kKeyF1 ||
                 ev.code == kKeyF2 || ev.code == kKeyF5 || ev.code == kKeyF6 || ev.code == 'p' || ev.code == 'P' ||
                 ev.code == 'y' || ev.code == 'Y' || (ev.code >= '1' && ev.code <= '9'));
            if ((ctrl || alt || meta || ev.code == kKeyF3) && !notice_history && !text_mode_chord)
            {
                continue;
            }
        }

        // Ctrl+C / Ctrl+X / Ctrl+V in the Files disk view - copy / cut /
        // paste the selected file. Active-window gated and only consumed
        // when Files handles it (disk view), so every other window keeps
        // its own meaning for these keys. The paste itself runs on the
        // Files worker, not here.
        if (ctrl && !alt && !shift &&
            (ev.code == 'c' || ev.code == 'C' || ev.code == 'x' || ev.code == 'X' || ev.code == 'v' || ev.code == 'V'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            bool handled = false;
            const bool paste = ev.code == 'v' || ev.code == 'V';
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::files::FilesWindow())
            {
                handled = paste ? duetos::apps::files::FilesPaste()
                                : duetos::apps::files::FilesCopySelection(ev.code == 'x' || ev.code == 'X');
            }
            if (handled)
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            if (handled)
            {
                SerialWrite(paste ? "[ui] ^V files paste\n" : "[ui] ^C/^X files clip\n");
                continue;
            }
        }

        // Ctrl+C in the Browser copies (the address-bar selection, or the
        // page address) and must not interrupt the kernel shell.
        if (ctrl && !alt && !shift && (ev.code == 'c' || ev.code == 'C'))
        {
            duetos::drivers::video::CompositorLock();
            if (duetos::core::CtrlCTargetNow() == duetos::core::CtrlCTarget::Browser)
            {
                duetos::apps::browser::BrowserFeedKey(static_cast<duetos::u16>(ev.code), ev.modifiers);
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] ^C browser copy\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+C latches the shell interrupt flag, for a command
        // on another task: one that runs on this task finds its
        // Ctrl+C itself (KbdReaderInterruptPoll). No
        // DesktopCompose here — the long-running command
        // holding the shell will notice next time it polls.
        // When the terminal is focused and no command is running
        // (idle prompt), ShellInterruptLine also clears the current
        // input line and draws a fresh prompt (readline-style).
        // Skipped entirely if Alt is also held (that's a
        // different shortcut like Ctrl+Alt+T) or if Shift is
        // held (Ctrl+Shift+C is the terminal viewport-copy
        // shortcut handled separately below).
        if (ctrl && !alt && !shift && (ev.code == 'c' || ev.code == 'C'))
        {
            // If the active window is Notes, treat Ctrl+C as
            // "copy entire buffer to the kernel clipboard" so
            // a fresh user can hand text off to a Win32 PE
            // that calls GetClipboardData. Falls through to
            // the shell interrupt only when Notes isn't the
            // active window — preserves the established
            // ^C-aborts-shell-command behaviour.
            duetos::drivers::video::CompositorLock();
            const duetos::core::CtrlCTarget target = duetos::core::CtrlCTargetNow();
            const bool notes_focused = target == duetos::core::CtrlCTarget::Notes;
            const bool terminal_focused = target == duetos::core::CtrlCTarget::Terminal;
            // A window owned by a ring-3 process gets the chord itself
            // (WM_KEYDOWN 'C' with Ctrl held): a terminal emulator turns
            // it into ETX for its PTY, a Win32 app into "copy". The
            // kernel shell is not what the user is talking to.
            const bool ring3_focused = target == duetos::core::CtrlCTarget::Process;
            duetos::drivers::video::CompositorUnlock();
            if (notes_focused)
            {
                duetos::apps::notes::NotesCopyToClipboard();
                NotifyShowKindSafe("copied to clipboard", duetos::drivers::video::NotifyKind::Info);
                SerialWrite("[ui] ^C copy notes -> clipboard\n");
                continue;
            }
            if (!ring3_focused)
            {
                if (terminal_focused)
                {
                    // ShellInterruptLine: clears the typed line, prints
                    // "^C", and redraws the prompt — readline-style. It
                    // also latches g_interrupt for a command that another
                    // task (COM1) is running.
                    duetos::core::ShellInterruptLine();
                    SerialWrite("[ui] ^C line-cancel\n");
                }
                else
                {
                    duetos::core::ShellInterrupt();
                    SerialWrite("[ui] ^C\n");
                }
                continue;
            }
            // Ring-3 window focused: no `continue`. No later chord claims
            // plain Ctrl+C, so the event reaches the PE-routed block below
            // and is posted like every other Ctrl chord: WM_KEYDOWN 'C' and
            // WM_CHAR 'c', with VK_CONTROL down in the key-state table.
            SerialWrite("[ui] ^C -> ring-3 window\n");
        }
        // Ctrl+Shift+V — rotate the clipboard history one step.
        // Bring the most recently displaced clip back to the
        // active slot; the previous active gets pushed onto
        // the history ring so a second rotate cycles back.
        // Bound globally so a user can roll the clipboard from
        // any focus context, then Ctrl+V into Notes.
        if (ctrl && shift && !alt && (ev.code == 'v' || ev.code == 'V'))
        {
            duetos::drivers::video::CompositorLock();
            const bool ok = duetos::drivers::video::WindowClipboardHistoryRotate();
            duetos::drivers::video::CompositorUnlock();
            if (ok)
            {
                char preview[48];
                const duetos::u32 n = duetos::drivers::video::WindowClipboardGetText(preview, sizeof(preview));
                char toast[80];
                duetos::u32 o = 0;
                const char* prefix = "clip: ";
                for (duetos::u32 k = 0; prefix[k] != '\0' && o + 1 < sizeof(toast); ++k)
                    toast[o++] = prefix[k];
                duetos::u32 take = n;
                if (take > sizeof(toast) - o - 4)
                    take = sizeof(toast) - o - 4;
                for (duetos::u32 k = 0; k < take; ++k)
                    toast[o++] = preview[k];
                if (n > take)
                {
                    toast[o++] = '.';
                    toast[o++] = '.';
                    toast[o++] = '.';
                }
                toast[o] = '\0';
                NotifyShowKindSafe(toast, duetos::drivers::video::NotifyKind::Info);
            }
            else
            {
                NotifyShowKindSafe("clip history empty", duetos::drivers::video::NotifyKind::Info);
            }
            SerialWrite("[ui] ^+V clipboard rotate\n");
            continue;
        }
        // Ctrl+Shift+C — when the terminal window is active, copy
        // its currently visible viewport to the clipboard. This is
        // the substitute for drag-selection while the widget layer
        // lacks an in-content mouse-press hook: scroll back via
        // PgUp / wheel to whatever output you want, then Ctrl+Shift+C
        // grabs it. No-op anywhere else (the shell's ^C path is
        // !shift above; ^Shift+C here is unambiguous).
        if (ctrl && shift && !alt && (ev.code == 'c' || ev.code == 'C'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::terminal::TerminalWindow())
            {
                duetos::apps::terminal::TerminalCopyVisibleViewport();
                duetos::drivers::video::CompositorUnlock();
                NotifyShowKindSafe("copied viewport to clipboard", duetos::drivers::video::NotifyKind::Info);
                SerialWrite("[ui] ^+C terminal copy viewport\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }
        // Ctrl+V — paste the kernel clipboard into Notes when
        // Notes is the active window. No-op anywhere else
        // (the shell doesn't support paste yet, calculator /
        // files / settings don't accept arbitrary text).
        if (ctrl && !alt && (ev.code == 'v' || ev.code == 'V'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                const duetos::u32 n = duetos::apps::notes::NotesPasteFromClipboard();
                duetos::drivers::video::CompositorUnlock();
                if (n > 0)
                {
                    NotifyShowKindSafe("pasted from clipboard", duetos::drivers::video::NotifyKind::Info);
                }
                SerialWrite("[ui] ^V paste -> notes\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+S — persist Notes / Calendar to the FAT32 root.
        // Active-window-gated: Notes -> the user's own
        // NOTES/<8 hex>.TXT, Calendar -> CALENDAR/<8 hex>.TXT. Anywhere else this chord is unbound.
        if (ctrl && !alt && (ev.code == 's' || ev.code == 'S'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                // Toasts saved / read-only / failed, or opens the Overwrite
                // dialog for an opened file or a lossy load (then false here).
                const bool ok = duetos::apps::notes::NotesSaveAndAnnounce();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite(ok ? "[ui] ^S notes saved\n" : "[ui] ^S notes not saved (asked, refused or failed)\n");
                continue;
            }
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::calendar::CalendarWindow())
            {
                const bool ok = duetos::apps::calendar::CalendarSave();
                duetos::apps::calendar::CalendarAnnounceSave(ok);
                duetos::drivers::video::CompositorUnlock();
                SerialWrite(ok ? "[ui] ^S calendar saved\n" : "[ui] ^S calendar save FAILED\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+A — Notes select-all. Active-window-gated.
        if (ctrl && !alt && (ev.code == 'a' || ev.code == 'A'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                duetos::apps::notes::NotesSelectAll();
                duetos::drivers::video::CompositorUnlock();
                NotifyShowKindSafe("notes: selected all", duetos::drivers::video::NotifyKind::Info);
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+G — Notes goto-line. Opens an InputBox that
        // takes a 1-based line number; the callback parses
        // and calls NotesGotoLine. Active-window-gated.
        if (ctrl && !alt && (ev.code == 'g' || ev.code == 'G'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            const bool is_notes =
                active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow();
            if (is_notes)
            {
                duetos::drivers::video::InputBoxOpen(
                    "GO TO LINE", "Line:", "1",
                    [](duetos::drivers::video::DialogResult r, const char* text, void*)
                    {
                        if (r != duetos::drivers::video::DialogResult::Ok || text == nullptr)
                            return;
                        duetos::u32 v = 0;
                        for (duetos::u32 i = 0; text[i] != '\0'; ++i)
                        {
                            if (text[i] < '0' || text[i] > '9')
                                return;
                            v = v * 10 + static_cast<duetos::u32>(text[i] - '0');
                        }
                        duetos::drivers::video::CompositorLock();
                        duetos::apps::notes::NotesGotoLine(v);
                        duetos::drivers::video::CompositorUnlock();
                    },
                    nullptr);
                // Paint the box now: it has the keys from this moment on.
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+F — toggle the inline non-blocking Find bar in Notes, or
        // focus the live incremental filename filter bar in Files.
        // Active-window gated.
        if (ctrl && !alt && !shift && (ev.code == 'f' || ev.code == 'F'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                duetos::apps::notes::NotesToggleFindBar();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] ^F notes toggle find bar\n");
                continue;
            }
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::files::FilesWindow())
            {
                duetos::apps::files::FilesFocusSearch();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] ^F files focus search\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+H — open the Notes Find-and-Replace flow. Two
        // chained InputBoxes: first asks for the search query,
        // second for the replacement. The intermediate query
        // is stashed in a static buffer because the dialog
        // callback fires after the keyboard event loop has
        // moved on. Active-window gated, like Ctrl+F.
        if (ctrl && !alt && (ev.code == 'h' || ev.code == 'H'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            const bool is_notes =
                active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow();
            if (is_notes)
            {
                static char pending_query[64];
                pending_query[0] = '\0';
                duetos::drivers::video::InputBoxOpen(
                    "REPLACE: FIND", "Find:", duetos::apps::notes::NotesFindQuery(),
                    [](duetos::drivers::video::DialogResult r, const char* text, void*)
                    {
                        if (r != duetos::drivers::video::DialogResult::Ok || text == nullptr || text[0] == '\0')
                            return;
                        duetos::u32 i = 0;
                        for (; i + 1 < sizeof(pending_query) && text[i] != '\0'; ++i)
                            pending_query[i] = text[i];
                        pending_query[i] = '\0';
                        duetos::drivers::video::InputBoxOpen(
                            "REPLACE: WITH", "Replace with:", "",
                            [](duetos::drivers::video::DialogResult r2, const char* repl, void*)
                            {
                                if (r2 != duetos::drivers::video::DialogResult::Ok)
                                    return;
                                duetos::drivers::video::CompositorLock();
                                const duetos::u32 n = duetos::apps::notes::NotesReplaceAll(pending_query, repl);
                                if (n == 0)
                                {
                                    duetos::drivers::video::NotifyShow("replace: no matches");
                                }
                                else
                                {
                                    char msg[40];
                                    duetos::u32 o = 0;
                                    const char* lead = "replace: ";
                                    for (duetos::u32 k = 0; lead[k] != '\0' && o + 1 < sizeof(msg); ++k)
                                        msg[o++] = lead[k];
                                    // Render n in decimal.
                                    char tmp[12];
                                    duetos::u32 nn = 0;
                                    duetos::u32 v = n;
                                    if (v == 0)
                                        tmp[nn++] = '0';
                                    else
                                        while (v > 0 && nn < sizeof(tmp))
                                        {
                                            tmp[nn++] = static_cast<char>('0' + (v % 10));
                                            v /= 10;
                                        }
                                    while (nn > 0 && o + 1 < sizeof(msg))
                                        msg[o++] = tmp[--nn];
                                    const char* tail = " match(es)";
                                    for (duetos::u32 k = 0; tail[k] != '\0' && o + 1 < sizeof(msg); ++k)
                                        msg[o++] = tail[k];
                                    msg[o] = '\0';
                                    duetos::drivers::video::NotifyShow(msg);
                                }
                                duetos::drivers::video::CompositorUnlock();
                            },
                            nullptr);
                    },
                    nullptr);
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // F3 — step to the next Notes find match. Same
        // active-window gate as Ctrl+F so the chord is
        // unbound elsewhere.
        if (!ctrl && !alt && ev.code == kKeyF3)
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                const bool ok = duetos::apps::notes::NotesFindNext();
                duetos::drivers::video::CompositorUnlock();
                NotifyShowKindSafe(ok ? "find: next match" : "find: no match",
                                   duetos::drivers::video::NotifyKind::Info);
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Alt+Left / Alt+Right — Browser back / forward. Web
        // convention. Active-window-gated so it doesn't shadow
        // any future window-manager bindings.
        if (alt && !ctrl && !shift && (ev.code == kKeyArrowLeft || ev.code == kKeyArrowRight))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::browser::BrowserWindow())
            {
                if (ev.code == kKeyArrowLeft)
                {
                    duetos::apps::browser::BrowserNavBack();
                    SerialWrite("[ui] alt+left browser back\n");
                }
                else
                {
                    duetos::apps::browser::BrowserNavForward();
                    SerialWrite("[ui] alt+right browser forward\n");
                }
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+Shift+N — dump the notification history ring
        // to the framebuffer console. The toast retention
        // ring (notify.cpp) keeps the last 16 distinct
        // toasts; without a viewer they stay invisible to a
        // user who blinked while one popped. Console dump
        // is the low-friction v1 surface; a dedicated
        // Notification Center app is a future slice.
        if (ctrl && shift && !alt && (ev.code == 'n' || ev.code == 'N'))
        {
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::ConsoleWriteln("");
            duetos::drivers::video::ConsoleWriteln("--- NOTIFICATION HISTORY (newest first) ---");
            const duetos::u32 n = duetos::drivers::video::NotifyHistoryCount();
            if (n == 0)
            {
                duetos::drivers::video::ConsoleWriteln("(empty)");
            }
            else
            {
                char line[duetos::drivers::video::kNotifyMaxText + 8];
                for (duetos::u32 i = 0; i < n; ++i)
                {
                    duetos::u32 o = 0;
                    line[o++] = '[';
                    if (i >= 10)
                        line[o++] = static_cast<char>('0' + (i / 10));
                    line[o++] = static_cast<char>('0' + (i % 10));
                    line[o++] = ']';
                    line[o++] = ' ';
                    const duetos::u32 cap_left = sizeof(line) - o;
                    const duetos::u32 wrote = duetos::drivers::video::NotifyHistoryGet(i, line + o, cap_left);
                    line[o + wrote] = '\0';
                    duetos::drivers::video::ConsoleWriteln(line);
                }
            }
            duetos::drivers::video::ConsoleWriteln("--- end of history ---");
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] ^+N notify history dump\n");
            continue;
        }

        // Ctrl+D — begin a DnD drag of the Files-app's
        // currently-selected row. Active-window-gated. Esc
        // cancels the drag via the modal-input / dialog
        // Esc paths.
        if (ctrl && !alt && !shift && (ev.code == 'd' || ev.code == 'D'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::files::FilesWindow())
            {
                duetos::apps::files::FilesBeginDragSelection();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] ^D begin files drag\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+L — focus the Browser URL bar or clear the visible Terminal
        // screen (standard browser / shell convention). Active-window gated.
        if (ctrl && !alt && !shift && (ev.code == 'l' || ev.code == 'L'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::browser::BrowserWindow())
            {
                duetos::apps::browser::BrowserFeedKey(static_cast<duetos::u16>(ev.code), ev.modifiers);
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] ^L browser focus url\n");
                continue;
            }
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::terminal::TerminalWindow())
            {
                duetos::apps::terminal::TerminalClearScreen();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] ^L terminal clear\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Browser multi-tab, reload & Library shortcuts: Ctrl+T (new tab),
        // Ctrl+W (close tab), Ctrl+Tab / Ctrl+Shift+Tab (cycle tabs),
        // Ctrl+R (reload), Ctrl+B (Bookmarks), Ctrl+H (History),
        // Ctrl+J (Downloads). Active-window gated to Browser.
        if (ctrl && !alt &&
            ((!shift && (ev.code == 't' || ev.code == 'T' || ev.code == 'w' || ev.code == 'W' || ev.code == 'r' ||
                         ev.code == 'R' || ev.code == 'b' || ev.code == 'B' || ev.code == 'h' || ev.code == 'H' ||
                         ev.code == 'j' || ev.code == 'J')) ||
             ev.code == kKeyTab))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::browser::BrowserWindow())
            {
                const bool handled =
                    duetos::apps::browser::BrowserFeedKey(static_cast<duetos::u16>(ev.code), ev.modifiers);
                if (handled)
                {
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                    duetos::drivers::video::CompositorUnlock();
                    continue;
                }
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+Z — undo the last Notes edit. Pops one frame
        // off the 16-entry undo ring (with 250 ms coalesce so
        // typing a word counts as one undoable step). Active-
        // window-gated.
        if (ctrl && !alt && !shift && (ev.code == 'z' || ev.code == 'Z'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                const bool ok = duetos::apps::notes::NotesUndo();
                duetos::drivers::video::CompositorUnlock();
                NotifyShowKindSafe(ok ? "undo" : "nothing to undo", duetos::drivers::video::NotifyKind::Info);
                SerialWrite(ok ? "[ui] ^Z undo notes\n" : "[ui] ^Z notes undo (empty)\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+O - replace the Notes buffer with the desktop user's own
        // document (NOTES/<8 hex>.TXT). Active-window-gated. Notes asks
        // (Discard / Cancel) before replacing unsaved edits, pushes the
        // replaced buffer onto its undo ring and toasts the outcome.
        if (ctrl && !alt && (ev.code == 'o' || ev.code == 'O'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                const bool ok = duetos::apps::notes::NotesLoad();
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite(ok ? "[ui] ^O notes loaded\n" : "[ui] ^O notes not loaded (failed or asking)\n");
                continue;
            }
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::calendar::CalendarWindow())
            {
                const bool ok = duetos::apps::calendar::CalendarLoad();
                duetos::drivers::video::CompositorUnlock();
                NotifyShowKindSafe(ok ? "calendar loaded" : "calendar load failed",
                                   ok ? duetos::drivers::video::NotifyKind::Success
                                      : duetos::drivers::video::NotifyKind::Error);
                SerialWrite(ok ? "[ui] ^O calendar loaded\n" : "[ui] ^O calendar load FAILED\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // Ctrl+N — start a fresh blank Notes document (the
        // everyday "new file"). !shift so it doesn't collide
        // with Ctrl+Shift+N (notification-ring dump). Undoable
        // inside Notes, so no confirmation dialog is needed.
        if (ctrl && !alt && !shift && (ev.code == 'n' || ev.code == 'N'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid && active == duetos::apps::notes::NotesWindow())
            {
                duetos::apps::notes::NotesNew();
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] ^N notes new document\n");
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // F1 (no modifiers) dumps the user-facing keyboard +
        // shortcut reference into the desktop console. Tested
        // BEFORE the Ctrl+Alt+F1 console-flip handler — bare
        // F1 must not also flip consoles, and the modifier
        // gate makes the two paths mutually exclusive.
        if (!ctrl && !alt && ev.code == kKeyF1)
        {
            duetos::drivers::video::CompositorLock();
            // Raise the windowed Help reference; new users see
            // a persistent panel they can leave open. Falls
            // through to PrintShortcutHelp so the framebuffer
            // console scrollback also carries the same text. In
            // text mode that text is all: the window would come
            // up on the desktop nobody is looking at.
            const bool is_tty = (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty);
            const duetos::drivers::video::WindowHandle hh =
                duetos::drivers::video::ThemeRoleWindow(duetos::drivers::video::ThemeRole::Help);
            if (!is_tty && hh != duetos::drivers::video::kWindowInvalid)
            {
                duetos::drivers::video::WindowRaise(hh);
            }
            duetos::core::PrintShortcutHelp();
            if (is_tty)
            {
                duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
            }
            else
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] F1 help\n");
            continue;
        }

        // Ctrl+Alt+F1 / F2 flip the render target between
        // the shell and klog consoles. Same screen origin,
        // so the switch is in-place; each has its own
        // scrollback. Works in both desktop and TTY modes.
        if (ctrl && alt && (ev.code == kKeyF1 || ev.code == kKeyF2))
        {
            duetos::drivers::video::CompositorLock();
            if (ev.code == kKeyF1)
            {
                duetos::drivers::video::ConsoleSelectShell();
                SerialWrite("[ui] tty -> shell\n");
            }
            else
            {
                duetos::drivers::video::ConsoleSelectKlog();
                SerialWrite("[ui] tty -> klog\n");
            }
            const bool is_tty = (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty);
            if (is_tty)
            {
                duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
            }
            else
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            continue;
        }

        // Ctrl+Alt+F5 (dim) / Ctrl+Alt+F6 (brighten) — hardware ACPI
        // display backlight step. Runs ACPI AML outside CompositorLock()
        // so firmware evaluation never nests under the compositor mutex,
        // and reports honest status when ACPI _BCL is absent (e.g. QEMU).
        if (ctrl && alt && !shift && (ev.code == kKeyF5 || ev.code == kKeyF6))
        {
            const bool up = (ev.code == kKeyF6);
            duetos::u8 applied = duetos::drivers::power::kBacklightLevelUnknown;
            const auto res = up ? duetos::drivers::power::BacklightStepUp(&applied)
                                : duetos::drivers::power::BacklightStepDown(&applied);
            char toast[64];
            duetos::drivers::power::BacklightFormatActionMessage(res, applied, toast, sizeof(toast));
            const auto kind = (res == duetos::drivers::power::BacklightOpResult::Ok)
                                  ? duetos::drivers::video::NotifyKind::Info
                                  : ((res == duetos::drivers::power::BacklightOpResult::Unavailable)
                                         ? duetos::drivers::video::NotifyKind::Warning
                                         : duetos::drivers::video::NotifyKind::Error);
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::NotifyShowKind(toast, kind);
            const bool is_tty = (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty);
            if (is_tty)
            {
                duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
            }
            else
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] ");
            SerialWrite(toast);
            SerialWrite("\n");
            continue;
        }

        // Ctrl+Alt+C — center the currently active window inside the
        // desktop work area cleanly (clearing maximize/snap flags).
        if (ctrl && alt && !shift && (ev.code == 'c' || ev.code == 'C'))
        {
            duetos::drivers::video::CompositorLock();
            const duetos::drivers::video::WindowHandle active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid &&
                duetos::drivers::video::WindowCenterInWorkArea(active))
            {
                SerialWrite("[ui] center-window\n");
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            continue;
        }

        // Ctrl+Alt+Shift+C — toggle the framebuffer console region's
        // visibility on demand without shadowing Ctrl+Alt+C centering.
        if (ctrl && alt && shift && (ev.code == 'c' || ev.code == 'C'))
        {
            duetos::drivers::video::CompositorLock();
            const bool now_visible = !duetos::drivers::video::ConsoleIsPaintEnabled();
            duetos::drivers::video::ConsoleSetPaintEnabled(now_visible);
            SerialWrite(now_visible ? "[ui] console -> visible\n" : "[ui] console -> hidden\n");
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }

        // Ctrl+Alt+T flips between desktop and TTY mode. In
        // TTY mode the console fills the framebuffer with a
        // Linux-VT feel (black bg, console top-left); in
        // desktop mode the console docks back into the
        // windowed layout. The underlying char buffer is
        // shared, so scrollback survives the flip.
        if (ctrl && alt && (ev.code == 't' || ev.code == 'T'))
        {
            duetos::drivers::video::CompositorLock();
            const bool to_tty =
                (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Desktop);
            if (to_tty)
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::SetDisplayMode(duetos::drivers::video::DisplayMode::Tty);
                duetos::drivers::video::ConsoleSetOrigin(16, 16);
                duetos::drivers::video::ConsoleSetColours(
                    duetos::drivers::video::TextModeInk(duetos::drivers::video::ThemeCurrent().console_fg), 0x00000000);
                duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
            }
            else
            {
                duetos::drivers::video::SetDisplayMode(duetos::drivers::video::DisplayMode::Desktop);
                duetos::drivers::video::ConsoleSetOrigin(16, 400);
                duetos::drivers::video::ConsoleSetColours(duetos::drivers::video::ThemeCurrent().console_fg,
                                                          duetos::drivers::video::ThemeCurrent().console_bg);
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            SerialWrite(to_tty ? "[ui] enter TTY mode\n" : "[ui] enter DESKTOP mode\n");
            continue;
        }

        // Ctrl+Alt+B toggles the taskbar dock edge between
        // Bottom (default) and Top. Re-anchor + recompose
        // so the new placement appears immediately. Useful
        // for users who want the strip out of the way of
        // an app pinned to the bottom of the desktop.
        if (ctrl && alt && (ev.code == 'b' || ev.code == 'B'))
        {
            duetos::drivers::video::CompositorLock();
            const auto cur = duetos::drivers::video::TaskbarGetDock();
            duetos::drivers::video::TaskbarSetDock(cur == duetos::drivers::video::TaskbarDock::Bottom
                                                       ? duetos::drivers::video::TaskbarDock::Top
                                                       : duetos::drivers::video::TaskbarDock::Bottom);
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] taskbar dock -> ");
            SerialWrite(duetos::drivers::video::TaskbarGetDock() == duetos::drivers::video::TaskbarDock::Top
                            ? "top\n"
                            : "bottom\n");
            continue;
        }
        // Ctrl+Alt+L locks / unlocks the taskbar. While unlocked
        // the user can drag the strip to either horizontal edge
        // — drop snaps to whichever half of the screen the
        // cursor was released in. Default: locked.
        if (ctrl && alt && (ev.code == 'l' || ev.code == 'L'))
        {
            duetos::drivers::video::TaskbarSetLocked(!duetos::drivers::video::TaskbarIsLocked());
            SerialWrite("[ui] taskbar -> ");
            SerialWrite(duetos::drivers::video::TaskbarIsLocked() ? "locked\n" : "unlocked\n");
            continue;
        }
        // Ctrl+Alt+K — lock the screen (LockScreenFromKeyboard above:
        // the secure attention sequence). Bound separately from
        // Ctrl+Alt+L (taskbar drag-lock) so muscle-memory for the
        // existing chord stays intact. Only a Local-sourced chord
        // counts: the drsh desktop channel supplies its own modifier
        // bits, so a Remote chord (ev.source, and the DesktopInputLine
        // channel) is refused with a notice and the session survives;
        // an on-screen-keyboard chord (InputSource::OnScreen) is not a
        // local keyboard either. COM1 text and virtio-console cannot
        // form the chord (no modifiers). While the gate is up keys go
        // to the gate first (above), so this handler is not reached
        // on a locked screen.
        if (ctrl && alt && (ev.code == 'k' || ev.code == 'K'))
        {
            if (!duetos::drivers::input::SecureAttentionChordAllowed(ev.source) ||
                duetos::core::DesktopInputChannel() != duetos::core::AuthChannel::Local)
            {
                duetos::drivers::video::CompositorLock();
                duetos::drivers::video::NotifyShow("lock refused: remote input");
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] screen lock refused (remote input)\n");
                continue;
            }
            LockScreenFromKeyboard();
            continue;
        }
        // Ctrl+Alt+M — toggle the magnifier accessibility inset.
        // 200x150 px viewport at the top-right showing 2x zoom
        // around the cursor. Drops to bottom-right when the
        // cursor is in the top-right quadrant so the inset
        // never occludes its own source region.
        if (ctrl && alt && (ev.code == 'm' || ev.code == 'M'))
        {
            duetos::drivers::video::CompositorLock();
            const bool on = duetos::drivers::video::MagnifierToggle();
            duetos::drivers::video::NotifyShow(on ? "magnifier on" : "magnifier off");
            duetos::drivers::video::CompositorUnlock();
            SerialWrite(on ? "[ui] magnifier on\n" : "[ui] magnifier off\n");
            continue;
        }
        // Ctrl+Alt+O: toggle the on-screen keyboard (accessibility
        // sibling of the magnifier chord above). The OSK paints in
        // DesktopCompose and its clicks route through OskHandleMouse
        // in the mouse reader; both read the visibility flag this
        // flips. OskToggleWithNotice raises the toast and logs
        // `[ui] osk on|off`. Written as a plain chord so
        // tools/test/test-hotkey-shadow-contract.py sees it.
        if (ctrl && alt && !shift && !meta && (ev.code == 'o' || ev.code == 'O'))
        {
            duetos::drivers::video::CompositorLock();
            (void)duetos::drivers::video::OskToggleWithNotice();
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }
        // Ctrl+Alt+P captures the framebuffer to the next
        // SHOTNNNN.BMP slot on the FAT32 root volume. Holds
        // the compositor lock across the capture so a draw
        // doesn't race the row copy. ScreenshotCapture raises
        // its own toast (filename on success, reason on failure)
        // and logs a one-line reason to COM1. `!shift` keeps this
        // chord disjoint from Ctrl+Alt+Shift+P (TGA) below.
        if (ctrl && alt && !shift && (ev.code == 'p' || ev.code == 'P'))
        {
            duetos::drivers::video::CompositorLock();
            const bool ok = duetos::apps::screenshot::ScreenshotCapture();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite(ok ? "[ui] ^Alt+P screenshot saved\n" : "[ui] ^Alt+P screenshot FAILED\n");
            continue;
        }
        // Ctrl+Alt+Shift+P captures the framebuffer to the next
        // SHOTNNNN.TGA slot. Same pixel layout as the BMP path
        // (BGRA8888, top-down); only the 18-byte header differs.
        // The shared filename counter means BMP and TGA captures
        // interleave with strictly-increasing numbers. Formerly
        // bound to Ctrl+Alt+T, which the TTY flip above always
        // claimed first (tools/test/test-hotkey-shadow-contract.py).
        // ScreenshotCaptureTga raises its own toast.
        if (ctrl && alt && shift && (ev.code == 'p' || ev.code == 'P'))
        {
            duetos::drivers::video::CompositorLock();
            const bool ok_tga = duetos::apps::screenshot::ScreenshotCaptureTga();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite(ok_tga ? "[ui] ^Alt+Shift+P screenshot (TGA) saved\n"
                               : "[ui] ^Alt+Shift+P screenshot (TGA) FAILED\n");
            continue;
        }
        // Ctrl+Space opens Quick-Search; Alt+Space opens the Universal Command Palette.
        if (ctrl && !alt && !shift && !meta && ev.code == ' ')
        {
            duetos::drivers::video::CompositorLock();
            if (duetos::drivers::video::QuickLauncherIsOpen())
            {
                duetos::drivers::video::QuickLauncherClose();
                SerialWrite("[ui] quick-launcher close\n");
            }
            else
            {
                CloseOverlaysForQuickLauncher();
                duetos::drivers::video::QuickLauncherOpen();
                SerialWrite("[ui] quick-launcher open\n");
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }
        if (alt && !ctrl && !shift && !meta && ev.code == ' ')
        {
            duetos::drivers::video::CompositorLock();
            if (duetos::drivers::video::QuickLauncherIsOpen())
            {
                duetos::drivers::video::QuickLauncherClose();
                SerialWrite("[ui] command-palette close\n");
            }
            else
            {
                CloseOverlaysForQuickLauncher();
                duetos::drivers::video::QuickLauncherOpenPalette();
                SerialWrite("[ui] command-palette open (Alt+Space)\n");
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }
        // Win+` toggles Quake Shell dropdown; Win+T toggles Dynamic BSP auto-tiling;
        // Win+1..4 switches between Virtual Workspaces 1..4.
        if (meta && !alt && !ctrl && (ev.code == '`' || ev.code == '~'))
        {
            duetos::drivers::video::CompositorLock();
            QuakeShellToggleExclusive();
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] win+` quake-shell toggle\n");
            continue;
        }
        if (meta && !alt && !ctrl && !shift && (ev.code == 't' || ev.code == 'T'))
        {
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::DesktopToggleBspTiling();
            duetos::drivers::video::NotifyShow((duetos::drivers::video::ShellStyleCurrent().tiling_mode ==
                                                duetos::drivers::video::ShellTilingMode::AutoBsp)
                                                   ? "bsp tiling on"
                                                   : "floating wm");
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] win+t bsp toggle\n");
            continue;
        }
        if (meta && !alt && !ctrl && !shift && ev.code >= '1' && ev.code <= '4')
        {
            const duetos::u32 ws = static_cast<duetos::u32>(ev.code - '1');
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::DesktopSetActiveWorkspace(ws);
            static constexpr const char* kWsNames[4] = {"workspace 1", "workspace 2", "workspace 3", "workspace 4"};
            duetos::drivers::video::NotifyShow(kWsNames[ws]);
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] win+1..4 workspace switch\n");
            continue;
        }

        // Ctrl+Esc opens (toggles) the Start menu. Universal
        // keyboard discoverability of the Start menu —
        // matches what every desktop user reaches for after
        // failing to find a Super-key handler. Wraps the same
        // mouse-click path so behaviour, animations, item set,
        // and dispatch are identical.
        if (ctrl && !alt && ev.code == duetos::drivers::input::kKeyEsc)
        {
            StartMenuToggle();
            SerialWrite("[ui] ^Esc Start menu toggle\n");
            continue;
        }
        // Ctrl+Alt+Y cycles the desktop theme. Classic (teal)
        // -> Slate10 (Win10 x Unreal Slate hybrid) -> Amber
        // (mono CRT tribute) -> Duet (redesigned palette,
        // teal+amber dual accent) -> wrap. Re-chromes every
        // themed window + the taskbar + console + cursor
        // backing, then recomposes so the new palette appears
        // on screen in one flip.
        if (ctrl && alt && (ev.code == 'y' || ev.code == 'Y'))
        {
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::ThemeCycle();
            duetos::drivers::video::ThemeApplyToAll();
            duetos::drivers::video::NotifyShow(
                duetos::drivers::video::ThemeIdName(duetos::drivers::video::ThemeCurrentId()));
            const bool is_tty = (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty);
            if (is_tty)
            {
                duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
            }
            else
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
            SerialWrite("[ui] theme -> ");
            SerialWrite(duetos::drivers::video::ThemeIdName(duetos::drivers::video::ThemeCurrentId()));
            SerialWrite("\n");
            continue;
        }
        // Ctrl+Alt+, / Ctrl+Alt+. — adjust active window
        // opacity in 32-step increments. Lower bound 64
        // (anything below would render the chrome
        // unreadable); upper bound 255 (fully opaque).
        if (ctrl && alt && (ev.code == ',' || ev.code == '.'))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid)
            {
                const duetos::u8 cur = duetos::drivers::video::WindowGetOpacity(active);
                duetos::u8 next = cur;
                constexpr duetos::u8 kStep = 32;
                constexpr duetos::u8 kMin = 64;
                if (ev.code == ',')
                {
                    next = (cur > kMin + kStep) ? static_cast<duetos::u8>(cur - kStep) : kMin;
                }
                else
                {
                    next = (cur > 0xFFu - kStep) ? 0xFFu : static_cast<duetos::u8>(cur + kStep);
                }
                duetos::drivers::video::WindowSetOpacity(active, next);
                SerialWrite("[ui] opacity=");
                SerialWriteHex(next);
                SerialWrite("\n");
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }
        // Ctrl+Alt+digit picks a specific theme directly —
        // saves repeat presses of Ctrl+Alt+Y when there are
        // 9 themes registered. Index 1..9 maps onto
        // ThemeId 0..8 so the digit row reads as "press 4
        // for the 4th theme" matching `theme list`'s
        // column ordering.
        if (ctrl && alt && ev.code >= '1' && ev.code <= '9')
        {
            const auto idx = static_cast<duetos::u32>(ev.code - '1');
            if (idx < static_cast<duetos::u32>(duetos::drivers::video::ThemeId::kCount))
            {
                duetos::drivers::video::CompositorLock();
                duetos::drivers::video::ThemeSet(static_cast<duetos::drivers::video::ThemeId>(idx));
                duetos::drivers::video::ThemeApplyToAll();
                duetos::drivers::video::NotifyShow(
                    duetos::drivers::video::ThemeIdName(duetos::drivers::video::ThemeCurrentId()));
                const bool is_tty =
                    (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty);
                if (is_tty)
                {
                    duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
                }
                else
                {
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                duetos::drivers::video::CompositorUnlock();
                SerialWrite("[ui] theme set -> ");
                SerialWrite(duetos::drivers::video::ThemeIdName(duetos::drivers::video::ThemeCurrentId()));
                SerialWrite("\n");
                continue;
            }
        }

        // Window-manager shortcuts take priority over any
        // text-input path. Alt+Tab opens the Aurora HUD in MRU order;
        // Alt+F4 closes the active window.
        if (alt && ev.code == kKeyTab)
        {
            OpenAltTabHudFromKbd(shift);
            SerialWrite("[ui] alt-tab open\n");
            continue;
        }
        // Ctrl+Alt+Shift+Arrow grows / shrinks the active
        // window from its bottom-right corner in 32-px steps.
        // Tested BEFORE the bare Ctrl+Alt+Arrow snap handler
        // because the modifier mask is more specific.
        if (ctrl && alt && shift &&
            (ev.code == duetos::drivers::input::kKeyArrowLeft || ev.code == duetos::drivers::input::kKeyArrowRight ||
             ev.code == duetos::drivers::input::kKeyArrowUp || ev.code == duetos::drivers::input::kKeyArrowDown))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid)
            {
                duetos::u32 wx = 0, wy = 0, ww = 0, wh = 0;
                if (duetos::drivers::video::WindowGetBounds(active, &wx, &wy, &ww, &wh))
                {
                    constexpr duetos::u32 kStep = 32;
                    constexpr duetos::u32 kMin = 96; // floor — anything smaller is unusable
                    duetos::u32 new_w = ww;
                    duetos::u32 new_h = wh;
                    if (ev.code == duetos::drivers::input::kKeyArrowRight)
                    {
                        new_w = ww + kStep;
                    }
                    else if (ev.code == duetos::drivers::input::kKeyArrowLeft)
                    {
                        new_w = (ww > kMin + kStep) ? ww - kStep : kMin;
                    }
                    else if (ev.code == duetos::drivers::input::kKeyArrowDown)
                    {
                        new_h = wh + kStep;
                    }
                    else
                    {
                        new_h = (wh > kMin + kStep) ? wh - kStep : kMin;
                    }
                    duetos::drivers::video::WindowResizeTo(active, new_w, new_h);
                    SerialWrite("[ui] resize w=");
                    SerialWriteHex(new_w);
                    SerialWrite(" h=");
                    SerialWriteHex(new_h);
                    SerialWrite("\n");
                }
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }
        // Ctrl+Alt+Arrow window snap shortcuts. Mirror Win10's
        // Win+Arrow tiling: Left/Right snap to halves, Up
        // maximizes, Down restores (or minimizes if not max).
        // Ctrl+Alt is the standard "system" modifier in this
        // session — Win key isn't tracked separately.
        if (ctrl && alt && !shift &&
            (ev.code == duetos::drivers::input::kKeyArrowLeft || ev.code == duetos::drivers::input::kKeyArrowRight ||
             ev.code == duetos::drivers::input::kKeyArrowUp || ev.code == duetos::drivers::input::kKeyArrowDown))
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid)
            {
                if (ev.code == duetos::drivers::input::kKeyArrowLeft)
                {
                    duetos::drivers::video::WindowSnapLeft(active);
                    SerialWrite("[ui] snap-left\n");
                }
                else if (ev.code == duetos::drivers::input::kKeyArrowRight)
                {
                    duetos::drivers::video::WindowSnapRight(active);
                    SerialWrite("[ui] snap-right\n");
                }
                else if (ev.code == duetos::drivers::input::kKeyArrowUp)
                {
                    duetos::drivers::video::WindowMaximize(active);
                    SerialWrite("[ui] maximize\n");
                }
                else
                {
                    if (duetos::drivers::video::WindowIsMaximized(active) ||
                        duetos::drivers::video::WindowIsSnapped(active))
                    {
                        duetos::drivers::video::WindowRestore(active);
                        SerialWrite("[ui] restore\n");
                    }
                    else
                    {
                        duetos::drivers::video::WindowMinimize(active);
                        duetos::drivers::video::AltTabHudMarkMinimized(
                            duetos::drivers::video::WindowPublicHandle(active), true);
                        SerialWrite("[ui] minimize\n");
                    }
                }
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }
        if (alt && ev.code == kKeyF4)
        {
            duetos::drivers::video::CompositorLock();
            const auto active = duetos::drivers::video::WindowActive();
            if (active != duetos::drivers::video::kWindowInvalid)
            {
                // Notes dirty-close — open MessageBox for
                // "Discard unsaved changes?". Callback closes
                // the window on OK; Cancel keeps it open.
                const bool is_notes = (active == duetos::apps::notes::NotesWindow());
                const bool notes_dirty = is_notes && duetos::apps::notes::NotesIsDirty();
                if (notes_dirty)
                {
                    static duetos::drivers::video::WindowHandle s_close_target = duetos::drivers::video::kWindowInvalid;
                    s_close_target = active;
                    duetos::drivers::video::MessageBoxOpen(
                        "UNSAVED CHANGES",
                        "Notes has unsaved changes.\n"
                        "Discard closes without saving.",
                        [](duetos::drivers::video::DialogResult r, const char* /*text*/, void* /*user*/)
                        {
                            duetos::drivers::video::CompositorLock();
                            const auto target = s_close_target;
                            s_close_target = duetos::drivers::video::kWindowInvalid;
                            const bool confirmed = (r == duetos::drivers::video::DialogResult::Ok &&
                                                    target != duetos::drivers::video::kWindowInvalid);
                            if (confirmed)
                                duetos::drivers::video::WindowClose(target);
                            duetos::drivers::video::CompositorUnlock();
                            if (confirmed)
                            {
                                SerialWrite("[ui] dirty-close confirmed window=");
                                SerialWriteHex(target);
                                SerialWrite("\n");
                            }
                            else
                            {
                                SerialWrite("[ui] dirty-close cancelled\n");
                            }
                        },
                        nullptr, "Discard", "Cancel");
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                    duetos::drivers::video::CompositorUnlock();
                    continue;
                }
                // For built-in role-registered apps (Calculator,
                // Notepad, Help, etc.), Alt+F4 hides instead of
                // destroying. Destroying would mark the slot
                // alive=false permanently and the Start menu's
                // "open <role>" handler — which looks up the role
                // -> window mapping — would never raise it again.
                // PE / user-spawned windows have no ThemeRole;
                // they get the destroy semantics that match the
                // Win32 expectation (a closed PE window stays
                // closed until the process re-creates it).
                duetos::drivers::video::ThemeRole role{};
                const bool is_role_app = duetos::drivers::video::ThemeRoleForWindow(active, &role);
                // Also treat the bespoke non-role panels (Network
                // Status, Device Manager, Firewall, Debugger,
                // Notification Center via its own role) as hide-
                // on-close. The check is the conservative one:
                // does the window belong to the kernel-owned app
                // catalogue rather than a runtime spawn? `parent
                // == kWindowInvalid` distinguishes the two —
                // user-spawned PE windows record their owner_pid
                // and never get added to the role registry, so
                // the role check above is sufficient for them;
                // the non-role internal panels likewise have
                // owner_pid == 0.
                const bool is_kernel_app = is_role_app || duetos::drivers::video::WindowOwnerPid(active) == 0;
                if (is_kernel_app)
                {
                    duetos::drivers::video::AltTabHudMarkMinimized(duetos::drivers::video::WindowPublicHandle(active),
                                                                   false);
                    duetos::drivers::video::WindowSetVisible(active, false);
                    SerialWrite("[ui] alt-f4 hide window=");
                }
                else
                {
                    // Win32 applications own their close policy. Deliver the
                    // same WM_CLOSE used by the title-bar button so the WndProc
                    // can save/cancel or delegate to DefWindowProc.
                    constexpr duetos::u32 kWmClose = 0x0010;
                    duetos::drivers::video::WindowPostMessage(active, kWmClose, 0, 0);
                    SerialWrite("[ui] alt-f4 post WM_CLOSE window=");
                }
                SerialWriteHex(active);
                SerialWrite("\n");
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
            continue;
        }

        // PE-routed keystrokes. When the active window belongs
        // to a ring-3 process (owner_pid > 0), post WM_KEYDOWN
        // + WM_CHAR to its message queue and skip both the
        // kernel-app routing and shell paths. PE pumps blocked
        // on GetMessage wake on the next scheduler tick and
        // dequeue the message. Modifiers already handled above
        // (Alt+Tab / Alt+F4 / Ctrl+Alt+*) take precedence and
        // never reach this block because they `continue` out.
        {
            duetos::drivers::video::CompositorLock();
            // Asked again under the lock: a chord that was let through the
            // gate above and that nobody had is not typing for the window
            // under the overlay, nor is a key once an overlay has opened.
            const OverlaySurface keys_now = duetos::drivers::video::OverlayKeyboardOwner();
            if (keys_now != OverlaySurface::Desktop && keys_now != OverlaySurface::Tty)
            {
                duetos::drivers::video::CompositorUnlock();
                continue;
            }
            const auto active_pe = (keys_now == OverlaySurface::Desktop) ? duetos::drivers::video::WindowActive()
                                                                         : duetos::drivers::video::kWindowInvalid;
            const duetos::u64 pe_pid = (active_pe != duetos::drivers::video::kWindowInvalid)
                                           ? duetos::drivers::video::WindowOwnerPid(active_pe)
                                           : 0;
            if (pe_pid > 0)
            {
                // Alt held = WM_SYSKEYDOWN (0x0104) /
                // WM_SYSCHAR (0x0106); otherwise
                // WM_KEYDOWN (0x0100) / WM_CHAR (0x0102).
                // lParam layout: bit 29 set iff Alt (context
                // code) — mirrors Win32.
                constexpr duetos::u32 kWmKeyDown = 0x0100;
                constexpr duetos::u32 kWmChar = 0x0102;
                constexpr duetos::u32 kWmSysKeyDown = 0x0104;
                constexpr duetos::u32 kWmSysChar = 0x0106;
                const bool alt_held = (ev.modifiers & kKeyModAlt) != 0;
                const duetos::u64 lp_base = 1; // repeat count = 1
                const duetos::u64 lp = alt_held ? (lp_base | (1ull << 29)) : lp_base;
                const duetos::u32 keydown_msg = alt_held ? kWmSysKeyDown : kWmKeyDown;
                const duetos::u32 char_msg = alt_held ? kWmSysChar : kWmChar;
                const duetos::u16 posted_vk = vk ? vk : static_cast<duetos::u16>(ev.code);
                if (duetos::drivers::video::WindowPostMessage(active_pe, keydown_msg, posted_vk, lp))
                {
                    PostKeyUpLocked(window_keys.Press(posted_vk, duetos::drivers::video::WindowPublicHandle(active_pe)),
                                    alt_held);
                }
                // WM_CHAR carries the CHARACTER code, not the VK.
                // Use the original ev.code for printable ASCII.
                if (ev.code >= 0x20 && ev.code <= 0x7E)
                {
                    duetos::drivers::video::WindowPostMessage(active_pe, char_msg, ev.code, lp);
                }
                else if (ev.code == kKeyEnter)
                {
                    duetos::drivers::video::WindowPostMessage(active_pe, char_msg, '\r', lp);
                }
                else if (ev.code == kKeyBackspace)
                {
                    duetos::drivers::video::WindowPostMessage(active_pe, char_msg, 0x08, lp);
                }
                duetos::drivers::video::CompositorUnlock();
                // Successful posts requested one compositor-deferred
                // broadcast; CompositorUnlock above has now delivered it.
                // No screen repaint required — PEs own their
                // display list and update on next compose when
                // their pump calls InvalidateRect / GDI calls
                // directly. A future slice ties WM_PAINT to
                // compose.
                continue;
            }
            duetos::drivers::video::CompositorUnlock();
        }

        // App-routed keystrokes. When the active window is an
        // app that registered a typed-input surface (Notes,
        // Calculator), feed it here and skip the shell path
        // entirely. Compositor lock brackets the feed so it
        // serialises with the ui-ticker's draw.
        {
            bool app_consumed = false;
            bool defer_terminal_submit = false;
            duetos::drivers::video::CompositorLock();
            // In text mode the shell gets it, below.
            const auto active = (keys == OverlaySurface::Tty) ? duetos::drivers::video::kWindowInvalid
                                                              : duetos::drivers::video::WindowActive();
            auto feed_char_to_active = [&](char ch) -> bool
            {
                if (active == duetos::apps::notes::NotesWindow())
                {
                    duetos::apps::notes::NotesFeedChar(ch);
                    return true;
                }
                if (active == duetos::apps::calculator::CalculatorWindow())
                    return duetos::apps::calculator::CalculatorFeedChar(ch);
                if (active == duetos::apps::files::FilesWindow())
                    return duetos::apps::files::FilesFeedChar(ch);
                if (active == duetos::apps::gfxdemo::GfxDemoWindow())
                    return duetos::apps::gfxdemo::GfxDemoFeedChar(ch);
                if (active == duetos::apps::settings::SettingsWindow())
                    return duetos::apps::settings::SettingsFeedChar(ch);
                if (active == duetos::apps::imageview::ImageViewWindow())
                    return duetos::apps::imageview::ImageViewFeedChar(ch);
                if (active == duetos::apps::browser::BrowserWindow())
                    return duetos::apps::browser::BrowserFeedChar(ch);
                if (active == duetos::apps::calendar::CalendarWindow())
                    return duetos::apps::calendar::CalendarFeedChar(ch);
                if (active == duetos::apps::clock::ClockWindow())
                    return duetos::apps::clock::ClockFeedChar(ch);
                if (active == duetos::apps::notify_center::NotifyCenterWindow())
                    return duetos::apps::notify_center::NotifyCenterFeedChar(ch);
                if (active == duetos::apps::hexview::HexViewWindow())
                    return duetos::apps::hexview::HexViewFeedChar(ch);
                if (active == duetos::apps::charmap::CharMapWindow())
                    return duetos::apps::charmap::CharMapFeedChar(ch);
                if (active == duetos::apps::terminal::TerminalWindow())
                {
                    // Defer newline/CR submission until after CompositorUnlock()
                    // so ShellSubmit() commands that acquire CompositorLock()
                    // (e.g. `theme duetaero`) never self-deadlock.
                    if (ch == '\n' || ch == '\r')
                    {
                        defer_terminal_submit = true;
                        return true;
                    }
                    return duetos::apps::terminal::TerminalFeedChar(ch);
                }
                if (active == duetos::apps::sysmon::SysmonWindow())
                    return duetos::apps::sysmon::SysmonFeedChar(ch);
                if (active == duetos::apps::dbg::DbgWindow())
                    return duetos::apps::dbg::DbgFeedChar(ch);
                if (active == duetos::apps::taskman::TaskmanWindow())
                    return duetos::apps::taskman::TaskmanFeedChar(ch);
                if (active == duetos::apps::help::HelpWindow())
                    return duetos::apps::help::HelpFeedChar(ch);
                return false;
            };
            auto map_ime_keycode = [&]() -> duetos::u16
            {
                using namespace duetos::drivers::input::ime;
                if (ev.code == kKeyEnter)
                    return kImeKeyEnter;
                if (ev.code == kKeyBackspace)
                    return kImeKeyBackspace;
                if (ev.code == kKeyTab && !alt)
                    return kImeKeyTab;
                if (ev.code == kKeyEsc)
                    return kImeKeyEsc;
                if (ev.code == kKeyArrowUp)
                    return kImeKeyArrowUp;
                if (ev.code == kKeyArrowDown)
                    return kImeKeyArrowDown;
                if (ev.code == kKeyArrowLeft)
                    return kImeKeyArrowLeft;
                if (ev.code == kKeyArrowRight)
                    return kImeKeyArrowRight;
                if (!ctrl && !alt && !meta && ev.code >= 0x20 && ev.code <= 0x7E)
                    return static_cast<duetos::u16>(ev.code);
                return kImeKeyNone;
            };
            // The narrator may quote IME text only for a plain text editor.
            // Every other target can hold a secret (a password argument in
            // the terminal, a browser form), so it hears a character count.
            duetos::i18n::UiSetImeTextNarrationAllowed(active != duetos::drivers::video::kWindowInvalid &&
                                                       active == duetos::apps::notes::NotesWindow());
            if (active != duetos::drivers::video::kWindowInvalid)
            {
                if (!ctrl && !alt && !meta && duetos::i18n::GlobalImeInputBridge().IsSessionComposing(0u))
                {
                    const duetos::u16 ime_key = map_ime_keycode();
                    if (ime_key != duetos::drivers::input::ime::kImeKeyNone)
                    {
                        const auto ime_mode_before = duetos::i18n::GlobalImeInputBridge().GetSessionImeMode(0u);
                        const auto ime_res = duetos::i18n::UiProcessKeyThroughIme(0u, ime_key, false, nullptr);
                        bool fed_any = false;
                        if (ime_res.consumed && ime_res.outcome == duetos::drivers::input::ime::ImeOutcome::Committed)
                        {
                            duetos::u32 dropped = 0u;
                            fed_any = duetos::i18n::UiFeedImeCommitAscii(ime_res.committed, ime_res.committed_len,
                                                                         feed_char_to_active, &dropped);
                            if (dropped != 0u)
                            {
                                KLOG_DEBUG_V("ui/ime", "non-ascii ime commit code points dropped", dropped);
                            }
                        }
                        if (duetos::i18n::UiShouldConsumeAppKeyAfterIme(ime_mode_before, true, ime_key, ime_res,
                                                                        fed_any))
                        {
                            app_consumed = true;
                        }
                    }
                }
                if (app_consumed)
                {
                }
                // Non-ASCII navigation & Escape keys — routed per app.
                // Bare F2 routes via FilesFeedKey(kKeyF2) -> FilesRenameSelected().
                else if (active == duetos::apps::files::FilesWindow() &&
                         (ev.code == kKeyEsc || ev.code == kKeyArrowUp || ev.code == kKeyArrowDown ||
                          ev.code == kKeyHome || ev.code == kKeyEnd || ev.code == kKeyPageUp ||
                          ev.code == kKeyPageDown || ev.code == kKeyDelete ||
                          (!ctrl && !alt && !shift && ev.code == kKeyF2) || ev.code == kKeyF4 || ev.code == kKeyF5))
                {
                    app_consumed = duetos::apps::files::FilesFeedKey(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::imageview::ImageViewWindow() &&
                         (ev.code == kKeyArrowLeft || ev.code == kKeyArrowRight || ev.code == kKeyArrowUp ||
                          ev.code == kKeyArrowDown))
                {
                    app_consumed = duetos::apps::imageview::ImageViewFeedArrow(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::browser::BrowserWindow() &&
                         (ctrl || ev.code == kKeyEsc || ev.code == kKeyArrowUp || ev.code == kKeyArrowDown ||
                          ev.code == kKeyArrowLeft || ev.code == kKeyArrowRight || ev.code == kKeyDelete ||
                          ev.code == kKeyPageUp || ev.code == kKeyPageDown || ev.code == kKeyHome ||
                          ev.code == kKeyEnd || ev.code == kKeyF5))
                {
                    app_consumed =
                        duetos::apps::browser::BrowserFeedKey(static_cast<duetos::u16>(ev.code), ev.modifiers);
                }
                else if (active == duetos::apps::calendar::CalendarWindow() &&
                         (ev.code == kKeyArrowUp || ev.code == kKeyArrowDown || ev.code == kKeyArrowLeft ||
                          ev.code == kKeyArrowRight || ev.code == kKeyPageUp || ev.code == kKeyPageDown ||
                          ev.code == kKeyDelete))
                {
                    app_consumed =
                        duetos::apps::calendar::CalendarFeedArrow(static_cast<duetos::u16>(ev.code), ev.modifiers);
                }
                else if (active == duetos::apps::notify_center::NotifyCenterWindow() &&
                         (ev.code == kKeyArrowUp || ev.code == kKeyArrowDown || ev.code == kKeyPageUp ||
                          ev.code == kKeyPageDown || ev.code == kKeyHome || ev.code == kKeyEnd ||
                          ev.code == kKeyDelete))
                {
                    app_consumed =
                        duetos::apps::notify_center::NotifyCenterFeedArrow(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::hexview::HexViewWindow() &&
                         (ev.code == kKeyArrowUp || ev.code == kKeyArrowDown || ev.code == kKeyArrowLeft ||
                          ev.code == kKeyArrowRight || ev.code == kKeyPageUp || ev.code == kKeyPageDown ||
                          ev.code == kKeyHome || ev.code == kKeyEnd))
                {
                    app_consumed = duetos::apps::hexview::HexViewFeedArrow(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::charmap::CharMapWindow() &&
                         (ev.code == kKeyArrowUp || ev.code == kKeyArrowDown || ev.code == kKeyArrowLeft ||
                          ev.code == kKeyArrowRight || ev.code == kKeyPageUp || ev.code == kKeyPageDown ||
                          ev.code == kKeyHome || ev.code == kKeyEnd || ev.code == kKeyDelete))
                {
                    app_consumed = duetos::apps::charmap::CharMapFeedArrow(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::terminal::TerminalWindow() &&
                         (ev.code == kKeyArrowUp || ev.code == kKeyArrowDown || ev.code == kKeyArrowLeft ||
                          ev.code == kKeyArrowRight || ev.code == kKeyPageUp || ev.code == kKeyPageDown ||
                          ev.code == kKeyHome || ev.code == kKeyEnd))
                {
                    app_consumed = duetos::apps::terminal::TerminalFeedArrow(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::notes::NotesWindow() &&
                         (ev.code == kKeyEsc || ev.code == kKeyArrowUp || ev.code == kKeyArrowDown ||
                          ev.code == kKeyArrowLeft || ev.code == kKeyArrowRight || ev.code == kKeyHome ||
                          ev.code == kKeyEnd || ev.code == kKeyDelete || ev.code == kKeyPageUp ||
                          ev.code == kKeyPageDown))
                {
                    app_consumed = duetos::apps::notes::NotesFeedKey(ev.code, ev.modifiers);
                }
                else if (active == duetos::apps::taskman::TaskmanWindow() &&
                         (ev.code == kKeyEsc || ev.code == kKeyArrowLeft || ev.code == kKeyArrowRight ||
                          ev.code == kKeyEnter || ev.code == kKeyArrowUp || ev.code == kKeyArrowDown ||
                          ev.code == kKeyHome || ev.code == kKeyEnd || ev.code == kKeyPageUp ||
                          ev.code == kKeyPageDown || ev.code == kKeyDelete))
                {
                    app_consumed = duetos::apps::taskman::TaskmanFeedKey(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::sysmon::SysmonWindow() &&
                         (ev.code == kKeyEsc || ev.code == kKeyArrowUp || ev.code == kKeyArrowDown ||
                          ev.code == kKeyArrowLeft || ev.code == kKeyArrowRight || ev.code == kKeyPageUp ||
                          ev.code == kKeyPageDown || ev.code == kKeyHome || ev.code == kKeyEnd ||
                          ev.code == kKeyEnter || ev.code == kKeyF5))
                {
                    app_consumed = duetos::apps::sysmon::SysmonFeedKey(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::help::HelpWindow() &&
                         (ev.code == kKeyArrowUp || ev.code == kKeyArrowDown || ev.code == kKeyPageUp ||
                          ev.code == kKeyPageDown || ev.code == kKeyHome || ev.code == kKeyEnd))
                {
                    app_consumed = duetos::apps::help::HelpFeedArrow(static_cast<duetos::u16>(ev.code));
                }
                else if (active == duetos::apps::devicemgr::DeviceMgrWindow() &&
                         (ev.code == kKeyArrowUp || ev.code == kKeyArrowDown || ev.code == kKeyEnter ||
                          ev.code == static_cast<duetos::u16>(' ')))
                {
                    // F-027: tree navigation. Up/Down move cursor, Enter/Space
                    // toggle the focused group header. Triggers a redraw.
                    app_consumed = duetos::apps::devicemgr::DeviceMgrKeyInput(static_cast<duetos::u16>(ev.code));
                }
                else
                {
                    bool handled_by_ime = false;
                    if (!ctrl && !alt && !meta && ev.code >= 0x20 && ev.code <= 0x7E)
                    {
                        const auto ime_mode_before = duetos::i18n::GlobalImeInputBridge().GetSessionImeMode(0u);
                        const auto ime_res =
                            duetos::i18n::UiProcessKeyThroughIme(0u, static_cast<duetos::u16>(ev.code), false, nullptr);
                        if (ime_res.consumed)
                        {
                            handled_by_ime = true;
                            bool fed_any = false;
                            if (ime_res.outcome == duetos::drivers::input::ime::ImeOutcome::Committed)
                            {
                                duetos::u32 dropped = 0u;
                                fed_any = duetos::i18n::UiFeedImeCommitAscii(ime_res.committed, ime_res.committed_len,
                                                                             feed_char_to_active, &dropped);
                                if (dropped != 0u)
                                {
                                    KLOG_DEBUG_V("ui/ime", "non-ascii ime commit code points dropped", dropped);
                                }
                            }
                            app_consumed = duetos::i18n::UiShouldConsumeAppKeyAfterIme(
                                ime_mode_before, false, static_cast<duetos::u16>(ev.code), ime_res, fed_any);
                        }
                    }
                    if (!handled_by_ime)
                    {
                        char c = 0;
                        if (ev.code == kKeyEnter)
                            c = '\n';
                        else if (ev.code == kKeyBackspace)
                            c = 0x08;
                        else if (ev.code == kKeyTab && !alt)
                            c = '\t';
                        else if (ev.code >= 0x20 && ev.code <= 0x7E)
                            c = static_cast<char>(ev.code);
                        if (c != 0)
                        {
                            app_consumed = feed_char_to_active(c);
                        }
                    }
                }
            }
            duetos::drivers::video::CompositorUnlock();
            if (defer_terminal_submit)
            {
                (void)duetos::apps::terminal::TerminalFeedChar('\n');
            }
            (void)duetos::i18n::UiDrainNarrationsToCue(true);
            if (app_consumed)
            {
                dirty = true;
                // Fall through to the `if (dirty)` recompose
                // below by skipping the shell-routing branches.
                goto app_key_recompose;
            }
        }

        // Route normal cooked input to exactly one foreground consumer. A live
        // ring-3 stdin focus (normally usershell) wins; otherwise the kernel
        // shell remains the fallback. ProcessFeedStdinFocusChar pins and admits
        // the focus before returning true, so there is no check-then-feed race.
        // Emergency kernel chords are handled above this block and remain
        // independent of foreground ownership.
        if (ev.code == kKeyBackspace)
        {
            if (!duetos::core::ProcessFeedStdinFocusChar('\x7F'))
                duetos::core::ShellBackspace();
            dirty = true;
        }
        else if (ev.code == kKeyEnter)
        {
            if (!duetos::core::ProcessFeedStdinFocusChar('\n'))
                duetos::core::ShellSubmit();
            dirty = true;
        }
        else if (ev.code == kKeyArrowUp)
        {
            // usershell has no CSI parser yet. A foreground ring-3 owner still
            // owns this key; consume it rather than corrupting its line with
            // "[A" or mutating the background kernel-shell history.
            if (!duetos::core::ProcessStdinFocusActive())
                duetos::core::ShellHistoryPrev();
            dirty = true;
        }
        else if (ev.code == kKeyArrowDown)
        {
            if (!duetos::core::ProcessStdinFocusActive())
                duetos::core::ShellHistoryNext();
            dirty = true;
        }
        else if (ev.code == kKeyTab)
        {
            if (!duetos::core::ProcessFeedStdinFocusChar('\t'))
                duetos::core::ShellTabComplete();
            dirty = true;
        }
        else if (ev.code >= 0x20 && ev.code <= 0x7E)
        {
            const char ch = static_cast<char>(ev.code);
            if (!duetos::core::ProcessFeedStdinFocusChar(ch))
            {
                duetos::core::ShellFeedChar(ch);
                const char buf[2] = {ch, '\0'};
                SerialWrite(buf);
            }
            dirty = true;
        }
    app_key_recompose:
        if (dirty)
        {
            duetos::drivers::video::CompositorLock();
            const bool is_tty = (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty);
            if (is_tty)
            {
                duetos::drivers::video::DesktopCompose(0x00000000, nullptr);
            }
            else
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
            }
            duetos::drivers::video::CompositorUnlock();
        }
    }
}

// A packet a previous AcquireCoalescedPacket() stopped on because
// it changed the button mask. Parked here so it's replayed as its
// own discrete event before any further motion coalescing.
struct PendingMousePacket
{
    bool valid;
    duetos::drivers::input::MousePacket pkt;
};

// Fold a burst of queued same-button motion packets into one packet
// so a single (expensive, full-screen) DesktopCompose covers the
// whole burst instead of running once per PS/2 packet. That
// one-compose-per-packet pattern is the root cause of the start-menu
// mouse lag: a full recompose cannot keep up with the ~100 Hz PS/2
// packet rate, so the driver's 32-slot ring overflows, motion deltas
// are dropped (drop-oldest), and the cursor crawls / skips.
//
// CONTRACT — why this is NOT just "sum every delta":
//   Button transitions are DISCRETE events. The reader body below
//   resolves press / release / right-press edges one packet at a
//   time (drag begin/end, menu item dispatch, click-to-raise). If a
//   press and its release both land inside one drain and we coalesce
//   across them, the click is silently lost. So the drain MUST stop
//   the instant a queued packet's button mask differs from what has
//   been accumulated, and hand that packet back (via `pending`) to
//   be processed on its own next iteration.
duetos::drivers::input::MousePacket AcquireCoalescedPacket(PendingMousePacket& pending)
{
    using duetos::drivers::input::MousePacket;

    // A button-change packet parked last iteration takes priority so its edge is
    // processed discretely, then any following same-button motion packets fold
    // into it up to the next button edge.
    MousePacket acc{};
    if (pending.valid)
    {
        acc = pending.pkt;
        pending.valid = false;
    }
    else
    {
        acc = duetos::drivers::input::Ps2MouseReadPacket(); // blocks until 1 packet
    }

    (void)duetos::drivers::video::CoalesceSameButtonPackets(acc, pending.valid, pending.pkt,
                                                            duetos::drivers::input::Ps2MouseTryReadPacket);

    return acc;
}

void FlushTrailingMotionForCompose(PendingMousePacket& pending, const duetos::drivers::input::MousePacket& current,
                                   duetos::u32* cx_io, duetos::u32* cy_io)
{
    using duetos::drivers::input::MousePacket;
    if (pending.valid)
    {
        return;
    }
    const duetos::u8 raw_buttons = current.buttons;
    MousePacket tail{};
    tail.buttons = raw_buttons;
    // Same line as the packet being dispatched: the coalescer parks a packet
    // from the other line, so it is arbitrated on its own next iteration.
    tail.source = current.source;
    const duetos::u32 merged = duetos::drivers::video::CoalesceSameButtonPackets(
        tail, pending.valid, pending.pkt, duetos::drivers::input::Ps2MouseTryReadPacket);
    tail = duetos::drivers::input::ResolvePointerPacket(tail);
    if (merged == 0 || (tail.dx == 0 && tail.dy == 0 && tail.dz == 0))
    {
        return;
    }
    duetos::subsystems::win32::MouseInputAccumulate(tail.dx, tail.dy, tail.dz, raw_buttons);
    const duetos::u8 sens = duetos::drivers::video::WindowMouseSensitivity();
    const bool gesture_active = duetos::drivers::video::ModalInputIsActive() || duetos::drivers::video::DndIsActive();
    duetos::i32 edx = tail.dx;
    duetos::i32 edy = tail.dy;
    if (sens != 128 && !gesture_active && !tail.absolute)
    {
        edx = duetos::drivers::input::ScalePointerMotion(edx, sens);
        edy = duetos::drivers::input::ScalePointerMotion(edy, sens);
    }
    duetos::drivers::video::CursorMove(edx, edy);
    duetos::drivers::video::CursorPosition(cx_io, cy_io);
}

// ============================================================
// Start menu toggle, shared between the mouse reader (click on the
// Start button) and the kbd reader (Ctrl+Esc).
// ============================================================
namespace
{

// Open or close the start menu of the active theme: the two-column Aero
// menu on Duet Aero / Duet Aero Light, the Duet start menu on every other
// theme. Shared by the Start button and Ctrl+Esc so the two cannot drift
// apart. Caller holds CompositorLock().
void StartMenuToggleLocked()
{
    using namespace duetos::drivers::video;
    if (QuickLauncherIsOpen())
    {
        QuickLauncherClose();
    }
    if (IsDuetAeroTheme(ThemeCurrentId()))
    {
        const bool aero_was_open = AeroStartMenuIsOpen();
        // Closes every competing overlay, this menu included.
        CloseOverlaysForQuickLauncher();
        if (!aero_was_open)
        {
            duetos::u32 sx = 0, sy = 0, sw = 0, sh = 0;
            TaskbarStartBounds(&sx, &sy, &sw, &sh);
            AeroStartMenuToggle(sx);
        }
        return;
    }
    const bool was_open = DuetStartMenuIsOpen();
    // Closes every competing overlay, this menu included.
    CloseOverlaysForQuickLauncher();
    if (!was_open)
    {
        DuetStartMenuOpen();
    }
}

void StartMenuToggle()
{
    duetos::drivers::video::CompositorLock();
    StartMenuToggleLocked();
    // Force a full desktop recompose so the menu open/close is
    // visible immediately. Without this the mouse-click path
    // schedules a recompose on the next ui-ticker beat (~33 ms);
    // the keyboard toggle should feel equally instant.
    duetos::drivers::video::CursorHide();
    duetos::drivers::video::DesktopCompose(duetos::drivers::video::ThemeCurrent().desktop_bg, nullptr);
    duetos::drivers::video::CursorShow();
    duetos::drivers::video::CompositorUnlock();
}

} // namespace

// Mouse reader task: Ps2 packet consumer driving window
// focus/drag/resize/snap, menu + taskbar + tray interaction,
// scrollbar drag and the desktop context menu.
void MouseReaderTask(void*)
{
    using namespace duetos::arch;
    // Opt out of the hung-task detector — same rationale as
    // KbdReaderTask: a quiescent QEMU smoke leaves this task
    // Blocked inside `Ps2MouseReadEvent` for the entire run.
    duetos::sched::SchedExemptCurrentFromHungTask();
    EnsureControlCenterCallbacksWired();
    // Drag state is local to this thread. No other task
    // observes windows moving, so keeping the state on the
    // stack (via static-lambda-local) avoids a fragile global.
    struct DragState
    {
        bool active;
        bool pending_max_restore;
        duetos::drivers::video::WindowHandle window;
        duetos::u32 window_identity;
        duetos::u32 anchor_cx;
        duetos::u32 anchor_cy;
        duetos::u32 grab_offset_x;
        duetos::u32 grab_offset_y;
    };
    static DragState drag{false, false, duetos::drivers::video::kWindowInvalid, 0, 0, 0, 0, 0};
    // Edge-resize state. Activated when the user presses on
    // a window's resize border. Tracks the window + edge +
    // anchor bounds so the resize is computed off the
    // press-time geometry, not the prior frame's.
    struct ResizeState
    {
        bool active;
        duetos::drivers::video::WindowHandle window;
        duetos::u32 window_identity;
        duetos::drivers::video::WindowResizeEdge edge;
        duetos::u32 anchor_cx, anchor_cy;
        duetos::u32 anchor_x, anchor_y, anchor_w, anchor_h;
    };
    static ResizeState resize{
        false, duetos::drivers::video::kWindowInvalid, 0, duetos::drivers::video::WindowResizeEdge::None, 0, 0, 0, 0, 0,
        0};
    // Scrollbar drag-the-thumb state.
    struct ScrollbarDrag
    {
        bool active;
        duetos::drivers::video::WindowHandle hwnd;
        duetos::u32 window_identity;
        duetos::u32 grab_offset_in_thumb;
    };
    static ScrollbarDrag sb_drag{false, duetos::drivers::video::kWindowInvalid, 0, 0};
    // Whose each button's press is, and what the pointer is on
    // (overlay_order.h). Decided once per packet, before any block below.
    static duetos::drivers::video::OverlayPointer pointer;
    // The window whose native app has the pointer (route_to_apps).
    static duetos::drivers::video::WindowHandle apps_window = duetos::drivers::video::kWindowInvalid;
    auto desktop_bg = []() { return duetos::drivers::video::ThemeCurrent().desktop_bg; };

    // The title drag, edge resize and scrollbar drag end without their release
    // when a whole-screen surface takes the pointer: it would come up there,
    // and the window would hang on the pointer afterwards.
    auto drop_window_gestures = []()
    {
        const bool any = drag.active || resize.active || sb_drag.active;
        drag.active = false;
        drag.pending_max_restore = false;
        drag.window_identity = 0;
        resize.active = false;
        resize.window_identity = 0;
        resize.edge = duetos::drivers::video::WindowResizeEdge::None;
        sb_drag.active = false;
        sb_drag.window_identity = 0;
        return any;
    };

    // Menu item sets — static so their label pointers outlive
    // the menu's open state. action_id scheme is documented in
    // kernel_main's comment above; keep these tables in sync.
    //
    // Action-id allocation:
    //   1..39   — misc commands (1=ABOUT, 2=CYCLE, 5=TTY, 6=HELP,
    //             10/11=RAISE/CLOSE, 20-25=system menu,
    //             30-33=Files context).
    //   40..49  — power / session
    //               40=REBOOT, 41=SHUT DOWN, 42=LOCK, 43=LOG OUT.
    //   50..59  — system shortcuts
    //               50=SCREENSHOT.
    //   60..69  — bespoke viewer windows that don't have a
    //             ThemeRole today
    //               60=NETWORK STATUS, 61=DEVICE MANAGER,
    //               62=FIREWALL.
    //   100..199 — open app by ThemeRole (id = 100 + role).
    //   200..255 — /APPS shortcut slots (StartMenuAppsResolveLaunch).
    //
    // Labels are sentence case. Text after a TAB is the row's keyboard
    // shortcut, drawn right-aligned (menu_layout.h MenuSplitLabel); only
    // chords that do exactly what the row does are listed
    // (kernel/apps/shortcut_table.h is the source).
    using duetos::drivers::video::kMenuItemFlagSeparator;
    static const duetos::drivers::video::MenuItem kDesktopMenuItems[] = {
        {"Terminal", 117, 0, nullptr, 0},
        {"Files", 104, 0, nullptr, 0},
        {"Notes", 101, 0, nullptr, 0},
        {"Settings", 107, 0, nullptr, 0},
        {nullptr, 0, kMenuItemFlagSeparator, nullptr, 0},
        {"Cycle theme\tCtrl+Alt+Y", kMenuActionCycleTheme, 0, nullptr, 0},
        {"Show desktop", 9, 0, nullptr, 0},
        {"Screenshot\tCtrl+Alt+P", 50, 0, nullptr, 0},
        {"On-screen keyboard\tCtrl+Alt+O", duetos::core::kMenuActionToggleOsk, 0, nullptr, 0},
    };
    // Taskbar tab right-click menu — explicit Restore / Minimize / Maximize / Close
    // scoped to the hovered tab's public window identity.
    static const duetos::drivers::video::MenuItem kTaskbarTabMenuItems[] = {
        {"Restore", kMenuActionTabRestore, 0, nullptr, 0},   {"Minimize", kMenuActionTabMinimize, 0, nullptr, 0},
        {"Maximize", kMenuActionTabMaximize, 0, nullptr, 0}, {nullptr, 0, kMenuItemFlagSeparator, nullptr, 0},
        {"Close", kMenuActionTabClose, 0, nullptr, 0},
    };
    // Taskbar right-click menu — the everyday "manage windows
    // from the bar" gesture. Task Manager uses the 100+role
    // raise band (ThemeRole::TaskManager == 2 -> 102); the rest
    // reuse the existing global window actions.
    static const duetos::drivers::video::MenuItem kTaskbarMenuItems[] = {
        {"Task Manager", 102, 0, nullptr, 0},
        {"Cycle windows", 2, 0, nullptr, 0},
        {"List windows", 3, 0, nullptr, 0},
        {"Show desktop", 9, 0, nullptr, 0},
    };
    // Window body menu (right-click on a native window's
    // client area). Enriches the original Raise/Close pair
    // with the same Min/Max/Restore the system menu offers,
    // so a user who right-clicks the body gets full controls
    // without aiming at the title bar.
    static const duetos::drivers::video::MenuItem kWindowMenuItems[] = {
        {"Raise", 10, 0, nullptr, 0},   {"Minimize", 23, 0, nullptr, 0}, {"Maximize", 24, 0, nullptr, 0},
        {"Restore", 20, 0, nullptr, 0}, {"Close", 11, 0, nullptr, 0},
    };
    // Terminal client-area right-click — text actions (Copy /
    // Paste / Clear via the 70..72 dispatch band) on top of the
    // standard window controls, so a right-click in the terminal
    // body is the everyday "copy what I see" gesture. This is the
    // popup that stands in for true drag-selection until the
    // widget layer grows an in-content mouse-press hook.
    static const duetos::drivers::video::MenuItem kTerminalMenuItems[] = {
        {"Copy\tCtrl+Shift+C", 70, 0, nullptr, 0},
        {"Paste", 71, 0, nullptr, 0},
        {"Clear\tCtrl+L", 72, 0, nullptr, 0},
        {nullptr, 0, kMenuItemFlagSeparator, nullptr, 0},
        {"Raise", 10, 0, nullptr, 0},
        {"Close", 11, 0, nullptr, 0},
    };
    // Title-bar (NC) right-click — the classic Win32 system
    // menu. All six actions are wired; Move and Size enter the
    // compositor's modal-input mode and revalidate the target's
    // public identity on each callback.
    static const duetos::drivers::video::MenuItem kSystemMenuItems[] = {
        {"Restore", 20, 0, nullptr, 0},  {"Move", 21, 0, nullptr, 0},     {"Size", 22, 0, nullptr, 0},
        {"Minimize", 23, 0, nullptr, 0}, {"Maximize", 24, 0, nullptr, 0}, {"Close", 25, 0, nullptr, 0},
    };

    // Carries a button-change packet across iterations when the
    // coalescing drain stops on an edge (see AcquireCoalescedPacket).
    static PendingMousePacket pending{false, {}};

    // Button state per input line (pointer_line_guard.h). A press is released
    // on the line that pressed it: when the other line's packet arrives while
    // a press is held, `cancel_packet` is true for one iteration that
    // dispatches a zero-button Remote packet, and the packet that caused it
    // waits in `line_deferred` for the next one.
    static duetos::drivers::input::PointerLineArbiter line_arbiter{};
    static duetos::drivers::input::DeferredPointerPacket<duetos::drivers::input::MousePacket> line_deferred{};

    // A double-click belongs to what its first press hit (press_series.h).
    static duetos::drivers::input::PressSeries press_series{};

    for (;;)
    {
        duetos::drivers::input::MousePacket arbitrated{};
        bool cancel_packet = false;
        if (!duetos::drivers::input::AcquireArbitratedPacket(
                line_arbiter, line_deferred, [] { return AcquireCoalescedPacket(pending); }, arbitrated,
                &cancel_packet))
        {
            continue; // Remote packet while the local console holds a button
        }
        const duetos::drivers::input::MousePacket p = duetos::drivers::input::ResolvePointerPacket(arbitrated);
        // Same rule as the keyboard reader: a drsh-injected packet is a
        // Remote line for its whole dispatch; a failed bind drops it.
        duetos::core::DesktopInputLine input_line(p.source == duetos::drivers::input::InputSource::Remote);
        if (!input_line.ok())
        {
            // The cancel packet could not run on the Remote line: the packet
            // waiting behind it is dropped too (fail closed), never delivered
            // against the press it was meant to end.
            if (cancel_packet)
                line_deferred.valid = false;
            continue;
        }

        // Apply primary/secondary button swap if enabled. When
        // swapped, the physical right button fires the primary
        // (left) action and vice versa. Swap is a simple bit
        // exchange of the L and R bits in the buttons byte;
        // all downstream code sees the adjusted mask.
        u8 buttons_eff = p.buttons;
        if (duetos::drivers::video::WindowMouseButtonSwap())
        {
            const bool phys_left = (buttons_eff & duetos::drivers::input::kMouseButtonLeft) != 0;
            const bool phys_right = (buttons_eff & duetos::drivers::input::kMouseButtonRight) != 0;
            buttons_eff &= ~(duetos::drivers::input::kMouseButtonLeft | duetos::drivers::input::kMouseButtonRight);
            if (phys_left)
                buttons_eff |= duetos::drivers::input::kMouseButtonRight;
            if (phys_right)
                buttons_eff |= duetos::drivers::input::kMouseButtonLeft;
        }
        const bool left_down = (buttons_eff & duetos::drivers::input::kMouseButtonLeft) != 0;
        const bool right_down = (buttons_eff & duetos::drivers::input::kMouseButtonRight) != 0;
        // What the apps may see of it: not a press that something in front of
        // them took (a dialog, a menu, a drag) while the button is still down.
        const u8 apps_buttons = line_arbiter.AppsButtons(buttons_eff);
        // This packet's button mask now reaches the desktop's edge detection,
        // whichever way the packet leaves this loop.
        line_arbiter.desktop.Deliver(p.source, buttons_eff);

        // In TTY mode the cursor is hidden and windows aren't
        // painted — ignore UI-side mouse handling entirely.
        // Serial logging still happens so packet delivery is
        // visible end-to-end.
        if (duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty)
        {
            SerialWrite("[mouse-tty] dx=");
            SerialWriteHex(static_cast<duetos::u64>(p.dx));
            SerialWrite(" dy=");
            SerialWriteHex(static_cast<duetos::u64>(p.dy));
            SerialWrite(" btn=");
            SerialWriteHex(p.buttons);
            SerialWrite("\n");
            // The console has the buttons too: a press made here is not one on
            // the desktop after a switch back, and a release made here counts.
            pointer.Step(duetos::drivers::video::OverlaySurface::Tty, left_down, right_down);
            (void)drop_window_gestures();
            if (cancel_packet)
                line_deferred.valid = false;
            continue;
        }

        // Feed the kernel-side raw-motion accumulator before
        // any compositor warp logic touches the cursor. This is
        // what DirectInput's GetDeviceState mouse path reads —
        // the warp-corrected cursor diff would lie about user
        // motion when programmatic SetCursor moves the cursor
        // (e.g. confined-to-window capture).
        // PS/2 packets carry dz=0 in the MousePacket (the IBM
        // 3-byte wire format has no wheel slot); USB-HID mice
        // populate it from a 4+ byte report.
        duetos::subsystems::win32::MouseInputAccumulate(p.dx, p.dy, p.dz, p.buttons);

        // Every UI mutation inside this packet lives under
        // the compositor mutex — the kbd reader can be mid-
        // ConsoleWrite / DesktopCompose at the same time.
        duetos::drivers::video::CompositorLock();

        // Mouse gestures span packets, but raw window slots may be reused
        // between packets. Resolve each press-time public identity while the
        // compositor lock is held and cancel if close/reuse changed it.
        if (drag.active)
        {
            drag.window = duetos::drivers::video::WindowResolvePublicHandle(drag.window_identity);
            if (drag.window == duetos::drivers::video::kWindowInvalid)
            {
                drag.active = false;
                drag.pending_max_restore = false;
                drag.window_identity = 0;
                drag.anchor_cx = 0;
                drag.anchor_cy = 0;
                duetos::drivers::video::SnapPreviewArm(duetos::drivers::video::SnapZone::None);
                SerialWrite("[ui] stale title drag cancelled\n");
            }
        }
        if (resize.active)
        {
            resize.window = duetos::drivers::video::WindowResolvePublicHandle(resize.window_identity);
            if (resize.window == duetos::drivers::video::kWindowInvalid)
            {
                resize.active = false;
                resize.window_identity = 0;
                resize.edge = duetos::drivers::video::WindowResizeEdge::None;
                SerialWrite("[ui] stale resize cancelled\n");
            }
        }
        // A resolution change laid the windows out again (the return of an
        // unconfirmed mode can land in the middle of a drag). The rectangle
        // a border resize latched at its press is for the old screen, and
        // re-applying it put the window back off screen. Asked on every
        // packet, so a resize that begins later is not ended by it.
        if (duetos::drivers::video::DesktopRelayoutTakeHappened() && resize.active)
        {
            resize.active = false;
            resize.window_identity = 0;
            resize.edge = duetos::drivers::video::WindowResizeEdge::None;
            SerialWrite("[ui] resize cancelled: the screen changed\n");
        }
        if (sb_drag.active)
        {
            sb_drag.hwnd = duetos::drivers::video::WindowResolvePublicHandle(sb_drag.window_identity);
            if (sb_drag.hwnd == duetos::drivers::video::kWindowInvalid)
            {
                sb_drag.active = false;
                sb_drag.window_identity = 0;
                SerialWrite("[ui] stale scrollbar drag cancelled\n");
            }
        }

        // Apply per-user mouse sensitivity scale (Settings
        // Mouse panel). 128 = identity. Bypass while a
        // modal-input or DnD session is live so the user
        // gets 1:1 cursor tracking during gestures.
        const duetos::u8 sens = duetos::drivers::video::WindowMouseSensitivity();
        const bool gesture_active =
            duetos::drivers::video::ModalInputIsActive() || duetos::drivers::video::DndIsActive();
        duetos::i32 mdx = p.dx;
        duetos::i32 mdy = p.dy;
        if (sens != 128 && !gesture_active && !p.absolute)
        {
            mdx = duetos::drivers::input::ScalePointerMotion(mdx, sens);
            mdy = duetos::drivers::input::ScalePointerMotion(mdy, sens);
        }
        duetos::drivers::video::CursorMove(mdx, mdy);

        duetos::u32 cx = 0, cy = 0;
        duetos::drivers::video::CursorPosition(&cx, &cy);

        // Who gets this packet, decided here once for both buttons, the wheel
        // and the hover, before any block or early return (overlay_order.h).
        // Every block below acts only for its own surface: `pressed_on` for a
        // left press, pointer.right for a right one, pointer.on for the rest.
        using duetos::drivers::video::OverlaySurface;
        pointer.Step(duetos::drivers::video::OverlaySurfaceAt(cx, cy), left_down, right_down);
        const OverlaySurface on = pointer.on;
        const bool press_edge = pointer.left.pressed;
        const bool release_edge = pointer.left.released;
        const bool right_press = pointer.right.pressed;
        const bool right_release = pointer.right.released;
        // Taken by something in front until it is handed to a window below, so
        // that every early way out of this loop counts as that.
        if (press_edge)
            press_series.Press(cx, cy, duetos::arch::TimerTicks(), duetos::drivers::video::WindowDoubleClickTicks());
        if (press_edge)
            duetos::core::ProcessNoteUserInput(); // a mouse press voids banked foreground grants

        // A key pressed on the on-screen keyboard is let go wherever the
        // pointer is by then, a sign-in gate or secure screen that came up
        // meanwhile included: its release event is not a local key, and those
        // screens ignore it.
        bool osk_released = false;
        if (release_edge && pointer.left.HeldBy(OverlaySurface::Osk) && duetos::drivers::video::OskIsVisible())
        {
            osk_released = duetos::drivers::video::OskHandleMouse(cx, cy, false, true);
        }

        // The sign-in gate, the secure screen (Ctrl+Alt+Del), a guard or an
        // elevation prompt is painted instead of the desktop: nothing on the
        // desktop gets the pointer, hover included. Clicking through to apps
        // would bypass auth entirely. The cursor sprite still moves (above);
        // the prompts and the secure screen are keyboard-only.
        if (duetos::drivers::video::OverlayTakesScreen(on))
        {
            if (drop_window_gestures())
            {
                duetos::drivers::video::SnapPreviewArm(duetos::drivers::video::SnapZone::None);
            }
            if (release_edge && duetos::drivers::video::TaskbarIsDragging())
            {
                // Ends where it is: the release says nothing about an edge.
                const bool top = duetos::drivers::video::TaskbarGetDock() == duetos::drivers::video::TaskbarDock::Top;
                duetos::drivers::video::TaskbarEndDrag(top ? 0u : duetos::drivers::video::FramebufferGet().height);
            }
            if (duetos::drivers::video::CursorGetShape() != duetos::drivers::video::CursorShape::Wait)
            {
                duetos::drivers::video::CursorSetShape(duetos::drivers::video::CursorShape::Arrow);
            }
            // The pointer is not on the dock or an icon any more: neither is
            // labelled or lit when the desktop comes back.
            (void)duetos::drivers::video::WidgetTooltipTrack(cx, cy, duetos::arch::TimerTicks());
            (void)duetos::drivers::video::DesktopIconSetHover(-1);
            const bool sign_in_press = pointer.left.PressedOn(OverlaySurface::SignInGate);
            if (sign_in_press)
            {
                // Route by hit-test, sign-in button first (it overlaps no
                // other field), then password input, then the username
                // row (avatar/name/role). Anything else is inert.
                if (duetos::core::LoginHitTestSignInButton(cx, cy))
                {
                    duetos::core::LoginFeedKey(duetos::drivers::input::kKeyEnter);
                }
                else if (duetos::core::LoginHitTestPasswordField(cx, cy))
                {
                    duetos::core::LoginFocusPassword();
                }
                else if (duetos::core::LoginHitTestUsernameField(cx, cy))
                {
                    duetos::core::LoginFocusUsername();
                }
            }
            duetos::drivers::video::CompositorUnlock();
            // Signed in by a click: the same drain as the keyboard reader's.
            if (sign_in_press && !duetos::core::LoginIsActive())
            {
                (void)DrainResolvedDialogOnItsLine();
            }
            continue;
        }

        // Topmost window under the cursor. Used twice below — once
        // by the cursor-shape hit-test (assigned to `over_resize`)
        // and once by the right-click target lookup (assigned to
        // `hit`). The window list cannot mutate during this
        // iteration (we hold the compositor lock acquired above),
        // so one walk is correct for both. On a debug build with
        // KASAN this halves the dominant per-packet cost — the
        // walk is shadow-checked on every pointer chase, and the
        // ring-3 smoke battery puts 13+ windows on the list.
        const auto cached_topmost_under_cursor = duetos::drivers::video::WindowTopmostAt(cx, cy);

        // Desktop-icon hover highlight. Only when the cursor is on the bare
        // desktop (no window or taskbar under it). DesktopIconSetHover
        // returns true only when the hovered icon actually changes, so the
        // recompose below fires at most once per icon crossing, never per
        // packet (the discipline that keeps the PS/2 ring from overflowing).
        const int desk_icon_hover =
            (cached_topmost_under_cursor == duetos::drivers::video::kWindowInvalid && on == OverlaySurface::Desktop)
                ? duetos::drivers::video::DesktopIconHitTest(cx, cy)
                : -1;
        const bool icon_hover_changed = duetos::drivers::video::DesktopIconSetHover(desk_icon_hover);

        // Track menu hover. Cheap when no menu is open. When
        // open, this updates the highlighted row so the next
        // compose paints it. `menu_hover_changed` drives the
        // forced recompose below: only repaint when the
        // highlighted row actually moved, not on every cursor
        // jiggle within a row (the cursor sprite itself is
        // already repainted by CursorMove above).
        // Each surface tracks the pointer only while it is the one under it;
        // the strip and the menu are told when the pointer left them, so no
        // row stays lit (or stays armed for Enter) under something else.
        const bool alt_tab_hover_changed =
            on == OverlaySurface::AltTabHud && duetos::drivers::video::AltTabHudTrackHover(cx, cy);
        const bool quick_hover_changed =
            on == OverlaySurface::QuickLauncher && duetos::drivers::video::QuickLauncherFeedMouse(cx, cy, false);
        const bool aero_start_hover_changed =
            on == OverlaySurface::AeroStart && duetos::drivers::video::AeroStartMenuHandleMouse(cx, cy, false);
        const bool duet_start_hover_changed =
            on == OverlaySurface::DuetStart && duetos::drivers::video::DuetStartMenuHandleMouse(cx, cy, false);
        const bool on_strip = on == OverlaySurface::TopStrip || on == OverlaySurface::TopStripMenu;
        const bool top_strip_hover_changed =
            duetos::drivers::video::TopStripHandleHover(on_strip ? cx : ~0u, on_strip ? cy : ~0u);
        const bool on_osk = on == OverlaySurface::Osk;
        const bool osk_hover_changed =
            duetos::drivers::video::OskIsVisible() &&
            duetos::drivers::video::OskHandleMouse(on_osk ? cx : ~0u, on_osk ? cy : ~0u, false, false);
        bool snap_grid_hover_changed = false;
        if (duetos::drivers::video::IsDuetAeroTheme(duetos::drivers::video::ThemeCurrentId()) &&
            duetos::drivers::video::ShellStyleCurrent().snap_grid_hover_enabled && on <= OverlaySurface::SnapGrid)
        {
            const auto max_hover_win = cached_topmost_under_cursor;
            if (max_hover_win != duetos::drivers::video::kWindowInvalid &&
                duetos::drivers::video::WindowPointInMaxBox(max_hover_win, cx, cy))
            {
                duetos::u32 wx = 0, wy = 0, ww = 0, wh = 0;
                if (duetos::drivers::video::WindowGetBounds(max_hover_win, &wx, &wy, &ww, &wh))
                {
                    const duetos::u32 eff_tbh = duetos::drivers::video::WindowEffectiveTitleHeight(max_hover_win);
                    const auto ab = duetos::drivers::video::ComputeAeroTitlebarButtons(wx, wy, ww, eff_tbh, false);
                    if (ab.present && (!duetos::drivers::video::DesktopSnapGridIsOpen() ||
                                       duetos::drivers::video::DesktopSnapGridWindow() != max_hover_win))
                    {
                        duetos::drivers::video::DesktopSnapGridShowForWindow(max_hover_win, ab.max.x, ab.max.y,
                                                                             ab.max.w, ab.max.h);
                        snap_grid_hover_changed = true;
                    }
                }
            }
            if (duetos::drivers::video::DesktopSnapGridIsOpen())
            {
                duetos::drivers::video::DesktopSnapGridUpdateHover(cx, cy);
                const auto pop_w = duetos::drivers::video::DesktopSnapGridWindow();
                duetos::u32 px = 0, py = 0, pw = 0, ph = 0;
                bool keep_open = false;
                if (pop_w != duetos::drivers::video::kWindowInvalid &&
                    duetos::drivers::video::WindowGetBounds(pop_w, &px, &py, &pw, &ph))
                {
                    const duetos::u32 eff_tbh = duetos::drivers::video::WindowEffectiveTitleHeight(pop_w);
                    const auto ab = duetos::drivers::video::ComputeAeroTitlebarButtons(px, py, pw, eff_tbh, false);
                    const auto fb = duetos::drivers::video::FramebufferGet();
                    const auto pop_r = duetos::drivers::video::ComputeSnapGridPopoverRect(
                        ab.max.x, ab.max.y, ab.max.w, ab.max.h, fb.width ? fb.width : 1024u,
                        fb.height ? fb.height : 768u);
                    const duetos::drivers::video::SnapRect max_rect{ab.max.x, ab.max.y, ab.max.w, ab.max.h};
                    if (duetos::drivers::video::SnapGridKeepOpenForPointer(max_rect, pop_r, cx, cy))
                    {
                        keep_open = true;
                    }
                }
                if (!keep_open)
                {
                    duetos::drivers::video::DesktopSnapGridHide();
                    snap_grid_hover_changed = true;
                }
            }
        }
        else if (on > OverlaySurface::SnapGrid && duetos::drivers::video::DesktopSnapGridIsOpen())
        {
            duetos::drivers::video::DesktopSnapGridHide();
            snap_grid_hover_changed = true;
        }
        const bool on_menu = on == OverlaySurface::PopupMenu;
        const bool menu_hover_changed =
            duetos::drivers::video::MenuTrackHoverAt(on_menu ? cx : ~0u, on_menu ? cy : ~0u);

        // Tooltip hover tracker. Records widget-under-cursor
        // + first-hover tick so a 1-second linger can promote
        // to a tooltip on the next compose.
        const bool tooltip_dropped = duetos::drivers::video::WidgetTooltipTrack(cx, cy, duetos::arch::TimerTicks());

        // Modal-input session (Move / Size from system menu)
        // — feed every motion frame to the registered handler
        // so the window follows the cursor live.
        if (duetos::drivers::video::ModalInputIsActive())
        {
            duetos::drivers::video::ModalInputOnMotion(cx, cy);
        }
        // DnD ghost follows the cursor every motion frame
        // while a drag is live.
        if (duetos::drivers::video::DndIsActive())
        {
            duetos::drivers::video::DndUpdateCursor(cx, cy);
        }

        // Cursor-shape hit-test. Skipped while Wait is active
        // (the long-op holder owns the shape). Otherwise:
        // hovering a button widget → Hand; hovering Notes /
        // Browser editable client area → IBeam; PE-owned window
        // with a Win32 SetCursor-requested shape → that shape;
        // everywhere else → Arrow. The CursorSetShape change-gate
        // keeps per-packet calls cheap when the shape doesn't
        // move.
        //
        // Priority order: kernel-owned chrome rules (resize bands,
        // Hand-on-button, native IBeam) win over the PE-requested
        // shape. The PE request replaces the unconditional Arrow
        // fallback for windows whose owning process has called
        // user32!SetCursor (see SYS_GDI_SET_CURSOR handler) — so
        // a PE drawing its own text-edit area can set IBeam and
        // have it honored on every motion packet, but the kernel
        // still wins when the cursor is over a resize band or a
        // button-widget on top of the PE window.
        if (duetos::drivers::video::CursorGetShape() != duetos::drivers::video::CursorShape::Wait)
        {
            using duetos::drivers::video::CursorShape;
            using duetos::drivers::video::WindowResizeEdge;
            CursorShape want = CursorShape::Arrow;
            bool want_chosen = false; // gates the PE-request fallback
            // The shape belongs to what is under the pointer, like the click: a
            // window hidden by an overlay has none here, unless it holds a
            // button and the gesture goes on.
            const bool window_shape =
                on == OverlaySurface::Desktop || pointer.BelowHolds() || drag.active || resize.active || sb_drag.active;
            const auto over_resize =
                window_shape ? cached_topmost_under_cursor : duetos::drivers::video::kWindowInvalid;
            WindowResizeEdge edge = WindowResizeEdge::None;
            if (over_resize != duetos::drivers::video::kWindowInvalid)
            {
                edge = duetos::drivers::video::WindowPointInResizeEdge(over_resize, cx, cy);
            }
            if (edge == WindowResizeEdge::Left || edge == WindowResizeEdge::Right)
            {
                want = CursorShape::ResizeEW;
                want_chosen = true;
            }
            else if (edge == WindowResizeEdge::Top || edge == WindowResizeEdge::Bottom)
            {
                want = CursorShape::ResizeNS;
                want_chosen = true;
            }
            else if (edge == WindowResizeEdge::TopLeft || edge == WindowResizeEdge::BottomRight)
            {
                want = CursorShape::ResizeNWSE;
                want_chosen = true;
            }
            else if (edge == WindowResizeEdge::TopRight || edge == WindowResizeEdge::BottomLeft)
            {
                want = CursorShape::ResizeNESW;
                want_chosen = true;
            }
            else if (window_shape && duetos::drivers::video::WidgetCursorOverButton(cx, cy))
            {
                want = CursorShape::Hand;
                want_chosen = true;
            }
            else if (over_resize != duetos::drivers::video::kWindowInvalid &&
                     !duetos::drivers::video::WindowPointInTitle(over_resize, cx, cy) &&
                     (over_resize == duetos::apps::notes::NotesWindow() ||
                      over_resize == duetos::apps::browser::BrowserWindow()))
            {
                want = CursorShape::IBeam;
                want_chosen = true;
            }
            // No kernel-owned rule matched — consult the
            // per-window PE-requested cursor shape (set via
            // SYS_GDI_SET_CURSOR). Only honored when the cursor is
            // over a window that called SetCursor; otherwise the
            // Arrow default falls through. Title-bar hits keep the
            // Arrow fallback so window chrome stays predictable
            // even when the PE requests something for the client
            // area.
            if (!want_chosen && over_resize != duetos::drivers::video::kWindowInvalid &&
                !duetos::drivers::video::WindowPointInTitle(over_resize, cx, cy))
            {
                duetos::u8 pe_shape = 0;
                if (duetos::drivers::video::WindowGetRequestedCursorShape(over_resize, &pe_shape))
                {
                    // Clamp to the known enum range. Out-of-range
                    // values (a future enum extension a stale
                    // kernel doesn't recognise) collapse to Arrow
                    // so the cursor never paints uninitialised
                    // sprite memory.
                    if (pe_shape <= static_cast<duetos::u8>(CursorShape::ResizeNWSE))
                    {
                        want = static_cast<CursorShape>(pe_shape);
                    }
                }
            }
            duetos::drivers::video::CursorSetShape(want);
        }

        // The widget table and the per-app pointer handlers keep their own
        // pressed state (ButtonWidget::pressed, AppButton Pressed, each app's
        // previous-button bit) and act on the release. They are fed only from
        // here, and `line_arbiter.apps` records every mask they were given.
        auto route_to_apps = [&](duetos::u8 raw_mask, duetos::u8 eff_mask)
        {
            const duetos::u32 hit = duetos::drivers::video::WidgetRouteMouse(cx, cy, eff_mask);
            if (hit != duetos::drivers::video::kWidgetInvalid)
            {
                SerialWrite("[ui] widget event id=");
                SerialWriteHex(hit);
                SerialWrite("\n");
                // Dispatch to app-level handlers. Each app
                // claims a private ID range (see Calculator's
                // kIdBase); non-claiming handlers return false
                // and the event is just logged above.
                duetos::apps::calculator::CalculatorOnWidgetEvent(hit);
                duetos::apps::settings::SettingsOnWidgetEvent(hit);
            }
            // The native apps do their own hit-testing against their client
            // rectangle, which a covered or closed window has too. So each of
            // them sees every packet (a pressed or hovered control must learn
            // that the pointer left), but only the one whose window is on top
            // is told where the pointer is; the rest get a point that is in
            // no rectangle. While they hold a button that is the window the
            // press landed on, wherever the pointer is by then.
            struct NativeApp
            {
                duetos::drivers::video::WindowHandle (*window)();
                void (*mouse_input)(duetos::u32, duetos::u32, duetos::u8);
            };
            static constexpr NativeApp kNativeApps[] = {
                {&duetos::apps::calculator::CalculatorWindow, &duetos::apps::calculator::CalculatorMouseInput},
                {&duetos::apps::notes::NotesWindow, &duetos::apps::notes::NotesMouseInput},
                {&duetos::apps::files::FilesWindow, &duetos::apps::files::FilesMouseInput},
                {&duetos::apps::taskman::TaskmanWindow, &duetos::apps::taskman::TaskmanMouseInput},
                {&duetos::apps::settings::SettingsWindow, &duetos::apps::settings::SettingsMouseInput},
                {&duetos::apps::browser::BrowserWindow, &duetos::apps::browser::BrowserMouseInput},
                {&duetos::apps::calendar::CalendarWindow, &duetos::apps::calendar::CalendarMouseInput},
                {&duetos::apps::imageview::ImageViewWindow, &duetos::apps::imageview::ImageViewMouseInput},
                {&duetos::apps::clock::ClockWindow, &duetos::apps::clock::ClockMouseInput},
                {&duetos::apps::hexview::HexViewWindow, &duetos::apps::hexview::HexViewMouseInput},
                {&duetos::apps::notify_center::NotifyCenterWindow,
                 &duetos::apps::notify_center::NotifyCenterMouseInput},
                {&duetos::apps::charmap::CharMapWindow, &duetos::apps::charmap::CharMapMouseInput},
                {&duetos::apps::devicemgr::DeviceMgrWindow, &duetos::apps::devicemgr::DeviceMgrMouseInput},
                {&duetos::apps::firewall::FirewallWindow, &duetos::apps::firewall::FirewallMouseInput},
                {&duetos::apps::help::HelpWindow, &duetos::apps::help::HelpMouseInput},
                {&duetos::apps::netstatus::NetStatusWindow, &duetos::apps::netstatus::NetStatusMouseInput},
                {&duetos::apps::sysmon::SysmonWindow, &duetos::apps::sysmon::SysmonMouseInput},
                {&duetos::apps::about::AboutWindow, &duetos::apps::about::AboutMouseInput},
            };
            if (!line_arbiter.apps.Held())
                apps_window = cached_topmost_under_cursor;
            for (const NativeApp& app : kNativeApps)
            {
                const bool on_top = app.window() == apps_window;
                app.mouse_input(on_top ? cx : ~0u, on_top ? cy : ~0u, raw_mask);
            }
        };
        // Cancel packet: these consumers get the release now, on the Remote
        // line this iteration is bound to, even when a drag or an overlay
        // would otherwise keep the packet from them. (Not at the login gate,
        // which returned above: nothing reaches the desktop while it is up.)
        bool apps_served = false;
        if (cancel_packet && line_arbiter.apps.Held())
        {
            route_to_apps(0, 0);
            line_arbiter.apps.Deliver(duetos::drivers::input::InputSource::Remote, 0);
            apps_served = true;
        }

        // Set by the block that acted on this packet's left press; the later
        // ones stand down.
        bool menu_handled = false;
        bool need_compose = osk_released;
        bool composed_this_iter = false;
        duetos::drivers::video::QuickLaunchAction quick_mouse_action{};
        duetos::drivers::video::ControlCenterAction cc_mouse_action{};
        duetos::drivers::video::AeroStartAction aero_start_mouse_action{};
        duetos::drivers::video::QuickLaunchAction duet_start_mouse_action{};
        bool duet_start_mouse_remote = false;
        bool quick_mouse_remote = false;
        bool aero_start_mouse_remote = false;
        duetos::drivers::video::TopStripAction top_strip_mouse_action{};
        bool cc_open_pill_requested = false;
        duetos::u32 cc_open_pill_x = 0u;
        duetos::u32 cc_open_pill_y = 0u;
        const auto pressed_on = [&](OverlaySurface surface)
        { return !menu_handled && pointer.left.PressedOn(surface); };

        // A press of either button on the desktop, a bar or a menu closes the
        // flyouts beside it, and goes on to what it landed on. The controls
        // that toggle a flyout ask what was open before this press: it is
        // closed now, and opening it again would make the click do nothing.
        const bool calendar_was_open = duetos::drivers::video::CalendarIsOpen();
        const bool net_panel_was_open =
            duetos::drivers::video::NetPanelCurrentMode() == duetos::drivers::video::NetPanelMode::Full;
        const bool volume_was_open = duetos::drivers::video::VolumeFlyoutIsOpen();
        const bool tray_was_open = duetos::drivers::video::TrayFlyoutIsOpen();
        const bool control_center_was_open = duetos::drivers::video::ControlCenterIsOpen();
        if ((press_edge || right_press) && duetos::drivers::video::OverlayPressClosesFlyouts(on) &&
            CloseFlyoutsExceptLocked(on))
        {
            SerialWrite("[ui] flyout close (press outside)\n");
            need_compose = true;
        }

        // Right-click opens a context menu. Different item set
        // depending on what's under the cursor:
        //   - Taskbar: skip (no right-click menu there yet).
        //   - Title bar (any window): system menu (Restore /
        //     Move / Size / Min / Max / Close), ctx = HWND.
        //   - Native (kernel-app) window body: enriched
        //     window menu (Raise + Min/Max/Restore/Close),
        //     ctx = HWND. Also lets the Files app intercept
        //     to show its per-row menu.
        //   - PE (user-process) window body: NO kernel menu
        //     opens. Instead a WM_CONTEXTMENU is posted (see
        //     the PE mouse-routing block below) so the app
        //     can call TrackPopupMenu itself.
        //   - Desktop: desktop menu (ABOUT / CYCLE / LIST /
        //     TTY), ctx = 0.
        // If a menu is already open, a right-click simply
        // closes it — matches Windows behaviour. The other
        // surfaces have no right-button action: the press ends
        // there, and is none on what they hide.
        bool pe_right_skip = false;
        if (right_press)
        {
            if (on == OverlaySurface::QuickLauncher)
            {
                duetos::drivers::video::QuickLauncherClose();
                SerialWrite("[ui] quick-launcher dismiss (rclick)\n");
            }
            else if (on == OverlaySurface::DuetStart)
            {
                duetos::drivers::video::DuetStartMenuClose();
                SerialWrite("[ui] start menu dismiss (rclick)\n");
            }
            else if (on == OverlaySurface::AeroStart)
            {
                duetos::drivers::video::AeroStartMenuClose();
                SerialWrite("[ui] start menu dismiss (rclick)\n");
            }
            else if (on == OverlaySurface::AltTabHud)
            {
                duetos::drivers::video::AltTabHudClose();
                SerialWrite("[ui] alt-tab dismiss (rclick)\n");
            }
            else if (on == OverlaySurface::PopupMenu)
            {
                // If the open menu belongs to a PE
                // TrackPopupMenu syscall, signal cancel so the
                // syscall returns 0. Then close.
                if (duetos::drivers::video::MenuContext() == duetos::subsystems::win32::kTrackPopupSentinelCtx)
                {
                    duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
                }
                duetos::drivers::video::MenuClose();
            }
            else if (on == OverlaySurface::TopStripMenu)
            {
                duetos::drivers::video::TopStripCloseMenu();
                SerialWrite("[ui] strip menu dismiss (rclick)\n");
            }
            else if (on == OverlaySurface::Taskbar)
            {
                const duetos::u32 tab_hit = duetos::drivers::video::TaskbarTabAt(cx, cy);
                if (tab_hit != duetos::drivers::video::kWindowInvalid)
                {
                    duetos::drivers::video::MenuOpenWindow(
                        kTaskbarTabMenuItems, sizeof(kTaskbarTabMenuItems) / sizeof(kTaskbarTabMenuItems[0]), cx, cy,
                        kMenuCtxTaskbarTab, duetos::drivers::video::WindowPublicHandle(tab_hit));
                    SerialWrite("[ui] right-click target=taskbar-tab window=");
                    SerialWriteHex(tab_hit);
                    SerialWrite("\n");
                }
                else
                {
                    duetos::drivers::video::MenuOpen(
                        kTaskbarMenuItems, sizeof(kTaskbarMenuItems) / sizeof(kTaskbarMenuItems[0]), cx, cy, 0);
                    SerialWrite("[ui] right-click target=taskbar\n");
                }
            }
            else if (on == OverlaySurface::Desktop)
            {
                const auto hit = cached_topmost_under_cursor;
                if (hit != duetos::drivers::video::kWindowInvalid)
                {
                    const bool in_title = duetos::drivers::video::WindowPointInTitle(hit, cx, cy);
                    if (in_title)
                    {
                        duetos::drivers::video::MenuOpenWindow(
                            kSystemMenuItems, sizeof(kSystemMenuItems) / sizeof(kSystemMenuItems[0]), cx, cy, hit,
                            duetos::drivers::video::WindowPublicHandle(hit));
                        SerialWrite("[ui] right-click target=title window=");
                        SerialWriteHex(hit);
                        SerialWrite("\n");
                    }
                    else
                    {
                        const duetos::u64 owner_pid = duetos::drivers::video::WindowOwnerPid(hit);
                        if (owner_pid > 0)
                        {
                            // PE window body: defer to the
                            // app via WM_CONTEXTMENU.
                            pe_right_skip = true;
                            SerialWrite("[ui] right-click target=client (pe) window=");
                            SerialWriteHex(hit);
                            SerialWrite("\n");
                        }
                        else if (hit == duetos::apps::files::FilesWindow() &&
                                 duetos::apps::files::FilesOnRightClick(cx, cy))
                        {
                            // Files app claimed it (per-row
                            // context menu opened). No-op
                            // here; the menu is up.
                            SerialWrite("[ui] right-click target=client (files) window=");
                            SerialWriteHex(hit);
                            SerialWrite("\n");
                        }
                        else if (hit == duetos::apps::terminal::TerminalWindow())
                        {
                            // Terminal body: COPY/PASTE/CLEAR popup.
                            duetos::drivers::video::MenuOpenWindow(
                                kTerminalMenuItems, sizeof(kTerminalMenuItems) / sizeof(kTerminalMenuItems[0]), cx, cy,
                                hit, duetos::drivers::video::WindowPublicHandle(hit));
                            SerialWrite("[ui] right-click target=client (terminal) window=");
                            SerialWriteHex(hit);
                            SerialWrite("\n");
                        }
                        else
                        {
                            duetos::drivers::video::MenuOpenWindow(
                                kWindowMenuItems, sizeof(kWindowMenuItems) / sizeof(kWindowMenuItems[0]), cx, cy, hit,
                                duetos::drivers::video::WindowPublicHandle(hit));
                            SerialWrite("[ui] right-click target=client (native) window=");
                            SerialWriteHex(hit);
                            SerialWrite("\n");
                        }
                    }
                }
                else
                {
                    duetos::drivers::video::MenuOpen(
                        kDesktopMenuItems, sizeof(kDesktopMenuItems) / sizeof(kDesktopMenuItems[0]), cx, cy, 0);
                    SerialWrite("[ui] right-click target=desktop\n");
                }
            }
            // This press has an owner until the button comes up: the PE window
            // that is about to get WM_RBUTTONDOWN, or else the shell. A left
            // press in the same packet is over too when the shell answered.
            pointer.right.shell = !pe_right_skip;
            if (!pe_right_skip)
            {
                menu_handled = press_edge;
            }
            need_compose = true;
        }

        // A left press goes to the block of the surface it landed on
        // (pressed_on): a menu's row fires or the menu closes; a bar's
        // control or tab acts; on a window, close box, title bar (raise and
        // drag) or body (raise; the window gets the press below).
        // A drag-and-drop drops here; a keyboard Move / Size commits here.
        if (pressed_on(OverlaySurface::DragSession))
        {
            if (duetos::drivers::video::DndIsActive())
            {
                duetos::drivers::video::DndResolveAt(cx, cy);
            }
            else
            {
                duetos::drivers::video::ModalInputOnPress(cx, cy);
            }
            menu_handled = true;
        }
        // MessageBox / InputBox: the dialog runs OK / Cancel hit-tests and
        // dismissal itself. Its callback is drained below, right after
        // CompositorUnlock(), so FAT32/storage or NotifyShow callbacks never
        // nest under the compositor lock.
        if (pressed_on(OverlaySurface::Dialog))
        {
            duetos::drivers::video::DialogOnPress(cx, cy);
            menu_handled = true;
        }
        // A press on the toast takes it off the screen, and what it covered
        // is there for the next one.
        if (pressed_on(OverlaySurface::Toast))
        {
            duetos::drivers::video::NotifyDismiss();
            SerialWrite("[ui] toast dismiss\n");
            menu_handled = true;
        }
        // Aurora Alt+Tab HUD mouse click: click a card to switch, click outside
        // to dismiss; consume clicks over the overlay padding cleanly.
        if (pressed_on(OverlaySurface::AltTabHud))
        {
            const duetos::i32 card = duetos::drivers::video::AltTabHudHitTest(cx, cy);
            if (card >= 0)
            {
                duetos::drivers::video::AltTabHudSelectIndex(static_cast<duetos::u32>(card));
                const auto switched = duetos::drivers::video::AltTabHudCommitSelection();
                SerialWrite("[ui] alt-tab click window=");
                SerialWriteHex(switched);
                SerialWrite("\n");
                need_compose = true;
            }
            else if (!duetos::drivers::video::AltTabHudContains(cx, cy))
            {
                duetos::drivers::video::AltTabHudClose();
                SerialWrite("[ui] alt-tab dismiss\n");
                need_compose = true;
            }
            menu_handled = true;
        }
        if (pressed_on(OverlaySurface::SnapGrid))
        {
            (void)duetos::drivers::video::DesktopSnapGridHandleClick(cx, cy);
            menu_handled = true;
        }
        // The Control Center follows the pointer while it is on it, and holds
        // a slider drag that began there wherever the pointer goes. (The tray
        // icons' panel has no control of its own.)
        if (duetos::drivers::video::ControlCenterIsOpen() &&
            (press_edge ? pressed_on(OverlaySurface::TrayFlyout)
                        : (pointer.left.HeldBy(OverlaySurface::TrayFlyout) ||
                           (on == OverlaySurface::TrayFlyout && !left_down))) &&
            duetos::drivers::video::ControlCenterFeedMouse(cx, cy, press_edge, release_edge, left_down))
        {
            cc_mouse_action = duetos::drivers::video::ControlCenterTakePendingAction();
            need_compose = true;
            menu_handled = press_edge;
        }
        // Aero start menu: a press beside the panel closes it.
        if (pressed_on(OverlaySurface::AeroStart))
        {
            if (duetos::drivers::video::AeroStartMenuHandleMouse(cx, cy, true))
            {
                aero_start_mouse_action = duetos::drivers::video::AeroStartMenuTakePendingAction();
                aero_start_mouse_remote = duetos::drivers::video::AeroStartMenuNeedsRemoteLine();
            }
            else if (!duetos::drivers::video::AeroStartMenuContains(cx, cy))
            {
                duetos::drivers::video::AeroStartMenuClose();
            }
            menu_handled = true;
        }
        // Duet start menu: a press on a tile, a row or a power button
        // activates it (the action runs after the lock drops, on its line);
        // a press anywhere else, the Start button included, dismisses the
        // menu. The wheel scrolls the app list.
        if (pressed_on(OverlaySurface::DuetStart))
        {
            (void)duetos::drivers::video::DuetStartMenuHandleMouse(cx, cy, true);
            duet_start_mouse_action = duetos::drivers::video::DuetStartMenuTakePendingAction();
            duet_start_mouse_remote = duetos::drivers::video::DuetStartMenuNeedsRemoteLine();
            menu_handled = true;
        }
        if (p.dz != 0 && on == OverlaySurface::DuetStart && duetos::drivers::video::DuetStartMenuContains(cx, cy) &&
            duetos::drivers::video::DuetStartMenuWheel(static_cast<duetos::i32>(p.dz)))
        {
            need_compose = true;
        }
        if (pressed_on(OverlaySurface::QuakeShell))
        {
            (void)duetos::drivers::video::QuakeShellFeedMouse(cx, cy, true);
            menu_handled = true;
        }
        if (pressed_on(OverlaySurface::Osk))
        {
            (void)duetos::drivers::video::OskHandleMouse(cx, cy, true, false);
            menu_handled = true;
        }
        {
            duetos::u32 hover_close_win = duetos::drivers::video::kWindowInvalid;
            if (pressed_on(OverlaySurface::TaskbarPreview) &&
                duetos::drivers::video::TaskbarHoverPreviewCloseHit(cx, cy, &hover_close_win) &&
                hover_close_win != duetos::drivers::video::kWindowInvalid)
            {
                const auto wh = static_cast<duetos::drivers::video::WindowHandle>(hover_close_win);
                if (duetos::drivers::video::WindowOwnerPid(wh) > 0)
                {
                    duetos::drivers::video::WindowPostMessage(wh, 0x0010u, 0, 0);
                }
                else
                {
                    duetos::drivers::video::WindowSetVisible(wh, false);
                }
                need_compose = true;
                menu_handled = true;
            }
        }
        if (pressed_on(OverlaySurface::TopStrip) || pressed_on(OverlaySurface::TopStripMenu))
        {
            if (duetos::drivers::video::TopStripHandleClick(cx, cy))
            {
                using duetos::drivers::video::TopStripActionKind;
                top_strip_mouse_action = duetos::drivers::video::TopStripTakePendingAction();
                // Both toggle, and this press has closed the panel already.
                if ((top_strip_mouse_action.kind == TopStripActionKind::ToggleCalendar && calendar_was_open) ||
                    (top_strip_mouse_action.kind == TopStripActionKind::OpenControlCenter && control_center_was_open))
                {
                    top_strip_mouse_action = {};
                }
            }
            menu_handled = true;
        }
        // Aurora Quick-Search / Command Palette modal mouse click: click a row
        // to activate (deferred outside CompositorLock), click outside to dismiss.
        if (pressed_on(OverlaySurface::QuickLauncher))
        {
            (void)duetos::drivers::video::QuickLauncherFeedMouse(cx, cy, true);
            quick_mouse_action = duetos::drivers::video::QuickLauncherTakePendingAction();
            quick_mouse_remote = duetos::drivers::video::QuickLauncherNeedsRemoteLine();
            need_compose = true;
            menu_handled = true;
        }
        if (pressed_on(OverlaySurface::PopupMenu))
        {
            // Track stack depth around MenuItemAt so we can
            // detect "click on a submenu row opened a child
            // panel" — in that case the menu stays up and no
            // dispatch happens.
            const duetos::u32 ctx = duetos::drivers::video::MenuContext();
            const duetos::u32 window_identity = duetos::drivers::video::MenuWindowIdentity();
            const duetos::u32 prev_depth = duetos::drivers::video::MenuStackDepth();
            const duetos::u32 action = duetos::drivers::video::MenuItemAt(cx, cy);
            const bool menu_remote = duetos::drivers::video::MenuNeedsRemoteLine();
            const duetos::u32 new_depth = duetos::drivers::video::MenuStackDepth();
            if (new_depth > prev_depth)
            {
                // Submenu opened — keep menu up, dispatch nothing.
                need_compose = true;
            }
            else
            {
                // A pick is delivered by the dispatch; a plain close reports "cancel".
                if (action != 0)
                    duetos::drivers::video::MenuCloseAfterPick();
                else
                    duetos::drivers::video::MenuClose();
                if (action != 0)
                {
                    DispatchBootMenuActionOnItsLine(action, ctx, window_identity, menu_remote);
                }
                else if (ctx == duetos::subsystems::win32::kTrackPopupSentinelCtx)
                {
                    duetos::subsystems::win32::TrackPopupCompleteFromKernel(0);
                }
                need_compose = true;
            }
            menu_handled = true;
        }

        // Click on the clock/date widget toggles the calendar
        // popup. Tested BEFORE the start-menu branch because
        // the clock lives on the opposite side of the
        // taskbar; a hit here can never overlap the START
        // rect.
        if (pressed_on(OverlaySurface::Taskbar))
        {
            duetos::u32 kx = 0, ky = 0, kw = 0, kh = 0;
            duetos::drivers::video::TaskbarClockBounds(&kx, &ky, &kw, &kh);
            if (kw > 0 && cx >= kx && cx < kx + kw && cy >= ky && cy < ky + kh)
            {
                if (!calendar_was_open)
                {
                    // Anchor upper-left so the popup sits
                    // flush above the taskbar's top edge.
                    const duetos::u32 ph = duetos::drivers::video::CalendarPanelHeight();
                    const duetos::u32 pw = duetos::drivers::video::CalendarPanelWidth();
                    const duetos::u32 ax = (kx + kw > pw) ? (kx + kw - pw) : 0;
                    const duetos::u32 ay = (ky > ph) ? ky - ph : 0;
                    duetos::drivers::video::CalendarOpen(ax, ay);
                    SerialWrite("[ui] calendar open\n");
                }
                need_compose = true;
                menu_handled = true;
            }
        }

        // Clicking inside an open calendar drives `<`/`>` month stepping
        // and header click-to-today.
        if (pressed_on(OverlaySurface::Calendar))
        {
            (void)duetos::drivers::video::CalendarOnPress(cx, cy);
            menu_handled = true;
        }

        // Desktop icons — double-click on a bare-desktop icon raises its
        // app. Gated on "no window under the cursor" so an icon covered
        // by a window is never clickable (icons paint beneath windows).
        // Double-click uses the same tick window as title-bar dbl-click.
        if (pressed_on(OverlaySurface::Desktop) &&
            cached_topmost_under_cursor == duetos::drivers::video::kWindowInvalid)
        {
            const int icon = duetos::drivers::video::DesktopIconHitTest(cx, cy);
            if (icon >= 0)
            {
                static duetos::u64 s_icon_dc_tick = 0;
                static int s_icon_dc_idx = -1;
                const duetos::u64 dc_ticks = duetos::drivers::video::WindowDoubleClickTicks();
                const duetos::u64 now_tick = duetos::arch::TimerTicks();
                const bool is_dbl = (s_icon_dc_idx == icon) && (now_tick - s_icon_dc_tick <= dc_ticks);
                if (is_dbl)
                {
                    duetos::drivers::video::DesktopIconActivate(icon);
                    need_compose = true;
                    s_icon_dc_idx = -1; // consume so a triple-click doesn't re-fire
                    SerialWrite("[ui] desktop icon launch idx=");
                    SerialWriteHex(static_cast<duetos::u64>(icon));
                    SerialWrite("\n");
                }
                else
                {
                    s_icon_dc_tick = now_tick;
                    s_icon_dc_idx = icon;
                }
                menu_handled = true; // claim the click; don't fall through to window/start chain
            }
        }

        // --- Network flyout handlers ---------------------------
        //
        // Hover-preview + click-toggle on the NET tray cell,
        // mirroring the Windows / GNOME bottom-right Wi-Fi flyout.
        // State machine:
        //   - Cursor over cell + no mode → open Preview.
        //   - Click on cell + Preview open → upgrade to Full.
        //   - Click on cell + Full open → close.
        //   - Cursor leaves cell + panel + mode is Preview →
        //     close (Full sticks through hover-out by design).
        //   - Click outside Full panel → close.
        //   - Click on RENEW button inside Full → kick DHCP.
        // Aero Control Center trigger pill (Guard / Net / Audio) on taskbar, evaluated
        // BEFORE legacy tray handlers so legacy cells never shadow it.
        if (pressed_on(OverlaySurface::Taskbar) &&
            duetos::drivers::video::IsDuetAeroTheme(duetos::drivers::video::ThemeCurrentId()))
        {
            duetos::u32 ccx = 0, ccy = 0, ccw = 0, cch = 0;
            duetos::drivers::video::TaskbarControlCenterBounds(&ccx, &ccy, &ccw, &cch);
            if (ccw > 0 && cx >= ccx && cx < ccx + ccw && cy >= ccy && cy < ccy + cch)
            {
                if (!control_center_was_open)
                {
                    cc_open_pill_requested = true;
                    cc_open_pill_x = ccx + ccw;
                    cc_open_pill_y = ccy;
                }
                menu_handled = true;
            }
        }

        // Legacy taskbar tray cells (network, volume, chevron) for themes 0..9.
        // The panels they open answer on every theme: on Aero the Quick
        // Launcher opens them.
        const bool tray_cells = !duetos::drivers::video::IsDuetAeroTheme(duetos::drivers::video::ThemeCurrentId());
        {
            duetos::u32 nx = 0, ny = 0, nw = 0, nh = 0;
            duetos::drivers::video::TaskbarNetCellBounds(&nx, &ny, &nw, &nh);
            const bool over_cell = tray_cells && (nw > 0) && cx >= nx && cx < nx + nw && cy >= ny && cy < ny + nh;
            const auto net_mode = duetos::drivers::video::NetPanelCurrentMode();

            if (pressed_on(OverlaySurface::NetPanel))
            {
                if (net_mode == duetos::drivers::video::NetPanelMode::Full &&
                    duetos::drivers::video::NetPanelRenewButtonContains(cx, cy))
                {
                    (void)duetos::drivers::video::NetPanelDoRenew();
                    SerialWrite("[ui] netpanel renew\n");
                }
                menu_handled = true;
            }
            // Click on the NET tray cell — toggle modes.
            else if (pressed_on(OverlaySurface::Taskbar) && over_cell)
            {
                if (!net_panel_was_open)
                {
                    // Always (re-)open in Full mode on click,
                    // even if Preview was already up — clicking
                    // is the explicit "show me everything" gesture.
                    const duetos::u32 fw = 320; // matches netpanel kFullW
                    duetos::drivers::video::NetPanelOpen(0, 0, duetos::drivers::video::NetPanelMode::Full);
                    const duetos::u32 fh = duetos::drivers::video::NetPanelHeight();
                    const duetos::u32 ax = (nx + nw > fw) ? (nx + nw - fw) : 0;
                    const duetos::u32 ay = (ny > fh) ? ny - fh : 0;
                    duetos::drivers::video::NetPanelOpen(ax, ay, duetos::drivers::video::NetPanelMode::Full);
                    SerialWrite("[ui] netpanel open (full)\n");
                }
                menu_handled = true;
            }
            // Hover open / close — runs every packet, no
            // press_edge gate. Only mutates state if the panel
            // isn't already in Full mode (Full ignores hover-out).
            // One panel at a time: not while the user has another one up.
            else if (over_cell && on == OverlaySurface::Taskbar &&
                     net_mode == duetos::drivers::video::NetPanelMode::Closed &&
                     duetos::drivers::video::OverlayKeyboardOwner() == OverlaySurface::Desktop)
            {
                const duetos::u32 pw = 220; // matches netpanel kPreviewW
                const duetos::u32 ph = 56;  // matches kPreviewH
                const duetos::u32 ax = (nx + nw > pw) ? (nx + nw - pw) : 0;
                const duetos::u32 ay = (ny > ph) ? ny - ph : 0;
                duetos::drivers::video::NetPanelOpen(ax, ay, duetos::drivers::video::NetPanelMode::Preview);
                SerialWrite("[ui] netpanel hover preview\n");
                need_compose = true;
            }
            else if (net_mode == duetos::drivers::video::NetPanelMode::Preview && on != OverlaySurface::NetPanel &&
                     !(over_cell && on == OverlaySurface::Taskbar))
            {
                duetos::drivers::video::NetPanelClose();
                need_compose = true;
            }
        }

        {
            namespace audio = duetos::subsystems::audio;
            duetos::u32 vx = 0, vy = 0, vw = 0, vh = 0;
            duetos::drivers::video::TaskbarVolumeBounds(&vx, &vy, &vw, &vh);
            const bool over_vol = tray_cells && (vw > 0) && cx >= vx && cx < vx + vw && cy >= vy && cy < vy + vh;

            if (duetos::drivers::video::VolumeFlyoutIsDragging())
            {
                if (release_edge || !left_down)
                {
                    duetos::drivers::video::VolumeFlyoutEndDrag();
                }
                else
                {
                    duetos::drivers::video::VolumeFlyoutUpdateDrag(cx);
                }
                need_compose = true;
            }

            if (p.dz != 0 && on == OverlaySurface::VolumeFlyout &&
                duetos::drivers::video::VolumeFlyoutOnWheel(static_cast<duetos::i32>(p.dz)))
            {
                need_compose = true;
            }

            if (over_vol && p.dz != 0 && on == OverlaySurface::Taskbar)
            {
                duetos::i32 next = static_cast<duetos::i32>(audio::AudioGetMasterVolume()) + (p.dz > 0 ? 5 : -5);
                next = (next < 0) ? 0 : (next > 100 ? 100 : next);
                audio::AudioSetMasterVolume(static_cast<duetos::u8>(next));
                audio::AudioSetMuted(false);
                need_compose = true;
            }

            if (pressed_on(OverlaySurface::Taskbar) && over_vol)
            {
                if (!volume_was_open)
                {
                    const duetos::u32 fw = duetos::drivers::video::VolumeFlyoutWidth();
                    const duetos::u32 fh = duetos::drivers::video::VolumeFlyoutHeight();
                    const duetos::u32 ax = (vx + vw > fw) ? (vx + vw - fw) : 0;
                    const duetos::u32 ay = (vy > fh) ? vy - fh : 0;
                    duetos::drivers::video::VolumeFlyoutOpen(ax, ay);
                }
                need_compose = true;
                menu_handled = true;
            }
            else if (pressed_on(OverlaySurface::VolumeFlyout))
            {
                if (duetos::drivers::video::VolumeFlyoutMuteContains(cx, cy))
                {
                    audio::AudioSetMuted(!audio::AudioIsMuted());
                }
                else if (duetos::drivers::video::VolumeFlyoutSliderContains(cx, cy))
                {
                    duetos::drivers::video::VolumeFlyoutBeginDrag(cx);
                }
                need_compose = true;
                menu_handled = true;
            }
        }

        if (tray_cells)
        {
            duetos::u32 chx = 0, chy = 0, chw = 0, chh = 0;
            duetos::drivers::video::TaskbarChevronBounds(&chx, &chy, &chw, &chh);
            const bool over_chev = (chw > 0) && cx >= chx && cx < chx + chw && cy >= chy && cy < chy + chh;

            // Hover state — runs every packet (no press_edge
            // gate). The taskbar redraw consults this on the
            // next compose to decide whether to enlarge the
            // chevron glyph.
            duetos::drivers::video::TaskbarChevronSetHover(over_chev && on == OverlaySurface::Taskbar);
            duetos::drivers::video::TrayFlyoutSetHover(over_chev && on == OverlaySurface::Taskbar);

            // Click on the chevron toggles the flyout.
            if (pressed_on(OverlaySurface::Taskbar) && over_chev)
            {
                if (!tray_was_open)
                {
                    // Anchor the flyout's bottom edge against
                    // the chevron's top — the popup paints
                    // ABOVE the anchor.
                    duetos::drivers::video::TrayFlyoutOpen(chx, chy);
                    SerialWrite("[ui] tray flyout open\n");
                }
                menu_handled = true;
            }
        }

        // START button (or 36px Concept D Start Orb on Duet Aero) opens / toggles Start Menu.
        if (pressed_on(OverlaySurface::Taskbar))
        {
            duetos::u32 sx = 0, sy = 0, sw = 0, sh = 0;
            duetos::drivers::video::TaskbarStartBounds(&sx, &sy, &sw, &sh);
            if (cx >= sx && cx < sx + sw && cy >= sy && cy < sy + sh)
            {
                StartMenuToggleLocked();
                SerialWrite("[ui] start menu toggle (button)\n");
                need_compose = true;
                menu_handled = true;
            }
        }

        // Search pill opens the Aurora Quick-Search / Command Palette.
        if (pressed_on(OverlaySurface::Taskbar))
        {
            duetos::u32 qx = 0, qy = 0, qw = 0, qh = 0;
            duetos::drivers::video::TaskbarSearchBounds(&qx, &qy, &qw, &qh);
            if (qw > 0 && cx >= qx && cx < qx + qw && cy >= qy && cy < qy + qh)
            {
                // (Open, it covers the screen: this press would be its own.)
                CloseOverlaysForQuickLauncher();
                duetos::drivers::video::QuickLauncherOpen();
                SerialWrite("[ui] search pill -> quick-launcher open\n");
                need_compose = true;
                menu_handled = true;
            }
        }

        // "Show Desktop" sliver at the right edge of the
        // taskbar. First press snapshots the visibility of
        // every alive window and hides them; second press
        // restores the snapshotted state. Tab-click + START
        // clicks already consumed earlier presses, so this
        // hit-test runs on the residual press_edge stream.
        if (pressed_on(OverlaySurface::Taskbar))
        {
            duetos::u32 dx = 0, dy = 0, dw = 0, dh = 0;
            duetos::drivers::video::TaskbarShowDesktopBounds(&dx, &dy, &dw, &dh);
            if (dw > 0 && cx >= dx && cx < dx + dw && cy >= dy && cy < dy + dh)
            {
                const bool now_active = duetos::drivers::video::WindowShowDesktopToggle();
                SerialWrite(now_active ? "[ui] show-desktop ON\n" : "[ui] show-desktop OFF\n");
                need_compose = true;
                menu_handled = true; // sliver ate the click
            }
        }

        // Scrollbar press hit-test. Runs before edge-resize
        // and chrome handling because a scrollbar bar lives
        // inside the client area + is a higher-priority
        // gesture than "raise window". Track click sets a
        // new `first` (page-back / page-forward / on-thumb).
        // On-thumb captures into sb_drag for follow-up motion.
        if (pressed_on(OverlaySurface::Desktop))
        {
            const auto sh = duetos::drivers::video::WindowTopmostAt(cx, cy);
            duetos::drivers::video::WindowScrollbarSurface s{};
            if (sh != duetos::drivers::video::kWindowInvalid && duetos::drivers::video::WindowGetScrollbar(sh, &s))
            {
                const duetos::drivers::video::ScrollbarState state{s.total, s.visible, s.first};
                const duetos::u32 hit = duetos::drivers::video::ScrollbarHitTest(cx, cy, s.x, s.y, s.w, s.h, state);
                if (hit != duetos::drivers::video::kScrollbarNoHit)
                {
                    const duetos::u32 thumb_y = duetos::drivers::video::ScrollbarThumbY(s.h, state);
                    const duetos::u32 thumb_h = duetos::drivers::video::ScrollbarThumbH(s.h, state);
                    const duetos::u32 click_y = cy - s.y;
                    if (click_y >= thumb_y && click_y < thumb_y + thumb_h)
                    {
                        sb_drag.active = true;
                        sb_drag.hwnd = sh;
                        sb_drag.window_identity = duetos::drivers::video::WindowPublicHandle(sh);
                        sb_drag.grab_offset_in_thumb = click_y - thumb_y;
                    }
                    else
                    {
                        duetos::drivers::video::WindowDispatchScroll(sh, hit);
                    }
                    menu_handled = true;
                }
            }
        }

        // Edge-resize detection. Runs before the chrome-press
        // block so a click on the 4-px border doesn't fall
        // through to title-bar drag-start. Handles the press
        // edge only — the motion + release branches further
        // down do the actual resize.
        if (pressed_on(OverlaySurface::Desktop))
        {
            const auto rh = duetos::drivers::video::WindowTopmostAt(cx, cy);
            if (rh != duetos::drivers::video::kWindowInvalid)
            {
                const auto rede = duetos::drivers::video::WindowPointInResizeEdge(rh, cx, cy);
                if (rede != duetos::drivers::video::WindowResizeEdge::None)
                {
                    duetos::u32 ax = 0, ay = 0, aw = 0, ah = 0;
                    duetos::drivers::video::WindowGetBounds(rh, &ax, &ay, &aw, &ah);
                    resize.active = true;
                    resize.window = rh;
                    resize.window_identity = duetos::drivers::video::WindowPublicHandle(rh);
                    resize.edge = rede;
                    resize.anchor_cx = cx;
                    resize.anchor_cy = cy;
                    resize.anchor_x = ax;
                    resize.anchor_y = ay;
                    resize.anchor_w = aw;
                    resize.anchor_h = ah;
                    duetos::drivers::video::WindowRaise(rh);
                    menu_handled = true; // chrome path skips
                    SerialWrite("[ui] resize begin window=");
                    SerialWriteHex(rh);
                    SerialWrite(" edge=");
                    SerialWriteHex(static_cast<duetos::u64>(rede));
                    SerialWrite("\n");
                }
            }
        }

        if (pressed_on(OverlaySurface::Taskbar))
        {
            const duetos::u32 tab_hit = duetos::drivers::video::TaskbarTabAt(cx, cy);
            if (tab_hit != duetos::drivers::video::kWindowInvalid)
            {
                const duetos::u32 tab_pub = duetos::drivers::video::WindowPublicHandle(tab_hit);
                if (duetos::drivers::video::WindowIsVisible(tab_hit) &&
                    duetos::drivers::video::WindowActive() == tab_hit)
                {
                    duetos::drivers::video::WindowMinimize(tab_hit);
                    duetos::drivers::video::AltTabHudMarkMinimized(tab_pub, true);
                    SerialWrite("[ui] taskbar minimize window=");
                }
                else
                {
                    if (!duetos::drivers::video::WindowIsVisible(tab_hit))
                    {
                        duetos::drivers::video::WindowSetVisible(tab_hit, true);
                    }
                    duetos::drivers::video::WindowRaise(tab_hit);
                    duetos::drivers::video::AltTabHudMarkMinimized(tab_pub, false);
                    SerialWrite("[ui] taskbar raise window=");
                }
                SerialWriteHex(tab_hit);
                SerialWrite("\n");
                need_compose = true;
                menu_handled = true; // taskbar ate the click
            }
            else
            {
                // Clock / date widget click -> open the Calendar
                // (everyday "click the clock to see the calendar"
                // gesture). 112 == 100 + ThemeRole::Calendar(12),
                // routed through the shared role-raise path.
                duetos::u32 clx = 0, cly = 0, clw = 0, clh = 0;
                duetos::drivers::video::TaskbarClockBounds(&clx, &cly, &clw, &clh);
                if (clw > 0 && clh > 0 && cx >= clx && cx < clx + clw && cy >= cly && cy < cly + clh)
                {
                    duetos::core::DispatchMenuAction(112, 0);
                    SerialWrite("[ui] taskbar clock click -> calendar\n");
                    need_compose = true;
                    menu_handled = true;
                }
                else if (!duetos::drivers::video::TaskbarIsLocked())
                {
                    // Empty-strip click on an unlocked taskbar ->
                    // begin drag. Snap target decided on release.
                    duetos::drivers::video::TaskbarBeginDrag();
                    menu_handled = true;
                }
            }
        }

        if (press_edge && menu_handled)
        {
            need_compose = true;
        }
        if (pressed_on(OverlaySurface::Desktop))
        {
            const auto hit = duetos::drivers::video::WindowTopmostAt(cx, cy);
            const bool on_frame = hit != duetos::drivers::video::kWindowInvalid &&
                                  (duetos::drivers::video::WindowPointInTitle(hit, cx, cy) ||
                                   duetos::drivers::video::WindowPointInCloseBox(hit, cx, cy) ||
                                   duetos::drivers::video::WindowPointInMaxBox(hit, cx, cy) ||
                                   duetos::drivers::video::WindowPointInMinBox(hit, cx, cy) ||
                                   duetos::drivers::video::DesktopWindowPointInTabAddBox(hit, cx, cy));
            // The second press of a double-click on a dialog's button, a menu
            // item or a window that has closed is not for the window that is
            // under the pointer now.
            const bool counts = press_series.ReachesWindow(on_frame, duetos::drivers::video::WindowPublicHandle(hit));
            // A press on a title bar ends here: when it closes the window, the
            // one behind it must not get the same press below.
            menu_handled = on_frame || !counts;
            if (counts && hit != duetos::drivers::video::kWindowInvalid)
            {
                if (duetos::drivers::video::WindowPointInCloseBox(hit, cx, cy))
                {
                    // PE-owned windows receive WM_CLOSE and
                    // decide whether to DestroyWindow (or
                    // ignore). Kernel-owned boot windows hide
                    // instead of destroying so the Start menu's
                    // role-raise handler can bring them back —
                    // same reason as the Alt+F4 close path: a
                    // destroyed role slot is permanent in v0,
                    // and "closed Calculator" should mean "the
                    // window is gone for now," not "Calculator
                    // is unrecoverable for this session."
                    menu_handled = true;
                    if (duetos::drivers::video::WindowOwnerPid(hit) > 0)
                    {
                        constexpr duetos::u32 kWmClose = 0x0010;
                        duetos::drivers::video::WindowPostMessage(hit, kWmClose, 0, 0);
                        SerialWrite("[ui] post WM_CLOSE window=");
                        SerialWriteHex(hit);
                        SerialWrite("\n");
                    }
                    else
                    {
                        duetos::drivers::video::AltTabHudMarkMinimized(duetos::drivers::video::WindowPublicHandle(hit),
                                                                       false);
                        duetos::drivers::video::WindowSetVisible(hit, false);
                        SerialWrite("[ui] hide window=");
                        SerialWriteHex(hit);
                        SerialWrite("\n");
                    }
                }
                else if (duetos::drivers::video::WindowPointInMaxBox(hit, cx, cy))
                {
                    // Toggle: max → restore, restore → max.
                    menu_handled = true;
                    if (duetos::drivers::video::WindowIsMaximized(hit))
                    {
                        duetos::drivers::video::WindowRestore(hit);
                        SerialWrite("[ui] restore window=");
                    }
                    else
                    {
                        duetos::drivers::video::WindowMaximize(hit);
                        SerialWrite("[ui] maximize window=");
                    }
                    SerialWriteHex(hit);
                    SerialWrite("\n");
                    duetos::drivers::video::WindowRaise(hit);
                }
                else if (duetos::drivers::video::DesktopWindowPointInTabAddBox(hit, cx, cy))
                {
                    menu_handled = true;
                    (void)duetos::drivers::video::DesktopWindowTabGroupAttachNext(hit);
                    SerialWrite("[ui] tab-stack add\n");
                }
                else if (duetos::drivers::video::WindowPointInMinBox(hit, cx, cy))
                {
                    menu_handled = true;
                    duetos::drivers::video::WindowMinimize(hit);
                    duetos::drivers::video::AltTabHudMarkMinimized(duetos::drivers::video::WindowPublicHandle(hit),
                                                                   true);
                    SerialWrite("[ui] minimize window=");
                    SerialWriteHex(hit);
                    SerialWrite("\n");
                }
                else
                {
                    duetos::u32 wx = 0, wy = 0;
                    duetos::drivers::video::WindowGetBounds(hit, &wx, &wy, nullptr, nullptr);
                    duetos::drivers::video::WindowRaise(hit);
                    const bool in_title = duetos::drivers::video::WindowPointInTitle(hit, cx, cy);
                    if (in_title)
                    {
                        menu_handled = true;
                        if (duetos::drivers::video::DesktopWindowTabStripClick(hit, cx, cy))
                        {
                            need_compose = true;
                        }
                        else
                        {
                            // Title-bar double-click toggles
                            // maximize/restore — the gesture every
                            // desktop OS converges on. Detected here
                            // (not in the routing block below)
                            // because the title-bar branch swallows
                            // press edges before the routing block
                            // sees them; without this the second
                            // click would just re-arm the drag.
                            const duetos::u64 kTitleDblClickTicks = duetos::drivers::video::WindowDoubleClickTicks();
                            static duetos::u64 s_title_dc_tick = 0;
                            static duetos::u32 s_title_dc_hwnd = 0;
                            const duetos::u32 title_public = duetos::drivers::video::WindowPublicHandle(hit);
                            const duetos::u64 now_tick = duetos::arch::TimerTicks();
                            const bool is_title_dbl = (s_title_dc_hwnd == title_public) &&
                                                      (now_tick - s_title_dc_tick <= kTitleDblClickTicks);
                            if (is_title_dbl)
                            {
                                if (duetos::drivers::video::WindowIsMaximized(hit))
                                {
                                    duetos::drivers::video::WindowRestore(hit);
                                    SerialWrite("[ui] title-bar dblclk -> restore window=");
                                }
                                else
                                {
                                    duetos::drivers::video::WindowMaximize(hit);
                                    SerialWrite("[ui] title-bar dblclk -> maximize window=");
                                }
                                SerialWriteHex(hit);
                                SerialWrite("\n");
                                // Consume the second click so a fast
                                // triple-click doesn't fire a third
                                // toggle in the same gesture.
                                s_title_dc_hwnd = 0;
                            }
                            else
                            {
                                s_title_dc_tick = now_tick;
                                s_title_dc_hwnd = title_public;
                                drag.active = true;
                                drag.pending_max_restore = duetos::drivers::video::WindowIsMaximized(hit) ||
                                                           duetos::drivers::video::WindowIsSnapped(hit);
                                drag.window = hit;
                                drag.window_identity = title_public;
                                drag.anchor_cx = cx;
                                drag.anchor_cy = cy;
                                drag.grab_offset_x = (cx > wx) ? (cx - wx) : 0u;
                                drag.grab_offset_y = (cy > wy) ? (cy - wy) : 0u;
                                SerialWrite("[ui] drag begin window=");
                                SerialWriteHex(hit);
                                SerialWrite("\n");
                            }
                        }
                    }
                    else
                    {
                        SerialWrite("[ui] raise window=");
                        SerialWriteHex(hit);
                        SerialWrite("\n");
                        // Native-app press dispatch on
                        // client-area clicks. Calendar's
                        // click-to-select-date is the only
                        // current consumer; other apps fan
                        // their press events through the
                        // routing block further down (PE
                        // path) or get them via WidgetRouteMouse.
                        if (hit == duetos::apps::calendar::CalendarWindow())
                        {
                            duetos::apps::calendar::CalendarOnClick(cx, cy);
                        }
                        else if (hit == duetos::apps::dbg::DbgWindow())
                        {
                            duetos::apps::dbg::DbgMouseInput(cx, cy, true);
                        }
                    }
                }
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                composed_this_iter = true;
            }
        }
        if (release_edge && drag.active)
        {
            // Aero-style snap commit: if the drag-motion path
            // armed a snap-zone preview (translucent overlay
            // visible), commit the matching snap operation
            // instead of leaving the window at the cursor-
            // released position. No armed zone → the drag ends
            // wherever the cursor landed, exactly as before.
            // The compositor lock is held here (loop acquires
            // it at the top of the body), so call the snap ops
            // directly. Always clear the preview on release so a
            // re-drag starts from a clean slate.
            const duetos::drivers::video::SnapZone zone = duetos::drivers::video::SnapPreviewArmed();
            bool snapped = true;
            switch (zone)
            {
            case duetos::drivers::video::SnapZone::Maximize:
                duetos::drivers::video::WindowMaximize(drag.window);
                break;
            case duetos::drivers::video::SnapZone::Left:
                duetos::drivers::video::WindowSnapLeft(drag.window);
                break;
            case duetos::drivers::video::SnapZone::Right:
                duetos::drivers::video::WindowSnapRight(drag.window);
                break;
            case duetos::drivers::video::SnapZone::TopLeft:
                duetos::drivers::video::WindowSnapTopLeft(drag.window);
                break;
            case duetos::drivers::video::SnapZone::TopRight:
                duetos::drivers::video::WindowSnapTopRight(drag.window);
                break;
            case duetos::drivers::video::SnapZone::BottomLeft:
                duetos::drivers::video::WindowSnapBottomLeft(drag.window);
                break;
            case duetos::drivers::video::SnapZone::BottomRight:
                duetos::drivers::video::WindowSnapBottomRight(drag.window);
                break;
            case duetos::drivers::video::SnapZone::None:
            default:
                snapped = false;
                break;
            }
            SerialWrite(snapped ? "[ui] drag end (snap-zone) window=" : "[ui] drag end window=");
            SerialWriteHex(drag.window);
            SerialWrite("\n");
            duetos::drivers::video::SnapPreviewArm(duetos::drivers::video::SnapZone::None);
            const bool tab_merged =
                (!snapped && duetos::drivers::video::IsDuetAeroTheme(duetos::drivers::video::ThemeCurrentId()))
                    ? duetos::drivers::video::DesktopWindowTabMergeDragged(drag.window, cx, cy)
                    : false;
            drag.active = false;
            drag.pending_max_restore = false;
            drag.window = duetos::drivers::video::kWindowInvalid;
            drag.window_identity = 0;
            drag.anchor_cx = 0;
            drag.anchor_cy = 0;
            if (snapped || tab_merged)
            {
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                composed_this_iter = true;
            }
        }
        if (release_edge && sb_drag.active)
        {
            sb_drag.active = false;
            sb_drag.hwnd = duetos::drivers::video::kWindowInvalid;
            sb_drag.window_identity = 0;
            SerialWrite("[ui] scrollbar drag end\n");
        }
        if (release_edge && resize.active)
        {
            SerialWrite("[ui] resize end window=");
            SerialWriteHex(resize.window);
            SerialWrite("\n");
            resize.active = false;
            resize.window = duetos::drivers::video::kWindowInvalid;
            resize.window_identity = 0;
            resize.edge = duetos::drivers::video::WindowResizeEdge::None;
        }
        if (release_edge && duetos::drivers::video::TaskbarIsDragging())
        {
            // Snap to whichever horizontal edge the cursor was
            // released over.
            duetos::drivers::video::TaskbarEndDrag(cy);
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            composed_this_iter = true;
            SerialWrite("[ui] taskbar dock -> ");
            SerialWrite(duetos::drivers::video::TaskbarGetDock() == duetos::drivers::video::TaskbarDock::Top
                            ? "top (drag-snap)\n"
                            : "bottom (drag-snap)\n");
        }

        // A press that a block above acted on is the shell's until the button
        // comes up, the close box of a window that is gone by now included. What
        // is left of the presses on the desktop layer goes to the window below.
        if (press_edge && menu_handled)
        {
            pointer.left.shell = true;
        }

        // Mouse-message routing to PE windows. Posts
        // WM_MOUSEMOVE / WM_LBUTTONDOWN / WM_LBUTTONUP to the
        // topmost PE window under the cursor — unless a
        // window has SetCapture'd the mouse, in which case
        // events always go to the captured window regardless
        // of cursor location. What they get is what `pointer`
        // leaves them (overlay_order.h): a press and its release
        // when it landed on the window's body, wherever the pointer
        // is by then; moves while they hold a button or nothing
        // covers them; the wheel when nothing covers them.
        // Close-box presses on a PE re-route to WM_CLOSE (already
        // handled above).
        const bool moves_reach_below = pointer.BelowSeesMoves();
        const bool wheel_reaches_below = p.dz != 0 && pointer.BelowSeesWheel();
        if (moves_reach_below || wheel_reaches_below)
        {
            const auto captured = duetos::drivers::video::WindowGetCapture();
            const auto pe_hit = (captured != duetos::drivers::video::kWindowInvalid)
                                    ? captured
                                    : duetos::drivers::video::WindowTopmostAt(cx, cy);
            const duetos::u64 pe_pid =
                (pe_hit != duetos::drivers::video::kWindowInvalid) ? duetos::drivers::video::WindowOwnerPid(pe_hit) : 0;
            if (pe_pid > 0)
            {
                constexpr duetos::u32 kWmMouseMove = 0x0200;
                constexpr duetos::u32 kWmLButtonDown = 0x0201;
                constexpr duetos::u32 kWmLButtonUp = 0x0202;
                constexpr duetos::u32 kWmRButtonDown = 0x0204;
                constexpr duetos::u32 kWmRButtonUp = 0x0205;
                constexpr duetos::u32 kWmContextMenu = 0x007B;
                constexpr duetos::u64 kMkLButton = 0x0001;
                constexpr duetos::u64 kMkRButton = 0x0002;
                duetos::u32 wx = 0, wy = 0;
                duetos::drivers::video::WindowGetBounds(pe_hit, &wx, &wy, nullptr, nullptr);
                const duetos::u32 pe_public = duetos::drivers::video::WindowPublicHandle(pe_hit);
                // Client-local coords. title bar is 22 px by
                // default + 2 px top border; widget chrome
                // uses these constants internally.
                const duetos::i32 client_x = static_cast<duetos::i32>(cx) - static_cast<duetos::i32>(wx) - 2;
                const duetos::i32 client_y = static_cast<duetos::i32>(cy) - static_cast<duetos::i32>(wy) - 22 - 2;
                const duetos::u64 lparam = (static_cast<duetos::u64>(client_x) & 0xFFFF) |
                                           ((static_cast<duetos::u64>(client_y) & 0xFFFF) << 16);
                duetos::u64 wparam = 0;
                // A button another surface holds is not down for this window.
                if (left_down && pointer.left.Below())
                    wparam |= kMkLButton;
                if (right_down && pointer.right.Below())
                    wparam |= kMkRButton;
                // WM_MOUSEMOVE on every packet that actually
                // moved — dx/dy are signed byte deltas in
                // the PS/2 packet.
                if (moves_reach_below && (p.dx != 0 || p.dy != 0))
                {
                    duetos::drivers::video::WindowPostMessage(pe_hit, kWmMouseMove, wparam, lparam);
                }
                if (press_edge && pointer.left.Below())
                {
                    // Double-click detection: two press edges
                    // within ~500ms (50 ticks @ 100Hz) at the
                    // same pixel on the same HWND fire
                    // WM_LBUTTONDBLCLK (0x0203) instead of a
                    // second WM_LBUTTONDOWN.
                    constexpr duetos::u32 kWmLButtonDblClk = 0x0203;
                    const duetos::u64 kDblClickTicks = duetos::drivers::video::WindowDoubleClickTicks();
                    static duetos::u64 s_last_click_tick = 0;
                    static duetos::u32 s_last_click_hwnd = 0;
                    static duetos::u32 s_last_click_x = 0;
                    static duetos::u32 s_last_click_y = 0;
                    const duetos::u64 now_tick = duetos::arch::TimerTicks();
                    const bool is_dbl = (s_last_click_hwnd == pe_public) &&
                                        (now_tick - s_last_click_tick <= kDblClickTicks) && (s_last_click_x == cx) &&
                                        (s_last_click_y == cy);
                    if (is_dbl)
                    {
                        duetos::drivers::video::WindowPostMessage(pe_hit, kWmLButtonDblClk, wparam, lparam);
                        s_last_click_hwnd = 0;
                    }
                    else
                    {
                        duetos::drivers::video::WindowPostMessage(pe_hit, kWmLButtonDown, wparam, lparam);
                        s_last_click_tick = now_tick;
                        s_last_click_hwnd = pe_public;
                        s_last_click_x = cx;
                        s_last_click_y = cy;
                    }
                }
                if (release_edge && pointer.left.Below())
                {
                    duetos::drivers::video::WindowPostMessage(pe_hit, kWmLButtonUp, wparam, lparam);
                }
                if (right_press && pointer.right.Below())
                {
                    duetos::drivers::video::WindowPostMessage(pe_hit, kWmRButtonDown, wparam, lparam);
                }
                if (right_release && pointer.right.Below())
                {
                    duetos::drivers::video::WindowPostMessage(pe_hit, kWmRButtonUp, wparam, lparam);
                    // Win32 WM_CONTEXTMENU contract: posted on
                    // RBUTTONUP, wparam = HWND, lparam = SCREEN
                    // coords (not client-local). PE apps decode
                    // with GET_X/Y_LPARAM.
                    const duetos::u64 ctx_lparam =
                        (static_cast<duetos::u64>(cx) & 0xFFFF) | ((static_cast<duetos::u64>(cy) & 0xFFFF) << 16);
                    duetos::drivers::video::WindowPostMessage(pe_hit, kWmContextMenu, pe_public, ctx_lparam);
                    SerialWrite("[win32/wm] wm_contextmenu posted hwnd=");
                    SerialWriteHex(pe_public);
                    SerialWrite(" pid=");
                    SerialWriteHex(pe_pid);
                    SerialWrite("\n");
                }
            }
            else if (pe_hit != duetos::drivers::video::kWindowInvalid && press_edge && pointer.left.Below())
            {
                // Native-window double-click dispatch. Only
                // fires on press_edge for owner_pid == 0
                // windows (kernel apps). Same 500ms / same-
                // pixel / same-hwnd discipline as the PE DC
                // path above. Title-bar DC is handled in the
                // chrome branch (maximize/restore toggle), so
                // a hit here is always client-area.
                const duetos::u64 kNativeDblClickTicks = duetos::drivers::video::WindowDoubleClickTicks();
                static duetos::u64 s_native_dc_tick = 0;
                static duetos::drivers::video::WindowHandle s_native_dc_hwnd = duetos::drivers::video::kWindowInvalid;
                static duetos::u32 s_native_dc_x = 0;
                static duetos::u32 s_native_dc_y = 0;
                const duetos::u64 now_tick = duetos::arch::TimerTicks();
                const bool is_dbl = (s_native_dc_hwnd == pe_hit) &&
                                    (now_tick - s_native_dc_tick <= kNativeDblClickTicks) && (s_native_dc_x == cx) &&
                                    (s_native_dc_y == cy);
                if (is_dbl)
                {
                    if (pe_hit == duetos::apps::files::FilesWindow())
                    {
                        duetos::apps::files::FilesOnDoubleClick(cx, cy);
                    }
                    else if (pe_hit == duetos::apps::browser::BrowserWindow())
                    {
                        duetos::apps::browser::BrowserOnDoubleClick(cx, cy);
                    }
                    else if (pe_hit == duetos::apps::notes::NotesWindow())
                    {
                        duetos::apps::notes::NotesOnDoubleClick(cx, cy);
                    }
                    // Calculator / Calendar / Clock / ImageView
                    // don't have a DC entry point — those
                    // gestures aren't part of their UX.
                    s_native_dc_hwnd = duetos::drivers::video::kWindowInvalid;
                    duetos::drivers::video::CursorHide();
                    duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                    duetos::drivers::video::CursorShow();
                }
                else
                {
                    s_native_dc_tick = now_tick;
                    s_native_dc_hwnd = pe_hit;
                    s_native_dc_x = cx;
                    s_native_dc_y = cy;
                }
            }

            // Wheel dispatch — works for native AND PE owners.
            // The dispatcher fans out: PE windows get
            // WM_MOUSEWHEEL posted; native windows invoke their
            // registered WindowWheelFn handler.
            if (wheel_reaches_below && pe_hit != duetos::drivers::video::kWindowInvalid)
            {
                duetos::i32 dz = p.dz;
                if (dz > 8)
                    dz = 8;
                if (dz < -8)
                    dz = -8;
                duetos::u32 wx = 0, wy = 0;
                duetos::drivers::video::WindowGetBounds(pe_hit, &wx, &wy, nullptr, nullptr);
                const duetos::i32 client_x = static_cast<duetos::i32>(cx) - static_cast<duetos::i32>(wx) - 2;
                const duetos::i32 client_y = static_cast<duetos::i32>(cy) - static_cast<duetos::i32>(wy) - 22 - 2;
                duetos::u64 mk = 0;
                if (left_down && pointer.left.Below())
                    mk |= 0x0001U;
                if (right_down && pointer.right.Below())
                    mk |= 0x0002U;
                // Modifiers come from the kbd-reader's last
                // published state. Wheel handlers branch on
                // Ctrl (zoom in ImageView) etc.
                const duetos::u8 mods = duetos::drivers::video::WindowModifierState();
                duetos::drivers::video::WindowDispatchWheel(pe_hit, client_x, client_y, dz, cx, cy, mk, mods);
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                composed_this_iter = true;
            }
        }

        if (drag.active)
        {
            FlushTrailingMotionForCompose(pending, p, &cx, &cy);
            if (drag.pending_max_restore &&
                duetos::drivers::video::DragExceedsThreshold(cx, cy, drag.anchor_cx, drag.anchor_cy, 4u))
            {
                for (duetos::u32 step = 0; step < 32u && duetos::drivers::video::WindowAnimateActive(drag.window);
                     ++step)
                {
                    if (!duetos::drivers::video::WindowAnimateStepAll())
                    {
                        break;
                    }
                }
                duetos::u32 max_x = 0, max_y = 0, max_w = 0, max_h = 0;
                duetos::drivers::video::WindowGetBounds(drag.window, &max_x, &max_y, &max_w, &max_h);
                duetos::drivers::video::WindowRestore(drag.window);
                for (duetos::u32 step = 0; step < 32u && duetos::drivers::video::WindowAnimateActive(drag.window);
                     ++step)
                {
                    if (!duetos::drivers::video::WindowAnimateStepAll())
                    {
                        break;
                    }
                }
                duetos::u32 rw = 0, rh = 0;
                duetos::drivers::video::WindowGetBounds(drag.window, nullptr, nullptr, &rw, &rh);
                const auto fb = duetos::drivers::video::FramebufferGet();
                const duetos::u32 title_h = duetos::drivers::video::ThemeCurrent().title_bar_height
                                                ? duetos::drivers::video::ThemeCurrent().title_bar_height
                                                : 22u;
                const auto placed = duetos::drivers::video::ComputeDragRestorePlacement(
                    cx, cy, max_x, max_y, max_w, rw, rh, fb.width, fb.height, title_h);
                drag.grab_offset_x = placed.grab_offset_x;
                drag.grab_offset_y = placed.grab_offset_y;
                drag.pending_max_restore = false;
                SerialWrite("[ui] drag-restore window=");
                SerialWriteHex(drag.window);
                SerialWrite("\n");
            }
            if (!drag.pending_max_restore)
            {
                // Position the window so the grabbed pixel stays
                // under the cursor. Any sub-pixel clamp lives
                // inside WindowMoveTo.
                const duetos::u32 nx = (cx > drag.grab_offset_x) ? cx - drag.grab_offset_x : 0;
                const duetos::u32 ny = (cy > drag.grab_offset_y) ? cy - drag.grab_offset_y : 0;
                duetos::drivers::video::WindowMoveTo(drag.window, nx, ny);
                // Aero-style snap-zone hover preview. Hit-test the
                // cursor against the screen-edge / corner bands and
                // arm the preview rect. Re-arming the same zone is a
                // no-op (cheap scalar write); leaving every band
                // clears the armed state so the overlay disappears
                // when the user steers back to the interior.
                duetos::drivers::video::SnapZone zone = duetos::drivers::video::SnapPreviewHitTest(cx, cy);
                if (zone != duetos::drivers::video::SnapZone::None)
                {
                    // Suppress the arm when the dragged window
                    // already occupies exactly the target rect —
                    // the preview would just sit on top of the
                    // window's own chrome with nothing to suggest.
                    duetos::u32 zx = 0, zy = 0, zw = 0, zh = 0;
                    duetos::drivers::video::SnapZoneGetRect(zone, &zx, &zy, &zw, &zh);
                    duetos::u32 wx = 0, wy = 0, ww = 0, wh = 0;
                    if (duetos::drivers::video::WindowGetBounds(drag.window, &wx, &wy, &ww, &wh) && wx == zx &&
                        wy == zy && ww == zw && wh == zh)
                    {
                        zone = duetos::drivers::video::SnapZone::None;
                    }
                }
                duetos::drivers::video::SnapPreviewArm(zone);
                duetos::drivers::video::CursorHide();
                duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
                duetos::drivers::video::CursorShow();
                composed_this_iter = true;
            }
        }
        else if (sb_drag.active)
        {
            FlushTrailingMotionForCompose(pending, p, &cx, &cy);
            // Scrollbar drag — follow the cursor's vertical
            // position, translate via ScrollbarDragTo, dispatch.
            duetos::drivers::video::WindowScrollbarSurface s{};
            if (duetos::drivers::video::WindowGetScrollbar(sb_drag.hwnd, &s))
            {
                const duetos::drivers::video::ScrollbarState state{s.total, s.visible, s.first};
                const duetos::u32 nf =
                    duetos::drivers::video::ScrollbarDragTo(cy, s.y, s.h, sb_drag.grab_offset_in_thumb, state);
                duetos::drivers::video::WindowDispatchScroll(sb_drag.hwnd, nf);
            }
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            composed_this_iter = true;
        }
        else if (resize.active)
        {
            FlushTrailingMotionForCompose(pending, p, &cx, &cy);
            // Resize-drag: feed the cumulative cursor delta
            // since the press into the resize calc, anchored
            // on the press-time bounds.
            const duetos::i32 dx = static_cast<duetos::i32>(cx) - static_cast<duetos::i32>(resize.anchor_cx);
            const duetos::i32 dy = static_cast<duetos::i32>(cy) - static_cast<duetos::i32>(resize.anchor_cy);
            duetos::drivers::video::WindowResizeFromEdge(resize.window, resize.edge, resize.anchor_x, resize.anchor_y,
                                                         resize.anchor_w, resize.anchor_h, dx, dy);
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            composed_this_iter = true;
        }

        // The widget table and the native apps, under the same rule: the mask
        // they get has only the buttons whose press was theirs, so a button
        // the shell or an overlay holds is never one going down on an app, and
        // an app that holds one always gets its release.
        // Never against a press these consumers still hold from the other line
        // (possible only when the sign-in gate swallowed its cancel packet):
        // the packet is withheld and the next one cancels first.
        if ((moves_reach_below || line_arbiter.apps.Held()) && !apps_served && !line_arbiter.apps.NeedsCancel(p.source))
        {
            // apps_buttons keeps out a press the apps were never told of (any
            // button); `pointer` keeps out one that another surface or the
            // shell has, a second press of a series on something else included.
            duetos::u8 app_mask = apps_buttons;
            if (!pointer.left.Below())
                app_mask &= static_cast<duetos::u8>(~duetos::drivers::input::kMouseButtonLeft);
            if (!pointer.right.Below())
                app_mask &= static_cast<duetos::u8>(~duetos::drivers::input::kMouseButtonRight);
            route_to_apps(app_mask, app_mask);
            line_arbiter.apps.Deliver(p.source, app_mask);
        }

        // Single change-gated recompose for open overlays, hover transitions,
        // or deferred non-press updates (wheel volume, outside-flyout close).
        // Last, and only when nothing else composed: a click in Settings
        // changed the resolution, and the new surface holds no frame.
        if (!drag.active && !composed_this_iter &&
            (need_compose || alt_tab_hover_changed || quick_hover_changed || aero_start_hover_changed ||
             duet_start_hover_changed || top_strip_hover_changed || snap_grid_hover_changed || osk_hover_changed ||
             (duetos::drivers::video::MenuIsOpen() && menu_hover_changed) || icon_hover_changed || tooltip_dropped ||
             duetos::apps::settings::SettingsDisplayTrialFrameDue()))
        {
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            composed_this_iter = true;
        }

        duetos::drivers::video::CompositorUnlock();
        // Drain deferred modal-dialog and DnD callbacks strictly outside
        // CompositorLock() so FAT32/storage I/O and NotifyShow never invert
        // lock order with the compositor lock.
        const bool drained_dialog = DrainResolvedDialogOnItsLine();
        const bool drained_dnd = DrainResolvedDropOnItsLine();
        if (drained_dialog || drained_dnd)
        {
            duetos::drivers::video::CompositorLock();
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
        }
        if (quick_mouse_action.IsValid())
        {
            ExecuteQuickLaunchActionOnItsLine(quick_mouse_action, quick_mouse_remote);
        }
        if (cc_open_pill_requested)
        {
            bool guard_on = false, wg_on = false, vtd_on = false;
            SyncControlCenterTelemetryOutsideLock(&guard_on, &wg_on, &vtd_on);
            duetos::drivers::video::CompositorLock();
            CloseOverlaysForQuickLauncher();
            ApplyControlCenterStatusLocked(guard_on, wg_on, vtd_on);
            duetos::drivers::video::ControlCenterOpen(cc_open_pill_x, cc_open_pill_y, false);
            duetos::drivers::video::CursorHide();
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
            duetos::drivers::video::CursorShow();
            duetos::drivers::video::CompositorUnlock();
        }
        if (cc_mouse_action.IsValid())
        {
            ExecuteControlCenterAction(cc_mouse_action);
        }
        if (duet_start_mouse_action.IsValid())
        {
            ExecuteQuickLaunchActionOnItsLine(duet_start_mouse_action, duet_start_mouse_remote);
        }
        if (aero_start_mouse_action.IsValid())
        {
            ExecuteAeroStartActionOnItsLine(aero_start_mouse_action, aero_start_mouse_remote);
        }
        if (top_strip_mouse_action.IsValid())
        {
            ExecuteTopStripAction(top_strip_mouse_action);
        }

        // No per-packet trace here. It was a one-shot bring-up aid;
        // logging every PS/2 packet (raw serial, or KLOG_DEBUG which
        // still emits in the debug build operators actually run) is a
        // blocking 115200-baud write per packet. Under continuous
        // motion that monopolised this task across enough consecutive
        // scheduler ticks to trip the soft-lockup detector (val=<tid>
        // of this reader; see kernel/diag/soft_lockup.cpp) and buried
        // every other diagnostic. Continuous motion deltas have no
        // standing diagnostic value; the actionable mouse faults
        // (ring overflow, sync loss) are already KLOG_ONCE_WARN'd in
        // kernel/drivers/input/ps2mouse.cpp, and button/click effects
        // surface as `[ui] ...` events. Re-add a *throttled* trace
        // locally only while actively debugging input.
    }
}

// Win32 timer ticker: posts WM_TIMER and drives everything else on the
// desktop that moves between composes - window tweens, the quake-console
// slide, the tooltip delay, the caret blink and, with `motion=on`, the
// wallpaper. It sleeps until the earliest deadline among them
// (WindowCadenceNextDue, and SettingsDisplayTrialNextDue for a resolution on
// trial) and is woken when an earlier one is armed, so an idle desktop costs
// one wake-up a second. Everything it calls takes the current tick: the number
// of passes says nothing about time.
void WinTimerTickerTask(void*)
{
    auto desktop_bg = []() { return duetos::drivers::video::ThemeCurrent().desktop_bg; };
    // Longest sleep. Every deadline is armed with a wake-up, so this only
    // bounds the damage of a path that changes state without the lock.
    constexpr duetos::u64 kMaxSleepTicks = duetos::drivers::video::kUiTicksPerSecond;
    constexpr duetos::u64 kWallpaperFrameTicks = 4; // 25 FPS
    duetos::u64 wallpaper_due = 0;
    for (;;)
    {
        duetos::drivers::video::CompositorLock();
        // A resolution on trial goes back from here when nobody confirmed
        // it. Not from the UI ticker alone: that task does disk work before
        // it reaches the display, this one takes no lock but this one.
        // Outside a compose pass, as the switch requires.
        const bool trial_returned = duetos::apps::settings::SettingsDisplayTrialTick();
        // The keep line of a trial counts its seconds down. Nothing else
        // composes while the pointer rests, so it asks for its frames here.
        const bool trial_frame_due = duetos::apps::settings::SettingsDisplayTrialFrameDue();
        const bool desktop_visible = duetos::drivers::video::DesktopOwnsScreen();
        const duetos::u64 now = duetos::sched::SchedNowTicks();
        bool compose = duetos::drivers::video::WindowCadenceStep(now, desktop_visible);
        const bool wallpaper_moves = desktop_visible && duetos::drivers::video::ThemeMotionRequested();
        if (wallpaper_moves && now >= wallpaper_due)
        {
            wallpaper_due = duetos::drivers::video::UiNextDeadline(now, wallpaper_due, kWallpaperFrameTicks);
            // False while the wallpaper on screen has nothing that moves.
            compose = duetos::drivers::video::WallpaperTick() || compose;
        }
        if (desktop_visible && (compose || trial_returned || trial_frame_due))
        {
            // No CursorHide around it: DesktopCompose puts the pointer into the
            // frame, and hiding it would publish each frame without one.
            duetos::drivers::video::DesktopCompose(desktop_bg(), nullptr);
        }
        else if (trial_returned)
        {
            // The new surface holds no frame yet and the desktop is not what
            // is on it: whoever owns the screen paints it now.
            if (duetos::core::LoginIsActive() && duetos::core::LoginCurrentMode() == duetos::core::LoginMode::Gui)
            {
                duetos::core::LoginRepaint();
            }
            else
            {
                const bool is_tty =
                    duetos::drivers::video::GetDisplayMode() == duetos::drivers::video::DisplayMode::Tty;
                duetos::drivers::video::DesktopCompose(is_tty ? 0x00000000u : desktop_bg(), nullptr);
            }
        }
        const duetos::u64 sequence = duetos::drivers::video::WindowCadenceSequence();
        const duetos::u64 planned = duetos::sched::SchedNowTicks();
        duetos::u64 due = duetos::drivers::video::WindowCadenceNextDue(planned, desktop_visible);
        if (wallpaper_moves)
        {
            due = duetos::drivers::video::UiEarlier(due, wallpaper_due);
        }
        due = duetos::drivers::video::UiEarlier(due, duetos::apps::settings::SettingsDisplayTrialNextDue());
        duetos::drivers::video::CompositorUnlock();
        duetos::drivers::video::WindowCadenceWait(sequence,
                                                  duetos::drivers::video::UiSleepTicks(planned, due, kMaxSleepTicks));
    }
}

// Scheduler self-test worker: bumps a mutex-guarded shared
// counter five times, exercising the wait-queue slow path.
void SchedDemoWorkerTask(void* arg)
{
    using namespace duetos::arch;
    const char* name = static_cast<const char*>(arg);
    for (duetos::u64 i = 0; i < 5; ++i)
    {
        duetos::sched::MutexLock(&s_demo_mutex);

        const duetos::u64 before = s_shared_counter;
        // Burn a couple of ms of CPU inside the critical section so
        // that other workers are almost guaranteed to hit the slow
        // path on MutexLock and park on the wait queue. Without this
        // the race is too tight for the self-test to be meaningful.
        for (duetos::u64 j = 0; j < 2'000'000; ++j)
        {
            asm volatile("" ::: "memory");
        }
        s_shared_counter = before + 1;

        {
            // Bracket the 7 Write*s so a peer worker / loadtest can't
            // split the line. Mirrors the AP-bringup + stress-driver
            // line-guard pattern from the 2026-05-22 SMP-saturation
            // slice — `[sched] A i=... counter=...` was a top
            // offender under SMP=8 stress (`LOADTEST: requesting 8
            // CPU worker(s) for [sched] 8C i=0x...`).
            arch::SerialLineGuard guard;
            SerialWrite("[sched] ");
            SerialWrite(name);
            SerialWrite(" i=");
            SerialWriteHex(i);
            SerialWrite(" counter=");
            SerialWriteHex(s_shared_counter);
            SerialWrite("\n");
        }

        duetos::sched::MutexUnlock(&s_demo_mutex);
        duetos::sched::SchedSleepTicks(1); // yield + 10 ms pause
    }
}
} // namespace duetos::core
