/*
 * DuetOS — runtime display modeset coordinator: implementation.
 *
 * Companion to modeset.h. Supports virtio-gpu (reset-scanout +
 * FramebufferRebindExternal), VMware SVGA II (svga2.h does the switch and
 * the rollback) and QEMU Bochs VBE (`0x1234:0x1111`, VbeSetMode +
 * FramebufferRebind + PAT WC). The Bochs probe, checks, apply sequence and
 * rollback are in modeset_bochs.h, where the host tests run them; this file
 * supplies the device backend.
 */

#include "drivers/gpu/modeset.h"

#include "arch/x86_64/serial.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/video/framebuffer.h"

#ifndef DUETOS_HOST_TEST
#include "core/boot_safety_policy.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/modeset_bochs.h"
#endif

namespace duetos::drivers::gpu
{

namespace
{

struct CachedConnectorSignalPlan
{
    u32 topology_generation = 0u;
    DisplayConnectorSignalPlan plan{};
};

CachedConnectorSignalPlan g_connector_signal_plans[kDisplayMaxConnectors]{};

DisplayConnectorSignalPlan BuildConnectorSignalPlan(const DisplayConnector& conn, u32 connector_idx, u64 last_hpd_ms)
{
    DisplayConnectorSignalPlan plan{};
    if (!conn.registered || conn.state != DisplayConnectionState::Connected)
        return plan;

    const DisplayConnectorTiming& timing = conn.active_mode.valid ? conn.active_mode : conn.preferred_mode;
    plan.connector_idx = connector_idx;
    plan.connector_kind = conn.kind;
    plan.ddi_port = conn.ddi_port;
    plan.edid_valid = conn.edid_valid;
    plan.last_hpd_ms = last_hpd_ms;
    plan.timing = timing;

    if (!timing.valid || timing.width == 0u || timing.height == 0u)
        return plan;

    switch (conn.kind)
    {
    case DisplayConnectorKind::Edp:
    case DisplayConnectorKind::DisplayPort:
        plan.signal_kind = DisplaySignalKind::DisplayPort;
        plan.dp_plan =
            intel::PlanIntelDpLinkForTiming(timing.dtd, /*bpc=*/8u, intel::DpLinkRate::Hbr3, /*max_lanes=*/4u);
        plan.valid = plan.dp_plan.valid;
        break;
    case DisplayConnectorKind::Hdmi:
        plan.signal_kind = DisplaySignalKind::Hdmi;
        plan.hdmi_tmds = intel::ComputeIntelHdmiTmdsClock(timing.dtd.pixel_clock_khz, /*bpc=*/8u);
        plan.hdmi_avi_cfg = intel::PlanIntelHdmiAviConfigForTiming(timing.dtd);
        plan.hdmi_avi = intel::EncodeHdmiAviInfoFrame(plan.hdmi_avi_cfg);
        plan.valid = plan.hdmi_tmds.valid && intel::VerifyHdmiAviInfoFrameChecksum(plan.hdmi_avi);
        break;
    case DisplayConnectorKind::Virtual:
        plan.signal_kind = DisplaySignalKind::Virtual;
        plan.valid = true;
        break;
    case DisplayConnectorKind::None:
        break;
    }
    return plan;
}

void RefreshConnectorSignalPlan(const DisplayTopologyManager& mgr, u32 connector_idx, u64 hpd_ms, bool update_hpd_ms)
{
    if (connector_idx >= kDisplayMaxConnectors)
        return;
    const DisplayConnector* conn = DisplayTopologyGetConnector(mgr, connector_idx);
    if (conn == nullptr || conn->state != DisplayConnectionState::Connected)
    {
        g_connector_signal_plans[connector_idx] = CachedConnectorSignalPlan{};
        return;
    }
    const u64 stamp_ms = update_hpd_ms ? hpd_ms : g_connector_signal_plans[connector_idx].plan.last_hpd_ms;
    g_connector_signal_plans[connector_idx].plan = BuildConnectorSignalPlan(*conn, connector_idx, stamp_ms);
    g_connector_signal_plans[connector_idx].topology_generation = mgr.generation;
}

// Ensure the global connector topology reflects a live virtio-gpu / firmware
// virtual scanout whenever no physical connectors have been registered yet.
void SyncVirtualConnectorFromScanout()
{
    DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    const DisplayTopologySnapshot snap = DisplayTopologyGetSnapshot(mgr);
    if (snap.registered_count != 0u)
        return;

    VirtioScanoutInfo sc{};
    const bool sc_ready = VirtioGpuScanoutSnapshot(&sc) && sc.ready;
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    const u32 w = sc_ready ? sc.width : fb.width;
    const u32 h = sc_ready ? sc.height : fb.height;
    if (w == 0u || h == 0u || w > 0xFFFFu || h > 0xFFFFu)
        return;

    const u32 prev_debounce = mgr.debounce_ms;
    mgr.debounce_ms = 0u;
    const u32 idx = DisplayTopologyRegisterConnector(&mgr, DisplayConnectorKind::Virtual, 0u,
                                                     (sc_ready || Svga2Ready()) ? "Virtual-1" : "Firmware-1");
    if (idx != kDisplayInvalidConnector)
    {
        (void)DisplayTopologyNotifyHpd(&mgr, idx, true, 0ull);
        (void)DisplayTopologySetConnectorMode(&mgr, idx, static_cast<u16>(w), static_cast<u16>(h),
                                              kDisplayFallbackRefreshMhz);
        RefreshConnectorSignalPlan(mgr, idx, 0ull, /*update_hpd_ms=*/true);
    }
    mgr.debounce_ms = prev_debounce;
}

// Common tail for the adapters whose framebuffer stays in the same aperture
// (Bochs VBE, SVGA II): DPMS, the connector topology and the log line.
// `mode_changed` is false for "already there" and for every refusal.
DisplaySetModeResult FinishApertureModeset(const char* backend, DisplaySetModeResult res, bool mode_changed, u32 width,
                                           u32 height)
{
    // Programming a mode, the previous one on a rollback included, switches
    // the output on.
    if ((mode_changed || res == DisplaySetModeResult::kRecoveredPrior) && !DpmsReapply())
        arch::SerialWrite("[modeset] DPMS low-power state refused after modeset; bookkeeper reset to On\n");
    if (res != DisplaySetModeResult::kApplied)
        return res;

    SyncVirtualConnectorFromScanout();
    DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    const u32 primary = DisplayTopologyGetSnapshot(mgr).primary_index;
    if (primary != kDisplayInvalidConnector)
    {
        if (mode_changed)
            (void)DisplayTopologySetConnectorMode(&mgr, primary, static_cast<u16>(width), static_cast<u16>(height),
                                                  kDisplayFallbackRefreshMhz);
        RefreshConnectorSignalPlan(mgr, primary, 0ull, /*update_hpd_ms=*/false);
    }
    if (!mode_changed)
        return DisplaySetModeResult::kApplied; // already there

    arch::SerialWrite("[modeset] ");
    arch::SerialWrite(backend);
    arch::SerialWrite(" resolution changed to ");
    arch::SerialWriteHex(width);
    arch::SerialWrite("x");
    arch::SerialWriteHex(height);
    arch::SerialWrite("\n");
    return DisplaySetModeResult::kApplied;
}

#ifndef DUETOS_HOST_TEST
constinit BochsVbeState g_bochs_vbe{};

// The device side of modeset_bochs.h. Confirms a Bochs PCI display device
// (0x1234) through GpuSnapshot() before anything touches legacy ports
// 0x1CE/0x1CF, so non-Bochs hardware never sees them.
struct KernelBochsBackend
{
    static bool ModesetBlocked() { return ::duetos::core::BootIsSafeMode() || ::duetos::core::BootNoModeset(); }

    static BochsPciBar FindPci()
    {
        // One attempt, no wait: Settings polls availability every frame
        // under CompositorLock and must not stall behind a driver-domain
        // restart. DisplaySetModeDetailed already holds the domain here
        // (the acquire is recursive).
        GpuDomainScope domain(0);
        if (!domain.Held())
            return BochsPciBar{BochsPciStatus::kBusy, 0ull, 0ull};
        GpuInfo g{};
        u64 count = 0;
        for (u64 i = 0; GpuSnapshot(i, &g, &count); ++i)
        {
            if (g.vendor_id == kVendorQemuBochs)
                return BochsPciBar{BochsPciStatus::kFound, g.mmio_phys, g.mmio_size};
        }
        // An empty table is not "no Bochs device": the Settings self-test
        // asks before GPU discovery has run, and a restart empties the
        // table while it rebuilds it. Caching that would switch modeset
        // off for the whole boot.
        return BochsPciBar{count == 0 ? BochsPciStatus::kBusy : BochsPciStatus::kAbsent, 0ull, 0ull};
    }

    static VbeCaps QueryCaps() { return VbeQuery(); }

    static BochsFramebuffer Framebuffer()
    {
        const auto fb = ::duetos::drivers::video::FramebufferGet();
        return BochsFramebuffer{fb.phys, fb.width, fb.height, fb.pitch};
    }

    static bool SetMode(u16 width, u16 height) { return VbeSetMode(width, height, 32u); }

    static bool Rebind(u64 phys, u32 width, u32 height, u32 pitch)
    {
        return ::duetos::drivers::video::FramebufferRebind(phys, width, height, pitch, 32u);
    }

    static void EnableWriteCombining() { (void)::duetos::drivers::video::FramebufferEnableWriteCombining(); }
    static void DropComposeBuffers() { ::duetos::drivers::video::FramebufferDropComposeBuffers(); }
    static void Log(const char* line) { arch::SerialWrite(line); }
};

// Probe QEMU Bochs VBE and cache the answer, so VbeQuery() (which toggles
// GETCAPS and drops the compositor snapshot) never runs inside per-frame
// Settings Draw() polls. A busy GPU table is not an answer and is not
// cached (modeset_bochs.h).
const BochsVbeState& ProbeBochsVbeOnce()
{
    KernelBochsBackend backend;
    return BochsProbe(backend, g_bochs_vbe);
}
#endif

} // namespace

const DisplayMode& DisplayModeAt(u32 index)
{
    if (index >= kDisplayStandardModeCount)
        index = 0;
    return kDisplayStandardModes[index];
}

u32 DisplayModeCount()
{
    return kDisplayStandardModeCount;
}

u32 DisplayCurrentModeIndex()
{
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    return DisplayModeIndexFor(fb.width, fb.height); // count = not in our list (an odd firmware mode)
}

bool DisplayModesetAvailable()
{
    VirtioScanoutInfo sc{};
    if (VirtioGpuScanoutSnapshot(&sc) && sc.ready)
        return true;
    if (Svga2Ready())
        return true;
#ifndef DUETOS_HOST_TEST
    return ProbeBochsVbeOnce().available;
#else
    return false;
#endif
}

DisplaySetModeResult DisplaySetModeDetailed(u32 width, u32 height)
{
    // Held across the scanout reset, the framebuffer rebind and the
    // compose-buffer drop, so a driver-domain restart cannot reset the
    // device in the middle of this resize and end up owning the backing
    // the resize is retiring. Waits for a running restart up to the
    // restart budget, then fails visibly. Lock order: CompositorLock (the
    // caller's) -> GPU domain; nothing below takes CompositorLock.
    GpuDomainScope domain(kGpuDomainRestartBudgetNs);
    if (!domain.Held())
    {
        arch::SerialWrite("[modeset] refused: GPU driver domain busy (restart in progress)\n");
        return DisplaySetModeResult::kFailed;
    }

    VirtioScanoutInfo sc_check{};
    const bool virtio_ready = VirtioGpuScanoutSnapshot(&sc_check) && sc_check.ready;

    if (!virtio_ready && Svga2Ready())
    {
        bool mode_changed = false;
        const DisplaySetModeResult res = Svga2ApplyMode(width, height, &mode_changed);
        return FinishApertureModeset("svga2", res, mode_changed, width, height);
    }

#ifndef DUETOS_HOST_TEST
    // Probed with the domain held, so the GPU table read cannot come back
    // busy here (the acquire inside is recursive).
    if (!virtio_ready && ProbeBochsVbeOnce().available)
    {
        KernelBochsBackend backend;
        bool mode_changed = false;
        const DisplaySetModeResult res = BochsApplyMode(backend, g_bochs_vbe, width, height, &mode_changed);
        return FinishApertureModeset("bochs-vbe", res, mode_changed, width, height);
    }
#endif

    if (!virtio_ready)
    {
        arch::SerialWrite("[modeset] no re-programmable backend (virtio-gpu / svga2 / bochs-vbe not live)\n");
        return DisplaySetModeResult::kFailed;
    }

    const auto& cur = VirtioGpuScanoutInfo();
    const u32 prev_width = cur.width;
    const u32 prev_height = cur.height;
    if (prev_width == width && prev_height == height)
    {
        SyncVirtualConnectorFromScanout();
        DisplayTopologyManager& mgr = DisplayTopologyGlobal();
        const u32 primary = DisplayTopologyGetSnapshot(mgr).primary_index;
        if (primary != kDisplayInvalidConnector && width <= 0xFFFFu && height <= 0xFFFFu)
            RefreshConnectorSignalPlan(mgr, primary, 0ull, /*update_hpd_ms=*/false);
        return DisplaySetModeResult::kApplied; // already there
    }

    // 1) virtio-gpu: tear the old resource + backing down, build a new
    //    resource/backing/scanout at the requested geometry. The reset
    //    path feasibility-probes the new backing before touching the
    //    live resource (so an allocation shortfall is safe), and if the
    //    post-teardown device-command setup fails it rebuilds the
    //    PREVIOUS mode on the same backing frames. On success the old
    //    backing is retired, not freed: virtio_gpu.cpp releases it only
    //    once FramebufferGet() has moved off it (the rebind in step 2),
    //    because the lock-free BSOD painter may draw through the
    //    framebuffer at any time. Step 2 must rebind whenever a scanout
    //    is live — not only on the requested-mode success.
    const bool applied = VirtioGpuResetScanout(width, height);
    const auto& sc = VirtioGpuScanoutInfo();

    if (!sc.ready)
    {
        // Catastrophic: the requested mode failed AND the previous-mode
        // recovery also failed. Nothing to rebind to. The framebuffer
        // still points at the old backing; VirtioGpuResetScanout keeps
        // those frames allocated for exactly this case (a later
        // driver-domain restart re-creates the scanout on them through
        // VirtioGpuRestoreScanout, without moving the framebuffer), so
        // the compositor's blits stay in memory the driver owns. Surface
        // the failure.
        arch::SerialWrite("[modeset] scanout down after reset (no live mode to bind)\n");
        return DisplaySetModeResult::kFailedFrameLost;
    }

    // 2) Rebind the framebuffer to the live backing (new mode on
    //    success or primary-committed mirror degradation, or the
    //    recovered previous mode on failure). This resets the
    //    presented-snapshot validity so the next compose does a full
    //    first-frame blit.
    if (!::duetos::drivers::video::FramebufferRebindExternal(sc.backing_va, sc.backing_phys, sc.width, sc.height,
                                                             sc.pitch, 32))
    {
        arch::SerialWrite("[modeset] framebuffer rebind failed after scanout reset\n");
        return DisplaySetModeResult::kFailedFrameLost;
    }

    // 3) Drop the compose shadow + snapshot — they were sized to the
    //    OLD geometry. The next FramebufferBeginCompose re-allocates
    //    them at the live width/height. Safe here: we hold the
    //    compositor lock (caller is the settings key handler), so no
    //    compose is mid-flight.
    ::duetos::drivers::video::FramebufferDropComposeBuffers();

    // The reset preserves the prior enabled state (requested or recovered
    // mode alike); DpmsReapply reconciles the backend with the DPMS state
    // dpms.cpp reports. No-op when On.
    if (!DpmsReapply())
        arch::SerialWrite("[modeset] DPMS low-power state refused after modeset; bookkeeper reset to On\n");

    const bool geometry_changed = (sc.width != prev_width || sc.height != prev_height);
    if (!applied && !geometry_changed)
    {
        // Display is alive at the recovered previous geometry, and the
        // mode the user asked for was not applied.
        arch::SerialWrite("[modeset] requested mode not applied; display recovered at prior geometry\n");
        return DisplaySetModeResult::kRecoveredPrior;
    }

    // DesktopCompose reads FramebufferGet() fresh on every pass, so the
    // next frame lays the taskbar and wallpaper out at the new geometry
    // and repaints in full (snapshot was invalidated). Windows do not
    // move by themselves: DesktopSetResolution (the caller) runs the relayout.
    // Update topology whenever the live primary geometry actually changed
    // (including when secondary mirror rebind hit a transport failure
    // after primary commit).
    SyncVirtualConnectorFromScanout();
    DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    const DisplayTopologySnapshot snap = DisplayTopologyGetSnapshot(mgr);
    const u32 primary = snap.primary_index;
    if (primary != kDisplayInvalidConnector && sc.width <= 0xFFFFu && sc.height <= 0xFFFFu)
    {
        (void)DisplayTopologySetConnectorMode(&mgr, primary, static_cast<u16>(sc.width), static_cast<u16>(sc.height),
                                              kDisplayFallbackRefreshMhz);
        RefreshConnectorSignalPlan(mgr, primary, 0ull, /*update_hpd_ms=*/false);
        // Mirrored secondary virtual heads display the same primary scanout
        // resource: update their active geometry when mirror rebind succeeded,
        // keeping each head's EDID preferred_mode intact.
        if (applied && snap.layout_mode == DisplayLayoutMode::Mirror)
        {
            for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
            {
                if (i == primary)
                    continue;
                const DisplayConnector* c = DisplayTopologyGetConnector(mgr, i);
                if (c != nullptr && c->registered && c->kind == DisplayConnectorKind::Virtual &&
                    c->state == DisplayConnectionState::Connected)
                {
                    (void)DisplayTopologySetConnectorMode(&mgr, i, static_cast<u16>(sc.width),
                                                          static_cast<u16>(sc.height), kDisplayFallbackRefreshMhz);
                }
            }
        }
    }

    arch::SerialWrite("[modeset] resolution changed to ");
    arch::SerialWriteHex(sc.width);
    arch::SerialWrite("x");
    arch::SerialWriteHex(sc.height);
    if (!applied)
    {
        arch::SerialWrite(" (secondary mirror rebind degraded: controlq faulted)\n");
        return DisplaySetModeResult::kAppliedDegradedMirrors;
    }
    arch::SerialWrite("\n");
    return DisplaySetModeResult::kApplied;
}

bool DisplayResyncFramebufferAfterRestart()
{
    VirtioScanoutInfo sc{};
    if (VirtioGpuScanoutSnapshot(&sc) && sc.ready)
        return false; // virtio-gpu re-binds its own backing on the drivers/gpu restart
    if (Svga2Ready())
        return Svga2ResyncFramebuffer();
#ifndef DUETOS_HOST_TEST
    KernelBochsBackend backend;
    return BochsResyncFramebuffer(backend, g_bochs_vbe);
#else
    return false;
#endif
}

bool DisplaySetMode(u32 width, u32 height)
{
    const DisplaySetModeResult res = DisplaySetModeDetailed(width, height);
    return res == DisplaySetModeResult::kApplied || res == DisplaySetModeResult::kAppliedDegradedMirrors;
}

DisplayTopologySnapshot DisplayGetTopologySnapshot()
{
    SyncVirtualConnectorFromScanout();
    return DisplayTopologyGetSnapshot(DisplayTopologyGlobal());
}

u32 DisplayConnectorCount()
{
    return DisplayGetTopologySnapshot().registered_count;
}

u32 DisplayConnectedCount()
{
    return DisplayGetTopologySnapshot().connected_count;
}

u32 DisplayPrimaryConnectorIndex()
{
    return DisplayGetTopologySnapshot().primary_index;
}

bool DisplayConnectorModeInfo(u32 connector_idx, DisplayConnectorTiming* out_active,
                              DisplayConnectorTiming* out_preferred)
{
    SyncVirtualConnectorFromScanout();
    const DisplayConnector* conn = DisplayTopologyGetConnector(DisplayTopologyGlobal(), connector_idx);
    if (conn == nullptr || conn->state != DisplayConnectionState::Connected)
        return false;
    if (out_active != nullptr)
        *out_active = conn->active_mode;
    if (out_preferred != nullptr)
        *out_preferred = conn->preferred_mode;
    return true;
}

bool DisplayQueryConnectorModes(u32 connector_idx, DisplayMode* out_modes, u32 cap, u32* out_count)
{
    SyncVirtualConnectorFromScanout();
    return DisplayBuildConnectorModeList(DisplayTopologyGlobal(), connector_idx, out_modes, cap, out_count);
}

u32 DisplayRegisterPhysicalConnector(DisplayConnectorKind kind, u8 ddi_port, const char* name)
{
    DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    const u32 idx = DisplayTopologyRegisterConnector(&mgr, kind, ddi_port, name);
    if (idx != kDisplayInvalidConnector && idx < kDisplayMaxConnectors)
        g_connector_signal_plans[idx] = CachedConnectorSignalPlan{};
    return idx;
}

bool DisplayHandleHotplugEvent(u32 connector_idx, bool connected, const u8* edid_bytes, u32 edid_len, u64 now_ms)
{
    DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    if (connector_idx >= kDisplayMaxConnectors || !mgr.connectors[connector_idx].registered)
        return false;

    const u32 prev_debounce = mgr.debounce_ms;
    mgr.debounce_ms = 0u;
    (void)DisplayTopologyNotifyHpd(&mgr, connector_idx, connected, now_ms);
    mgr.debounce_ms = prev_debounce;

    if (connected)
    {
        (void)DisplayTopologyApplyEdid(&mgr, connector_idx, edid_bytes, edid_len);
        RefreshConnectorSignalPlan(mgr, connector_idx, now_ms, /*update_hpd_ms=*/true);
    }
    else
    {
        g_connector_signal_plans[connector_idx] = CachedConnectorSignalPlan{};
        const u32 new_primary = DisplayTopologyGetSnapshot(mgr).primary_index;
        if (new_primary != kDisplayInvalidConnector)
            RefreshConnectorSignalPlan(mgr, new_primary, 0ull, /*update_hpd_ms=*/false);
    }
    return true;
}

bool DisplayGetConnectorSignalPlan(u32 connector_idx, DisplayConnectorSignalPlan* out)
{
    if (out == nullptr)
        return false;
    *out = DisplayConnectorSignalPlan{};
    if (connector_idx >= kDisplayMaxConnectors)
        return false;

    SyncVirtualConnectorFromScanout();
    const DisplayTopologyManager& mgr = DisplayTopologyGlobal();
    const DisplayConnector* conn = DisplayTopologyGetConnector(mgr, connector_idx);
    if (conn == nullptr || conn->state != DisplayConnectionState::Connected)
    {
        g_connector_signal_plans[connector_idx] = CachedConnectorSignalPlan{};
        return false;
    }

    CachedConnectorSignalPlan& cached = g_connector_signal_plans[connector_idx];
    if (cached.topology_generation != mgr.generation || !cached.plan.valid || cached.plan.connector_kind != conn->kind)
    {
        RefreshConnectorSignalPlan(mgr, connector_idx, 0ull, /*update_hpd_ms=*/false);
    }

    *out = cached.plan;
    return out->valid;
}

void DisplayResetTopology(u32 debounce_ms)
{
    DisplayTopologyInit(&DisplayTopologyGlobal(), debounce_ms);
    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
        g_connector_signal_plans[i] = CachedConnectorSignalPlan{};
}

} // namespace duetos::drivers::gpu
