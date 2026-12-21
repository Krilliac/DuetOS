/*
 * DuetOS -- virtio-gpu multi-head -> display-connector topology bridge.
 * Contract and threading: virtio_gpu_heads.h.
 */

#include "drivers/gpu/virtio_gpu_heads.h"

#include "arch/x86_64/serial.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/gpu/modeset.h"
#include "drivers/gpu/virtio_gpu.h"
#include "log/klog.h"
#if !defined(DUETOS_HOST_TEST)
#include "security/fault_domain.h"
#endif

namespace duetos::drivers::gpu
{

namespace
{

// Written by any thread, drained by Poll. Starts raised so the first Poll
// after boot syncs without waiting for a host event.
constinit u32 g_resync_requested = 1;
// Persisted across restart / busy-domain deferrals so an EDID-refresh display
// event on an unchanged connected-head mask is never lost when Poll defers.
constinit u32 g_host_event_pending = 0;

bool DefaultRestartCheck()
{
#if !defined(DUETOS_HOST_TEST)
    return ::duetos::core::FaultDomainIsRestarting("drivers/gpu");
#else
    return false;
#endif
}

constinit bool (*g_restart_check)() = &DefaultRestartCheck;

bool GpuDomainRestartInProgress()
{
    return g_restart_check != nullptr && g_restart_check();
}

// Everything below: ui-ticker only (see the header).
constexpr u32 kMirrorRetryMax = 4u;
constinit u32 g_heads_registered = 0;
constinit u32 g_head_connector[kDisplayMaxConnectors] = {};
constinit u32 g_enabled_mask = 0;      // heads the topology accepted as connected
constinit u32 g_edid_refresh_mask = 0; // connected heads needing initial or event EDID refresh
constinit u32 g_mirror_retry_budget = kMirrorRetryMax;
constinit bool g_sentinel_emitted = false;

static_assert(kDisplayMaxConnectors == 4u, "head name and serial-line tables list exactly four heads");
constexpr const char* kHeadNames[kDisplayMaxConnectors] = {"Virtual-1", "Virtual-2", "Virtual-3", "Virtual-4"};

// EDID base block plus up to three extensions; the topology's parser reads
// the base block and CTA extensions.
constexpr u32 kHeadEdidCap = 512u;

// HPD stamp: never 0 (the clock reads 0 before a source is selected, and 0
// is the topology's "never" value).
u64 HpdNowMs(u64 now_ms)
{
    return now_ms == 0u ? 1u : now_ms;
}

// One connector per advertised scanout, registered once and kept across
// driver-domain restarts. Head 0 adopts the connector modeset.cpp may have
// synthesised for the live scanout before the first sync, so the list
// never shows that display twice.
void RegisterHeads(u32 num_heads)
{
    while (g_heads_registered < num_heads && g_heads_registered < kDisplayMaxConnectors)
    {
        const u32 i = g_heads_registered;
        u32 idx = kDisplayInvalidConnector;
        if (i == 0u)
        {
            const DisplayTopologyManager& mgr = DisplayTopologyGlobal();
            const DisplayConnector* c0 = DisplayTopologyGetConnector(mgr, 0u);
            if (DisplayTopologyGetSnapshot(mgr).registered_count == 1u && c0 != nullptr &&
                c0->kind == DisplayConnectorKind::Virtual)
            {
                idx = 0u;
                if (c0->state == DisplayConnectionState::Connected)
                {
                    g_enabled_mask |= 1u;
                    // Adopted synthetic connector never had EDID probed yet.
                    if (!c0->edid_valid)
                        g_edid_refresh_mask |= 1u;
                }
            }
        }
        if (idx == kDisplayInvalidConnector)
            idx = DisplayRegisterPhysicalConnector(DisplayConnectorKind::Virtual, static_cast<u8>(i), kHeadNames[i]);
        if (idx == kDisplayInvalidConnector)
        {
            KLOG_WARN_V("drivers/gpu/virtio_heads", "topology full; scanout has no connector", i);
            return;
        }
        g_head_connector[i] = idx;
        ++g_heads_registered;
    }
}

// Set a connected virtio connector's active mode to the actual primary scanout
// geometry while leaving its EDID-derived preferred_mode intact.
void ApplyScanoutActiveMode(u32 conn)
{
    VirtioScanoutInfo sc{};
    if (VirtioGpuScanoutSnapshot(&sc) && sc.ready && sc.width <= 0xFFFFu && sc.height <= 0xFFFFu)
        (void)DisplayTopologySetConnectorMode(&DisplayTopologyGlobal(), conn, static_cast<u16>(sc.width),
                                              static_cast<u16>(sc.height), kDisplayFallbackRefreshMhz);
}

// Push one connect / disconnect into the topology. True when the topology
// took it (the head's bit may then be committed).
bool ApplyHeadChange(const VirtioHeadChange& c, u64 now_ms)
{
    u8 edid[kHeadEdidCap] = {};
    const u32 edid_len = c.connected ? VirtioGpuGetEdid(c.scanout, edid, sizeof(edid)) : 0u;
    const u32 conn = g_head_connector[c.scanout];
    if (!DisplayHandleHotplugEvent(conn, c.connected, edid_len != 0u ? edid : nullptr, edid_len, HpdNowMs(now_ms)))
    {
        KLOG_DEBUG_V("drivers/gpu/virtio_heads", "topology refused head event; retried next sync", c.scanout);
        return false;
    }
    if (c.connected)
    {
        // All virtio heads mirror scanout 0's active geometry; keep EDID's
        // preferred_mode separate while publishing the real active geometry.
        ApplyScanoutActiveMode(conn);
        g_edid_refresh_mask &= ~(1u << c.scanout);
    }
    else
    {
        g_edid_refresh_mask &= ~(1u << c.scanout);
    }
    // One SerialWrite per line: separate writes interleave with other
    // CPUs' output and break a line a smoke test greps for.
    // c.scanout < kDisplayMaxConnectors: VirtioGpuHeadsPoll clamps
    // num_heads to it before diffing.
    static constexpr const char* kConnectedLine[kDisplayMaxConnectors] = {
        "[display] head connected: virtio-0\n", "[display] head connected: virtio-1\n",
        "[display] head connected: virtio-2\n", "[display] head connected: virtio-3\n"};
    static constexpr const char* kDisconnectedLine[kDisplayMaxConnectors] = {
        "[display] head disconnected: virtio-0\n", "[display] head disconnected: virtio-1\n",
        "[display] head disconnected: virtio-2\n", "[display] head disconnected: virtio-3\n"};
    arch::SerialWrite(c.connected ? kConnectedLine[c.scanout] : kDisconnectedLine[c.scanout]);
    return true;
}

// Bring the driver's mirror set in line with the connected secondary
// heads (and detach any mirror beyond a reduced `num_heads`). Reconciles both
// desired and bound masks independently so a desired-but-unbound head that
// later disconnects clears its stale desired bit instead of resurrecting on
// the next wake. Automatically schedules bounded retries on failure without
// waiting for an unrelated host event. Returns true when a binding changed.
bool SyncMirrors(u32 num_heads)
{
    bool changed = false;
    bool any_failed = false;
    const u32 desired = VirtioGpuDesiredMirrorMask();
    const u32 bound = VirtioGpuBoundMirrorMask();
    const bool enabled = VirtioGpuScanoutEnabled();
    u32 limit = (num_heads > g_heads_registered) ? num_heads : g_heads_registered;
    if (limit > kDisplayMaxConnectors)
        limit = kDisplayMaxConnectors;
    for (u32 i = 1u; i < kDisplayMaxConnectors; ++i)
    {
        const u32 bit = 1u << i;
        const bool in_range = (i < num_heads && i < limit);
        const bool want = in_range && ((g_enabled_mask & bit) != 0u);
        const bool is_desired = (desired & bit) != 0u;
        const bool is_bound = (bound & bit) != 0u;
        const bool matches = want ? (is_desired && (!enabled || is_bound)) : (!is_desired && !is_bound);
        if (matches)
            continue;
        if (!VirtioGpuSetMirrorScanout(i, want))
        {
            any_failed = true;
            KLOG_WARN_V("drivers/gpu/virtio_heads", "mirror bind/unbind failed; scheduling bounded retry", i);
            continue;
        }
        changed = true;
    }
    if (any_failed)
    {
        if (g_mirror_retry_budget > 0u)
        {
            --g_mirror_retry_budget;
            VirtioGpuHeadsRequestResync();
        }
    }
    else
    {
        g_mirror_retry_budget = kMirrorRetryMax;
    }
    if (changed)
    {
        // A newly bound head shows nothing until a flush presents to it.
        VirtioScanoutInfo sc{};
        if (VirtioGpuScanoutSnapshot(&sc) && sc.ready)
            (void)VirtioGpuFlushScanout(0, 0, sc.width, sc.height);
    }
    return changed;
}

// Connected heads as the topology sees them, not as this bridge believes.
u32 TopologyConnectedHeads()
{
    u32 n = 0u;
    for (u32 i = 0u; i < g_heads_registered; ++i)
    {
        if (DisplayConnectorModeInfo(g_head_connector[i], nullptr, nullptr))
            ++n;
    }
    return n;
}

// Appends `text` to a fixed line buffer, always leaving room for the NUL.
void LineAppend(char* line, u32 cap, u32* len, const char* text)
{
    for (u32 i = 0u; text[i] != '\0' && *len + 1u < cap; ++i)
        line[(*len)++] = text[i];
    line[*len] = '\0';
}

void LineAppendDigit(char* line, u32 cap, u32* len, u32 v)
{
    const char text[2] = {"0123456789abcdef"[v & 0xFu], '\0'};
    LineAppend(line, cap, len, text);
}

// `[display] heads=N connected=M primary=virtio-K mirror=0xB`: N and M come
// from the topology (so a refused event or a duplicate connector shows), K
// is the scanout behind the topology's primary connector, B the mirror
// bitmask (all at most kDisplayMaxConnectors, one digit each). Emitted with
// one SerialWrite so another CPU's output cannot split the line.
void EmitHeadsSentinel()
{
    const u32 primary = DisplayPrimaryConnectorIndex();
    u32 primary_head = kDisplayInvalidConnector;
    for (u32 i = 0u; i < g_heads_registered; ++i)
    {
        if (g_head_connector[i] == primary)
            primary_head = i;
    }
    char line[80];
    u32 len = 0u;
    line[0] = '\0';
    LineAppend(line, sizeof(line), &len, "[display] heads=");
    LineAppendDigit(line, sizeof(line), &len, DisplayConnectorCount());
    LineAppend(line, sizeof(line), &len, " connected=");
    LineAppendDigit(line, sizeof(line), &len, TopologyConnectedHeads());
    if (primary_head == kDisplayInvalidConnector)
    {
        LineAppend(line, sizeof(line), &len, " primary=none");
    }
    else
    {
        LineAppend(line, sizeof(line), &len, " primary=virtio-");
        LineAppendDigit(line, sizeof(line), &len, primary_head);
    }
    LineAppend(line, sizeof(line), &len, " mirror=0x");
    LineAppendDigit(line, sizeof(line), &len, VirtioGpuMirrorMask());
    LineAppend(line, sizeof(line), &len, "\n");
    arch::SerialWrite(line);
    g_sentinel_emitted = true;
}

// Re-read the heads and reconcile. Returns true when a head or a mirror
// binding changed.
bool SyncHeads(u64 now_ms, bool host_event)
{
    VirtioScanoutInfo sc{};
    const bool sc_ready = VirtioGpuScanoutSnapshot(&sc) && sc.ready;
    u32 num_heads = VirtioGpuNumScanouts();
    if (num_heads > kDisplayMaxConnectors)
        num_heads = kDisplayMaxConnectors;
    if (num_heads == 0u && (sc_ready || g_heads_registered != 0u))
        num_heads = 1u; // no device-config window: the one scanout the driver drives
    if (num_heads == 0u)
        return false; // no virtio-gpu display
    RegisterHeads(num_heads);
    if (num_heads > g_heads_registered)
        num_heads = g_heads_registered;
    if (g_heads_registered > 1u &&
        DisplayTopologyGetSnapshot(DisplayTopologyGlobal()).layout_mode != DisplayLayoutMode::Mirror)
    {
        // virtio-gpu secondary outputs mirror scanout 0 rather than extending.
        (void)DisplayTopologySetLayoutMode(&DisplayTopologyGlobal(), DisplayLayoutMode::Mirror);
    }

    // Read physical connection status from GET_DISPLAY_INFO without fabricating
    // head 0 from local scanout readiness: a failed GET_DISPLAY_INFO reports
    // no connected heads instead of masking a broken controlq.
    const VirtioDisplayInfo& info = VirtioGpuGetDisplayInfo();
    const u32 mask = info.valid ? VirtioHeadsEnabledMask(info.enabled, num_heads) : 0u;
    if (host_event && info.valid)
        g_edid_refresh_mask |= (mask & g_enabled_mask);

    VirtioHeadChange changes[kDisplayMaxConnectors] = {};
    const u32 n = VirtioHeadsDiff(g_enabled_mask, mask, g_heads_registered, changes, kDisplayMaxConnectors);
    bool changed = false;
    u32 committed = g_enabled_mask;
    for (u32 k = 0u; k < n; ++k)
    {
        if (!ApplyHeadChange(changes[k], now_ms))
            continue;
        const u32 bit = 1u << changes[k].scanout;
        committed = changes[k].connected ? (committed | bit) : (committed & ~bit);
        changed = true;
    }
    g_enabled_mask = committed;
    if (committed != mask)
        VirtioGpuHeadsRequestResync(); // a refused event: try again next poll

    // Refresh EDID on adopted connectors and on display-change events for
    // already-connected heads without bouncing HPD state.
    for (u32 i = 0u; i < g_heads_registered; ++i)
    {
        const u32 bit = 1u << i;
        if ((committed & bit) == 0u || (g_edid_refresh_mask & bit) == 0u)
            continue;
        u8 edid[kHeadEdidCap] = {};
        const u32 edid_len = VirtioGpuGetEdid(i, edid, sizeof(edid));
        const u32 conn = g_head_connector[i];
        (void)DisplayTopologyApplyEdid(&DisplayTopologyGlobal(), conn, edid_len != 0u ? edid : nullptr, edid_len);
        ApplyScanoutActiveMode(conn);
        g_edid_refresh_mask &= ~bit;
    }

    if (SyncMirrors(num_heads))
        changed = true;
    if (changed || (!g_sentinel_emitted && info.valid))
        EmitHeadsSentinel();
    return changed;
}

} // namespace

void VirtioGpuHeadsRequestResync()
{
    __atomic_store_n(&g_resync_requested, 1u, __ATOMIC_RELEASE);
}

bool VirtioGpuHeadsPoll(u64 now_ms)
{
    // Latch any hardware display event into g_host_event_pending so deferring
    // across a busy domain or restart never drops an EDID refresh on an
    // unchanged connected-head mask (I2).
    if (VirtioGpuConsumeDisplayEvent())
    {
        __atomic_store_n(&g_host_event_pending, 1u, __ATOMIC_RELEASE);
        g_mirror_retry_budget = kMirrorRetryMax;
    }
    const bool rebind_needed = VirtioGpuMirrorRebindNeeded();
    if (rebind_needed)
        g_mirror_retry_budget = kMirrorRetryMax;
    const bool pending_event = __atomic_load_n(&g_host_event_pending, __ATOMIC_ACQUIRE) != 0u;
    const bool pending_resync = __atomic_load_n(&g_resync_requested, __ATOMIC_ACQUIRE) != 0u;
    if (!pending_event && !pending_resync && !rebind_needed)
        return false;

    // Fast pre-check before touching the domain lock.
    if (GpuDomainRestartInProgress())
    {
        VirtioGpuHeadsRequestResync();
        return false;
    }

    // Do not wait here: the ui-ticker holds CompositorLock, and a restart
    // or modeset that owns the domain finishes within a few slices. Both
    // g_resync_requested and g_host_event_pending survive until a sync runs.
    GpuDomainScope domain(0);
    if (!domain.Held())
    {
        VirtioGpuHeadsRequestResync();
        return false;
    }

    // Re-check restart ownership AFTER acquiring the domain lock (I1): a
    // restart could begin after the pre-check, complete GpuShutdown, and
    // release the GPU lock before GpuInit re-acquires it. Deferring here
    // prevents observing the intermediate torn-down device and preserves all
    // pending resync / event / rebind reasons.
    if (GpuDomainRestartInProgress())
    {
        VirtioGpuHeadsRequestResync();
        return false;
    }

    // Capture any display event raised between the fast check and lock acquire.
    if (VirtioGpuConsumeDisplayEvent())
    {
        __atomic_store_n(&g_host_event_pending, 1u, __ATOMIC_RELEASE);
        g_mirror_retry_budget = kMirrorRetryMax;
    }
    __atomic_store_n(&g_resync_requested, 0u, __ATOMIC_RELEASE);
    VirtioGpuClearMirrorRebindNeeded();
    const bool host_event = __atomic_exchange_n(&g_host_event_pending, 0u, __ATOMIC_ACQ_REL) != 0u;
    return SyncHeads(now_ms, host_event);
}

u32 VirtioGpuHeadsRegistered()
{
    return g_heads_registered;
}

void VirtioGpuHeadsResetForTest()
{
    g_heads_registered = 0;
    for (u32 i = 0u; i < kDisplayMaxConnectors; ++i)
        g_head_connector[i] = 0;
    g_enabled_mask = 0;
    g_edid_refresh_mask = 0;
    g_mirror_retry_budget = kMirrorRetryMax;
    g_sentinel_emitted = false;
    g_restart_check = &DefaultRestartCheck;
    __atomic_store_n(&g_host_event_pending, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_resync_requested, 1u, __ATOMIC_RELEASE);
}

#if defined(DUETOS_HOST_TEST)
void VirtioGpuHeadsSetRestartCheckForTest(VirtioGpuHeadsRestartCheckFn fn)
{
    g_restart_check = (fn != nullptr) ? fn : &DefaultRestartCheck;
}
#endif

} // namespace duetos::drivers::gpu
