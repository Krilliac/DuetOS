#pragma once

#include "drivers/gpu/display_connector.h"
#include "util/types.h"

/*
 * DuetOS -- virtio-gpu multi-head -> display-connector topology bridge.
 *
 * Each scanout the device advertises (virtio_gpu_config.num_scanouts, at
 * most kDisplayMaxConnectors) becomes one DisplayConnectorKind::Virtual
 * connector in DisplayTopologyGlobal(). GET_DISPLAY_INFO `enabled` bits are
 * diffed against the last committed state and each change is fed to
 * DisplayHandleHotplugEvent with the head's GET_EDID bytes; secondary heads
 * mirror the scanout-0 resource (VirtioGpuSetMirrorScanout).
 *
 * Threading: the topology has no lock of its own, so every topology
 * mutation happens in VirtioGpuHeadsPoll, which the ui-ticker calls under
 * CompositorLock (the same serialisation Settings' readers have). Other
 * threads (GpuInit / GpuShutdown on a driver-domain restart) only raise an
 * atomic resync request. Device commands take the drivers/gpu domain lock
 * inside the virtio primitives (lock order CompositorLock -> domain).
 *
 * No allocation. Poll costs one MMIO read per call when nothing changed.
 */

namespace duetos::drivers::gpu
{

static_assert(kDisplayMaxConnectors <= 9u, "the head sentinel prints one digit per head");

struct VirtioHeadChange
{
    u32 scanout;
    bool connected;
};

/// Bitmask of enabled heads from a GET_DISPLAY_INFO `enabled[]` array,
/// limited to `num_heads` and to kDisplayMaxConnectors.
constexpr u32 VirtioHeadsEnabledMask(const u32* enabled, u32 num_heads)
{
    if (enabled == nullptr)
        return 0u;
    const u32 n = (num_heads < kDisplayMaxConnectors) ? num_heads : kDisplayMaxConnectors;
    u32 mask = 0u;
    for (u32 i = 0u; i < n; ++i)
    {
        if (enabled[i] != 0u)
            mask |= (1u << i);
    }
    return mask;
}

/// Changes from `prev_mask` to `cur_mask` over the first `num_heads` heads.
/// Connects come before disconnects, so a primary failover always finds the
/// new head already connected. Returns the count written (at most `cap`).
constexpr u32 VirtioHeadsDiff(u32 prev_mask, u32 cur_mask, u32 num_heads, VirtioHeadChange* out, u32 cap)
{
    if (out == nullptr)
        return 0u;
    const u32 n = (num_heads < kDisplayMaxConnectors) ? num_heads : kDisplayMaxConnectors;
    u32 count = 0u;
    for (u32 pass = 0u; pass < 2u; ++pass)
    {
        const bool want_connect = (pass == 0u);
        for (u32 i = 0u; i < n && count < cap; ++i)
        {
            const bool was = (prev_mask & (1u << i)) != 0u;
            const bool now = (cur_mask & (1u << i)) != 0u;
            if (was != now && now == want_connect)
                out[count++] = VirtioHeadChange{i, now};
        }
    }
    return count;
}

/// Ask the next VirtioGpuHeadsPoll to re-read the heads. Any thread, any
/// context that may write one word (GpuInit / GpuShutdown call it after a
/// bring-up or a reset).
void VirtioGpuHeadsRequestResync();

/// ui-ticker's 1 Hz pass, under CompositorLock: drain a resync request or a host
/// VIRTIO_GPU_EVENT_DISPLAY, register connectors for newly advertised
/// scanouts, push connect / disconnect events into the topology, bind or
/// detach mirror heads, and print
/// `[display] heads=N connected=M primary=virtio-K mirror=0x..` on the
/// first sync and on every change. Returns true when a head changed (the
/// caller recomposes so an open Settings page repaints). `now_ms` stamps
/// the HPD events.
bool VirtioGpuHeadsPoll(u64 now_ms);

/// Scanouts with a registered connector (0 before the first sync).
u32 VirtioGpuHeadsRegistered();

/// Test seam: forget every head (the topology itself is reset by the test).
void VirtioGpuHeadsResetForTest();

#if defined(DUETOS_HOST_TEST)
/// Test seam: inject the drivers/gpu restart-in-progress predicate so host
/// tests exercise the exact production deferral path (including check-after-
/// acquire under GpuDomainScope). Pass nullptr to restore the default.
using VirtioGpuHeadsRestartCheckFn = bool (*)();
void VirtioGpuHeadsSetRestartCheckForTest(VirtioGpuHeadsRestartCheckFn fn);
#endif

} // namespace duetos::drivers::gpu
