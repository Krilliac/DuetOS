#pragma once

#include "drivers/gpu/modeset.h"
#include "drivers/pci/pci.h"
#include "util/types.h"

/*
 * DuetOS -- VMware SVGA II display driver (PCI 15AD:0405).
 *
 * The adapter VMware Workstation / Fusion / ESXi, VirtualBox (graphics
 * controller VMSVGA) and QEMU `-vga vmware` give a guest. Written from
 * VMware's public SVGA Device Developer Kit (svga_interface.txt and
 * svga_reg.h).
 *
 * WHAT
 *   Runtime mode setting, damage updates to the host, DPMS blanking. The
 *   CPU keeps drawing into the adapter's linear framebuffer (BAR1) as it
 *   does with the firmware's; the difference is that the host is told
 *   which rectangles changed (SVGA_CMD_UPDATE, one per present-hook call).
 *
 * HOW
 *   BAR0 is an index/value I/O port pair to the registers, BAR1 the
 *   framebuffer, BAR2 a command FIFO in RAM the device reads. Every size
 *   and offset the device reports is checked against the BARs before use.
 *   A device that fails any check is left (or put back) the way the
 *   firmware had it, and the firmware framebuffer stays in use.
 *
 * GAP: no hardware pointer (SVGA_CMD_DEFINE_ALPHA_CURSOR); cursor.cpp has
 *   no backend hook yet, so the pointer is drawn in software -- revisit
 *   with the virtio-gpu cursor queue, which needs the same hook.
 *
 * Context: task context. The driver state belongs to the drivers/gpu
 * domain (gpu_domain.h): every function below takes that lock itself, and
 * a present in a panic goes through its immediate acquire. Lock order:
 * CompositorLock -> GPU domain. No allocation.
 */

namespace duetos::drivers::gpu
{

inline constexpr u16 kSvga2DeviceId = 0x0405;

struct Svga2Info
{
    bool ready = false;   // the driver runs the display
    bool enabled = false; // scanning out (false while DPMS holds it dark)
    u32 width = 0;
    u32 height = 0;
    u32 pitch = 0;
    u32 max_width = 0;
    u32 max_height = 0;
    u32 capabilities = 0;
    u64 vram_bytes = 0;
    u32 fifo_bytes = 0;   // FIFO bytes the driver uses
    u32 fifo_pending = 0; // queued bytes the host has not read yet
    u64 updates = 0;      // SVGA_CMD_UPDATE commands queued since bring-up
    u64 dropped = 0;      // presents lost to a full FIFO (each is repaired by a full update)
};

#if defined(DUETOS_HOST_TEST) && !defined(DUETOS_HOST_TEST_SVGA2)

// Host tests that link gpu.cpp, modeset.cpp or display_power.cpp for another
// adapter: this one is absent. test_svga2_display.cpp links the real driver.
inline bool Svga2BringUp(pci::DeviceAddress)
{
    return false;
}
inline void Svga2Shutdown() {}
inline bool Svga2Ready()
{
    return false;
}
inline bool Svga2Snapshot(Svga2Info* out)
{
    *out = Svga2Info{};
    return true;
}
inline DisplaySetModeResult Svga2ApplyMode(u32, u32, bool*)
{
    return DisplaySetModeResult::kFailed;
}
inline bool Svga2ResyncFramebuffer()
{
    return false;
}
inline bool Svga2SetEnabled(bool)
{
    return false;
}
inline bool Svga2Poll()
{
    return false;
}

#else

/// Take over the adapter at `addr`: negotiate SVGA_ID_2, map the FIFO, put
/// the device on the live framebuffer's geometry and install the present
/// hook. The geometry never changes here, because GpuInit runs without
/// CompositorLock and the compose buffers have the live size. False, with
/// the firmware's mode intact, when the live framebuffer is not in this
/// adapter's memory or anything the device reports does not add up.
bool Svga2BringUp(pci::DeviceAddress addr);

/// Stop driving the device (drivers/gpu domain teardown). It keeps showing
/// its current mode; presents are ignored until the next Svga2BringUp.
void Svga2Shutdown();

/// True while the driver runs the display. Lock-free: Settings polls it
/// for every frame it draws.
bool Svga2Ready();

/// Copy the state for display. False only when the GPU domain stayed busy.
bool Svga2Snapshot(Svga2Info* out);

/// Switch to width x height x 32 and re-bind the framebuffer. Puts the old
/// mode back when either fails. `*out_changed` is true only for a new mode.
/// The caller holds CompositorLock, outside a compose.
DisplaySetModeResult Svga2ApplyMode(u32 width, u32 height, bool* out_changed);

/// After a "framebuffer" domain restart: bind the framebuffer to the mode
/// the device shows and re-install the present hook the teardown dropped.
/// True iff this adapter runs the display. The caller holds CompositorLock.
bool Svga2ResyncFramebuffer();

/// DPMS: blank the screen (false), or program the mode again and send the
/// whole screen (true). False when the device refused; the screen is then
/// as it was.
bool Svga2SetEnabled(bool enable);

/// Finish a mode switch or a wake on a host that dropped the first updates.
/// True when the caller must compose now: the video memory may have lost the
/// desktop. The ui-ticker calls it with CompositorLock held, outside a
/// compose; a flag test when there is nothing to do.
bool Svga2Poll();

#endif

} // namespace duetos::drivers::gpu
