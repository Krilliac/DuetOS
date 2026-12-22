#pragma once

#include "util/types.h"

/*
 * DuetOS — virtio-gpu discovery, v0.
 *
 * Modern paravirtualized GPU exposed by QEMU's `-vga virtio` and
 * every virtio-GPU-compatible hypervisor (KVM, Xen HVM, Cloud
 * Hypervisor). Device ID 0x1050 under vendor 0x1AF4 on PCIe.
 *
 * The driver reads the controller's capabilities, programs a polled
 * controlq, and drives the minimal 2D resource/scanout path used by
 * QEMU. The guest backing stays owned until the host acknowledges
 * RESOURCE_UNREF; a timed-out or malformed queue completion poisons
 * the queue and leaves callers on the CPU framebuffer fallback.
 *
 * What lands here:
 *   - Walk PCI capabilities looking for `vendor-specific` entries
 *     whose `cfg_type` encodes one of the five virtio-pci
 *     structure kinds (common config, notify, ISR, device
 *     config, PCI-access).
 *   - MapMmio the BAR referenced by each found capability so a
 *     future queue-setup slice can reach the register
 *     file without re-walking.
 *   - Read + log num_queues, device_feature[low], device_status
 *     from the common config. Every modern virtio-gpu reports
 *     num_queues == 2 (controlq + cursorq).
 *
 * Context: kernel. `VirtioGpuProbe` runs from the GPU vendor-
 * probe pass in drivers/gpu/gpu.cpp.
 */

namespace duetos::drivers::gpu
{

struct VirtioGpuLayout
{
    bool present;            // detected + capabilities parsed
    volatile u8* common_cfg; // mapped common config region
    volatile u8* notify;     // mapped notify region
    volatile u8* isr;        // mapped ISR region
    volatile u8* device_cfg; // mapped device config region
    u32 notify_off_multiplier;
    u64 common_cfg_phys;
    u64 notify_phys;
    u64 isr_phys;
    u64 device_cfg_phys;
    // Snapshot taken during probe — not kept live.
    u16 num_queues;
    u32 device_features_lo;
    u8 device_status_after_reset;
    // The driver stays on another function (see VirtioGpuProbe): this one was
    // reset and is not driven. The caller must not bring it up or bind it; the
    // bring-up and scanout calls would act on the other, live function.
    bool left_unused;
};

/// Probe a virtio-gpu device given its PCI bus/device/function.
/// Walks capabilities, maps regions (a re-probe reuses identical
/// mappings), resets the device and logs. Destructive: the reset wipes
/// any controlq / resource / scanout state an earlier bring-up made, and
/// the driver drops its own copy of that state with it, so a re-probe
/// must be followed by VirtioGpuBringUp + VirtioGpuSetupScanout again.
/// The driver drives one function: a probe of a different function while
/// the bound one holds a live or poisoned controlq resets the new function
/// but leaves the driver state and VirtioGpuLastLayout on the bound one
/// (the returned layout has `left_unused` set);
/// otherwise the probed function becomes the bound one. A re-probe of the
/// bound function that finds no usable common_cfg resets nothing and
/// changes nothing. Capability windows shorter than their structure
/// (common_cfg < 0x38, notify < 2) are ignored; the first usable instance
/// of each wins.
VirtioGpuLayout VirtioGpuProbe(u8 bus, u8 device, u8 function);

/// Layout of the function the driver is bound to (the last adopted
/// probe, see VirtioGpuProbe), for the shell `gpu` command to surface.
/// `present == false` before VirtioGpuProbe runs, after a completed
/// VirtioGpuShutdown, or when the drivers/gpu domain is busy past budget.
VirtioGpuLayout VirtioGpuLastLayout();

/// Synchronized copy of the bound device layout taken under the drivers/gpu
/// domain lock (false when the domain is busy past budget).
bool VirtioGpuLastLayoutSnapshot(VirtioGpuLayout* out);

// virtio-gpu v1: controlq + GET_DISPLAY_INFO
//
// virtio-gpu §5.7 defines two virtqueues — controlq (0) for 2D/3D
// commands and cursorq (1) for low-latency cursor moves. To discover
// scanout geometry we only need controlq. v1 scope:
//   - Negotiate features (accept none), flip DRIVER_OK.
//   - Allocate desc/avail/used rings as physically-contiguous pages.
//   - Program queue 0 via common_cfg (queue_desc/driver/device,
//     queue_size, queue_enable).
//   - Build a descriptor chain for VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
//     push it, notify the device, poll the used ring.
//   - Parse the response into `VirtioDisplayInfo`.
//
// Scope (future):
//   - MSI-X interrupt-driven completion (today we poll the used ring).
//   - cursorq for hardware cursor.
//   - virgl 3D path (requires VIRTIO_GPU_F_VIRGL feature + context init).

struct VirtioDisplayRect
{
    u32 x;
    u32 y;
    u32 width;
    u32 height;
};

inline constexpr u32 kVirtioGpuMaxScanouts = 16;

struct VirtioDisplayInfo
{
    bool valid;          // false iff the command did not return RESP_OK_DISPLAY_INFO
    u32 active_scanouts; // number of pmodes with enabled != 0
    VirtioDisplayRect rects[kVirtioGpuMaxScanouts];
    u32 enabled[kVirtioGpuMaxScanouts]; // enabled bit per scanout (0/1)
    u32 flags[kVirtioGpuMaxScanouts];   // vendor flag bits per scanout
};

/// Complete the ACK → DRIVER → FEATURES_OK → queue setup → DRIVER_OK
/// handshake for the last probed virtio-gpu. Returns false if any
/// step fails (device not present, features rejected, queue-size
/// unreasonable, allocator exhausted). Idempotent — skips work if
/// already done.
bool VirtioGpuBringUp();

/// Send VIRTIO_GPU_CMD_GET_DISPLAY_INFO and return a reference to the
/// cached result. Safe to call multiple times — reuses the same
/// request/response pages. `valid == false` if the device didn't
/// respond with RESP_OK_DISPLAY_INFO. Caller must have run
/// `VirtioGpuBringUp()`. Returned reference is valid for the
/// lifetime of the kernel.
const VirtioDisplayInfo& VirtioGpuGetDisplayInfo();

/// Most recent GET_DISPLAY_INFO result (for the shell `gpu` command
/// to surface). `valid == false` before GetDisplayInfo has run.
const VirtioDisplayInfo& VirtioGpuLastDisplayInfo();

/// Synchronized copy of the last GET_DISPLAY_INFO result taken under the
/// drivers/gpu domain lock (false when the domain is busy past budget).
bool VirtioGpuLastDisplayInfoSnapshot(VirtioDisplayInfo* out);

// virtio-gpu v2: RESOURCE_CREATE_2D + ATTACH_BACKING + SET_SCANOUT +
// TRANSFER_TO_HOST_2D + RESOURCE_FLUSH
//
// v2 completes the minimal 2D display path: guest-owned pixel buffer
// → GPU resource → scanout. After `VirtioGpuSetupScanout(...)` the
// kernel owns a contiguous BGRA8888 backing buffer at
// `VirtioGpuScanoutBackingVa()`. Writes to that buffer don't
// automatically appear on screen; the guest must call
// `VirtioGpuFlushScanout()` to issue TRANSFER_TO_HOST_2D +
// RESOURCE_FLUSH, at which point the host composites + presents.
//
// Only scanout 0 is supported in v2. Resource id 1 is reserved for
// the scanout-0 image; id 0 is reserved by spec. Backing allocation
// is one physically-contiguous run (single virtio_gpu_mem_entry);
// max size is bounded by the frame allocator's largest free run.
// 1024x768x4 = 3 MiB = 768 pages; 640x480x4 = 1.2 MiB = 300 pages.

struct VirtioScanoutInfo
{
    bool ready;      // true iff setup completed end-to-end
    u32 scanout_id;  // always 0 in v2
    u32 resource_id; // always 1 in v2
    u32 width;       // pixels
    u32 height;      // pixels
    u32 pitch;       // bytes per row (= width * 4)
    u64 backing_phys;
    u64 backing_bytes;
    void* backing_va; // kernel-VA of the backing; writeable
};

/// Create a scanout-backed 2D resource:
///   RESOURCE_CREATE_2D(id=1, BGRA8888, w, h)
///   RESOURCE_ATTACH_BACKING(id=1, [contiguous (phys, w*h*4)])
///   SET_SCANOUT(scanout=0, resource=1, rect=(0,0,w,h))
/// Allocates `ceil(w*h*4 / 4096)` contiguous frames for the backing.
/// Returns false if any step fails; logs which step. Idempotent —
/// subsequent calls are no-ops if the previous setup is live.
/// If a post-create step fails, the driver sends RESOURCE_UNREF before
/// freeing the contiguous backing. When the queue cannot prove that
/// acknowledgement, it retains the backing and poisons the queue so
/// the device cannot DMA into recycled frames; callers stay on the CPU
/// framebuffer fallback.
bool VirtioGpuSetupScanout(u32 width, u32 height, bool start_enabled = true);

/// Re-establish the scanout at a NEW resolution. Unlike
/// `VirtioGpuSetupScanout` (which refuses a different size once a
/// scanout is live), this tears the old resource down first:
///   RESOURCE_UNREF(id=1)  → free the old contiguous backing frames
///   RESOURCE_CREATE_2D / ATTACH_BACKING / SET_SCANOUT at (w, h)
/// On success `VirtioGpuScanoutInfo()` reflects the new geometry +
/// a freshly-allocated backing; the caller must `FramebufferRebind
/// External` to the new backing and drop any compose shadow sized to
/// the old geometry. Returns false (and leaves the previous scanout
/// intact where possible) if any step fails. A no-op returning true
/// if the scanout is already live at exactly (w, h). Requires a prior
/// `VirtioGpuBringUp()` + `VirtioGpuSetupScanout()`.
bool VirtioGpuResetScanout(u32 width, u32 height);

/// Kernel-VA + geometry of the current scanout backing, if any.
/// `ready == false` before `VirtioGpuSetupScanout` has run.
const VirtioScanoutInfo& VirtioGpuScanoutInfo();

/// Synchronized copy of the current scanout info taken under the
/// drivers/gpu domain lock (false when the domain is busy past budget).
bool VirtioGpuScanoutSnapshot(VirtioScanoutInfo* out);

/// Monotonic count of TRANSFER_TO_HOST_2D + RESOURCE_FLUSH pairs actually
/// acknowledged by the host (does not count DPMS-detached no-op flushes).
u64 VirtioGpuCompletedFlushes();

/// True iff the controlq is up and not faulted (atomic snapshot).
bool VirtioGpuControlqHealthy();

/// Issue TRANSFER_TO_HOST_2D + RESOURCE_FLUSH for the scanout
/// resource. `x`,`y`,`w`,`h` is the dirty rect in pixel coords; the
/// full resource is `(0,0,width,height)`. Returns false if the
/// scanout isn't set up or either command timed out.
///
/// Takes the drivers/gpu domain lock (gpu_domain.h): blocks while a
/// driver-domain restart or a modeset owns the device, for at most the
/// wait budget. Past it the frame is dropped (false, one WARN per busy
/// episode) and the next flush that gets the device pushes the whole
/// resource, so no damage is lost. Once a kernel panic is in progress the
/// acquire is immediate and non-recursive: the BSOD present is skipped
/// when any task was driving the device.
bool VirtioGpuFlushScanout(u32 x, u32 y, u32 w, u32 h);

/// Toggle the scanout's host-side visibility via SET_SCANOUT.
/// `enable == false` issues SET_SCANOUT(scanout=0, resource_id=0)
/// — per virtio-gpu 1.0 §5.7.6.7.5 a zero resource_id detaches the
/// scanout, so the host stops compositing the framebuffer into the
/// display surface (the guest's `backing_va` keeps the pixels). On
/// `enable == true` the scanout is re-bound to the original resource
/// + extent established by `VirtioGpuSetupScanout`. Returns true on
/// command-acked success; false if the scanout isn't set up or the
/// controlq returns an unexpected response. Idempotent — repeated
/// disables / enables are silently coalesced.
///
/// Used by the DPMS dispatcher (drivers/gpu/display_power.cpp) to
/// drive the QEMU -vga virtio path through Off / Standby / Suspend
/// transitions; virtio-gpu has only one "scanout off" state so all
/// three low-power DPMS targets map to the same disable command.
///
/// Waits for the drivers/gpu domain lock up to the wait budget, so a
/// routine compositor flush on another CPU does not veto a DPMS request;
/// false when a restart or modeset held the device past the budget.
bool VirtioGpuSetScanoutEnabled(bool enable);

/// Whether the scanout is bound to its resource (true, also before any
/// scanout exists) or detached for a low-power DPMS state (false). An
/// unlocked hint, like `VirtioGpuScanoutInfo()`.
bool VirtioGpuScanoutEnabled();

// ---- Multi-head primitives (driven by virtio_gpu_heads.cpp) ----
// All take the drivers/gpu domain lock and fail closed (0 / false) when it
// is busy past the wait budget. Process context.

/// virtio_gpu_config.num_scanouts (virtio 1.1 5.7.4) clamped to
/// kVirtioGpuMaxScanouts; 0 when no device config window was probed.
u32 VirtioGpuNumScanouts();

/// Poll-and-ack VIRTIO_GPU_EVENT_DISPLAY: true iff the host flagged a
/// display-configuration change since the last call (events_clear is
/// written before returning). One MMIO read when nothing changed; never
/// waits (a busy domain reads as "no event", retried next call).
bool VirtioGpuConsumeDisplayEvent();

/// VIRTIO_GPU_CMD_GET_EDID for `scanout_id`: copies up to `cap` bytes and
/// returns the count. 0 when VIRTIO_GPU_F_EDID was not negotiated, the
/// queue is down, or the host did not answer RESP_OK_EDID.
u32 VirtioGpuGetEdid(u32 scanout_id, u8* out, u32 cap);

/// Mirror the scanout-0 resource onto secondary head `scanout_id` (enable)
/// or detach it. Remembered across modesets and DPMS cycles (the head
/// follows the primary); dropped by a completed device reset. False for
/// scanout 0, an out-of-range id, or a refused / failed SET_SCANOUT.
bool VirtioGpuSetMirrorScanout(u32 scanout_id, bool enable);

/// Bitmask of secondary scanouts currently active (when enabled) or queued to
/// mirror when DPMS returns On.
u32 VirtioGpuMirrorMask();

/// Bitmask of secondary scanouts desired to mirror scanout 0 while enabled.
u32 VirtioGpuDesiredMirrorMask();

/// Bitmask of secondary scanouts with a currently bound host SET_SCANOUT.
u32 VirtioGpuBoundMirrorMask();

/// True iff an abandoned detach/reset left the primary scanout in an unknown
/// host state (vetoes DPMS Off until a completed reset or fresh setup).
bool VirtioGpuScanoutUncertain();

/// True iff a wake or modeset mirror rebind had a retryable device rejection
/// that the multi-head poller should reconcile.
bool VirtioGpuMirrorRebindNeeded();

/// Clear the mirror-rebind retry hint once the multi-head poller consumes it.
void VirtioGpuClearMirrorRebindNeeded();

/// Driver-domain teardown (called by GpuShutdown). Resets the device and,
/// once the reset completes, drops the controlq and scanout state: the
/// controlq pages are kept for the next VirtioGpuBringUp to reuse and the
/// resource-accountant handles are released. A scanout backing the CPU
/// framebuffer still maps is preserved, untouched, for
/// `VirtioGpuRestoreScanout`; one it does not map is retired (freed on a
/// later scanout call). True when no device was probed or the reset
/// completed; false when the device never reported the reset done, in
/// which case nothing the device may still own is freed and the controlq
/// is poisoned. Process context; called under GpuShutdown's hold of the
/// drivers/gpu domain lock, which also excludes a compositor flush, a DPMS
/// toggle and a modeset on another CPU (see HandleDeviceReset in
/// virtio_gpu.cpp). False, with the device untouched, when a bare caller
/// cannot get that lock within the wait budget.
bool VirtioGpuShutdown();

enum class VirtioGpuRestoreResult : u8
{
    kNothingPreserved, // no completed reset preserved a framebuffer-mapped backing
    kRestored,         // scanout 0 re-created on the preserved backing
    kFailed,           // a backing is preserved but the scanout could not be re-created
};

/// Driver-domain restart, after VirtioGpuBringUp: re-create scanout 0 on
/// the backing a completed device reset preserved because the CPU
/// framebuffer maps it, at that backing's geometry and keeping its pixels.
/// The framebuffer then needs no rebind and its compose shadow stays sized
/// right; nothing is allocated or freed. On kRestored the backing belongs
/// to the scanout again (VirtioGpuScanoutInfo). On kFailed it stays
/// preserved and allocated (the framebuffer keeps drawing into it) and the
/// caller must not set up a scanout at any other geometry. Process
/// context, same serialisation as VirtioGpuSetupScanout.
VirtioGpuRestoreResult VirtioGpuRestoreScanout(bool start_enabled = true);

#if defined(DUETOS_HOST_TEST)
/// Host-test seam only (never built into the kernel). A synchronous fake
/// controlq device: called at every notify with the request bytes, it
/// writes the response and returns its length, or returns 0 to model a
/// device that never completes (the submit then times out and faults the
/// queue, exactly as on hardware).
using VirtioGpuTestResponder = u32 (*)(const u8* req, u32 req_len, u8* resp, u32 resp_cap);

/// Reset every scanout/controlq global to its boot state (without freeing
/// anything) and arm a controlq whose rings come from the frame-allocator
/// stubs, as if VirtioGpuBringUp had succeeded. Returns false if a ring
/// page could not be allocated.
bool VirtioGpuInstallTestControlq(VirtioGpuTestResponder responder);

/// Reset the same globals, leave the controlq DOWN, and install
/// `common_cfg` / `notify` (host memory standing in for the BAR windows)
/// as the probed layout, so VirtioGpuBringUp runs its real feature
/// negotiation and queue setup against them. Commands issued after a
/// successful bring-up complete through `responder`.
void VirtioGpuInstallTestDevice(volatile u8* common_cfg, volatile u8* notify, u32 notify_len,
                                VirtioGpuTestResponder responder);

/// Install `device_cfg` (host memory standing in for virtio_gpu_config,
/// `length` bytes) and the negotiated-EDID flag. Call after an install seam.
void VirtioGpuTestSetDeviceConfig(volatile u8* device_cfg, u32 length, bool edid_negotiated);

/// The controlq ring size the driver wraps its avail/used indices at.
u16 VirtioGpuTestControlqSize();

/// Model a device that never completes a reset: after the driver writes 0
/// to device_status it reads back `status` (0 = the reset completes).
/// Cleared by both install seams.
void VirtioGpuTestSetResetStuck(u8 status);

/// Copy `bytes` from the live controlq request and response DMA buffers
/// (for timeout tests proving a faulted queue's DMA buffers stay untouched).
void VirtioGpuTestCopyIoBuffers(u8* req_out, u8* resp_out, u32 bytes);
#endif

} // namespace duetos::drivers::gpu
