#pragma once

#include "drivers/virtio/virtio_pci.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — VirtIO driver fabric.
 *
 * `VirtioInit` walks every PCI device exposed by the PCI
 * enumeration pass, picks out modern VirtIO functions (vendor
 * 0x1AF4, device 0x1040..0x107F), and dispatches to the per-
 * class probe entry — virtio-rng / virtio-blk / virtio-net /
 * virtio-console for v0. Each per-class probe is responsible
 * for completing feature negotiation and any queue setup it
 * needs.
 *
 * Why VirtIO is in tree even though Intel/AMD/NVIDIA GPU and
 * NVMe / AHCI drivers exist: every cloud/QEMU/CI environment
 * runs guests against VirtIO devices, not real PCH NICs or
 * NVMe controllers. Without VirtIO support, the only useful
 * smoke target is bare metal — every developer who boots into
 * QEMU sees `[net] no NICs attached` because e1000 isn't the
 * default. virtio-net + virtio-blk + virtio-rng + virtio-
 * console fix that for v0.
 *
 * The boot-time stats are exposed via `VirtioStats` so the
 * shell `lspci` / future `lsvirtio` and the wiki Drivers page
 * can show what was found at-a-glance.
 */

namespace duetos::drivers::virtio
{

struct VirtioStats
{
    u32 probed_total; // virtio PCI functions visited
    u32 attached;     // probed_total minus skipped / failed
    u32 by_class[24]; // count per VirtioClass enum value (covers 0..23 incl. input=18, vsock=19)
    bool init_done;
    u8 _pad[3];
};

/// One-shot init. Idempotent — second call is a no-op until
/// `VirtioShutdown` tears down the domain. Safe to call before
/// any per-driver init; per-class drivers register their probes here.
void VirtioInit();

/// Tear down restartable VirtIO class drivers (`input`, `console`, `rng`,
/// `balloon`), releasing their MSI-X routes and DMA ring pages while leaving
/// mounted storage (`vblk0`) and `"drivers/net"`-owned `virtio-net` undisturbed.
::duetos::core::Result<void> VirtioShutdown();

/// Current VirtIO driver-domain generation counter. Bumped first in
/// `VirtioShutdown()` so generation-scoped worker tasks (`virtio-input`,
/// `virtio-console`) exit cleanly across restarts.
u32 VirtioModuleGeneration();

/// Read-back accessor — used by `lspci` / the boot-summary
/// printer + the wiki sync to report what came online.
VirtioStats GetStats();

// Per-class probes, quiesce, and surprise-removal detach hooks.
bool VirtioRngProbe(const VirtioPciLayout& L);
void VirtioRngQuiesce();
bool VirtioRngDetach(pci::DeviceAddress addr);
bool VirtioBlkProbe(const VirtioPciLayout& L);
bool VirtioBlkIsAttached(pci::DeviceAddress addr);
/// Completions a virtio-blk waiter found only by its timeout because no
/// interrupt arrived (0 in polling mode, where there is no interrupt to miss).
u64 VirtioBlkMissedIrqCompletions();
VirtioDetachResult VirtioBlkDetach(pci::DeviceAddress addr);
bool VirtioNetProbe(const VirtioPciLayout& L);
bool VirtioNetIsStaged(pci::DeviceAddress addr);
bool VirtioNetDetach(pci::DeviceAddress addr);
bool VirtioConsoleProbe(const VirtioPciLayout& L);
void VirtioConsoleQuiesce();
bool VirtioConsoleDetach(pci::DeviceAddress addr);
bool VirtioBalloonProbe(const VirtioPciLayout& L);
void VirtioBalloonQuiesce();
bool VirtioBalloonDetach(pci::DeviceAddress addr);
bool VirtioInputProbe(const VirtioPciLayout& L);
void VirtioInputQuiesce();
bool VirtioInputDetach(pci::DeviceAddress addr);
bool VirtioScsiProbe(const VirtioPciLayout& L);
void VirtioScsiQuiesce();
VirtioDetachResult VirtioScsiDetach(pci::DeviceAddress addr);
bool VirtioVsockProbe(const VirtioPciLayout& L);
void VirtioVsockQuiesce();
bool VirtioVsockDetach(pci::DeviceAddress addr);

/// Detach a specific VirtIO PCI function by BDF (surprise removal or explicit
/// hot-unplug). Routes to the owning class driver's detach/quiesce path
/// without bumping the module-wide generation. Detached when an attached
/// function matched `addr` and was released, Busy when its driver has an
/// in-flight command, quiesce, or re-init (nothing was torn down; retry),
/// NotMine otherwise. Both virtio-scsi and virtio-blk try-acquire and report
/// Busy instead of sleeping on in-flight work.
VirtioDetachResult VirtioPciDetachDevice(pci::DeviceAddress addr);

/// Boot-time self-test for VirtIO multiport console, SCSI/vsock ring builders,
/// and PCI/MMIO surprise-removal guards. Safe to run when optional QEMU
/// devices (virtio-scsi, virtio-vsock) are not attached.
void VirtioSelfTest();

/// Boot-time self-test for the virtio-input evdev → KeyEvent
/// decoder. Pure translation (capture seam, no device); panics on
/// mismatch and logs `[virtio-input] selftest pass`.
void VirtioInputSelfTest();

/// Boot-time self-test for the virtio-blk IRQ-driven completion +
/// multi-in-flight request path. Quiet no-op when no virtio-blk
/// device attached or it fell back to polling mode. Spawns
/// concurrent worker tasks doing interleaved rounds against
/// vblk0 and verifies that the completions flowed through the
/// MSI-X ISR. Writes patterns (and checks them on read-back)
/// only when sector 0 starts with the scratch marker that
/// tools/qemu/make-scratch-disk.sh puts there; every other disk,
/// blank ones included, is only read. Emits
/// `[virtio-blk-selftest] PASS (irq-completion, N requests, M)`,
/// where M is `read-write` or `read-only`; on failure fires
/// KBP_PROBE_V(kBootSelftestFail, <sub-check>) and emits a FAIL
/// line. Needs the scheduler online (spawns tasks).
void VirtioBlkSelfTest();

/// Forward a byte buffer over the attached virtio-console TX
/// queue. No-op if the device wasn't found (returns false). The
/// host renders the bytes on its `-chardev` sink — typically a
/// QEMU stdout pipe or a log file. Cheap diagnostic surface for
/// long-running boots and CI.
bool VirtioConsoleWrite(const char* buf, u32 len);

/// Poll for a single byte the host pushed onto the
/// virtio-console receiveq. Returns true and writes the byte
/// through `*out` on success; returns false if no byte is
/// available (or the device wasn't found). Non-blocking; the
/// caller wraps this in a busy-poll or in a future timer-tick
/// driven shell-input loop.
bool VirtioConsolePollByte(u8* out);

/// Multiport virtio-console helpers (`VIRTIO_CONSOLE_F_MULTIPORT`). Port 0 is
/// always the backward-compatible default port.
bool VirtioConsoleWritePort(u32 port_id, const char* buf, u32 len);
bool VirtioConsolePollBytePort(u32 port_id, u8* out);
u32 VirtioConsolePortCount();
bool VirtioConsolePortOpen(u32 port_id);

/// Transmit one Ethernet frame over the attached virtio-net
/// device. `frame` may point anywhere readable — the bytes are
/// copied into the driver's direct-map TX staging page before
/// the DMA, so callers (including the kernel net stack's
/// IfaceTx reply path) do not need a direct-map buffer. `len`
/// is the byte count, capped at 1518 (Ethernet max). Returns
/// false if no device is attached or the completion poll timed
/// out.
bool VirtioNetTransmit(const void* frame, u32 len);

/// Publish LED state (Caps/Num/Scroll Lock bitmask from
/// `virtio_irq_contract::kLedBit*`) over virtio-input statusq (queue 1).
/// Emits EV_LED records for Num/Caps/Scroll Lock followed by EV_SYN.
/// Returns true if statusq accepted the update (or the self-test capture
/// seam recorded it), false if no statusq is online.
bool VirtioInputSetLeds(u8 led_mask);

/// Current latched virtio-input LED bitmask (`virtio_irq_contract::kLedBit*`).
u8 VirtioInputGetLeds();

/// Run one bounded virtio-balloon inflate/deflate reconciliation step against
/// the host's requested `num_pages` target, enforcing the minimum free-frame
/// reserve floor and per-step batch ceiling. Returns the current held page
/// count (`actual`) after the step.
u32 VirtioBalloonReconcile();

} // namespace duetos::drivers::virtio
