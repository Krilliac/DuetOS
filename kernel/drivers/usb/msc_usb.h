#pragma once

#include "util/types.h"

/*
 * DuetOS - USB mass storage (Bulk-Only Transport) class driver.
 *
 * A "usb-msc" worker task discovers live xHCI devices by globally unique
 * device token (xhci::XhciEnumerateDeviceTokens + xhci::XhciDeviceHasMassStorage),
 * identifies LUN 0 and registers it as block device "usbmscN"
 * (drivers/storage/block.h).
 * Reads use READ(10)/(16), writes WRITE(10)/(16); both also pass the block
 * layer's no-disk-write, write-guard and owned-write policy. GPT / FAT32
 * pick the device up through the sysvol-settle task's storage passes and,
 * after the settle window, its hotplug watcher (fs/system_volume.h), which
 * never makes a new system-volume selection.
 *
 * The BOT command engine is msc_bot.{h,cpp} (pure, host-tested).
 *
 * Context: task. Lock order: xhci g_xhci_life_mutex -> msc g_life_mutex
 * (bind / retire) -> per-binding io mutex -> per-binding UsbClassGate ->
 * xHCI spinlocks (leaf). Block ops never take g_life_mutex.
 */

namespace duetos::drivers::usb::msc
{

/// Spawn the usb-msc worker (once). It binds devices present now and
/// re-scans every second for newly enumerated ones. Called at boot after
/// XhciInit. Task context.
void MscInit();

/// Class-driver detach hook, same contract as CdcEcmDetachDevice: close the
/// gate of the binding tied to `device_token`, drain in-flight block I/O,
/// unregister the block device, and free the staging frames when
/// `dma_released` and the drain completed (else quarantine it). Runs from
/// XhciPortDetach / XhciShutdown in task context with no xHCI spinlock held;
/// it may wait for one in-progress bring-up (which fails fast once the
/// device is marked gone). True when a binding was retired.
bool MscDetachDevice(u64 device_token, bool dma_released);

} // namespace duetos::drivers::usb::msc
