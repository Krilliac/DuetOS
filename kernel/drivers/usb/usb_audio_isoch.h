#pragma once

#include "util/types.h"

/*
 * DuetOS -- USB Audio Class isochronous playback drain task.
 *
 * Drives the primary USB Audio device's isochronous OUT endpoint over xHCI
 * using three 10 ms batches filled from UsbAudioIsochFillPacket. Marks the
 * device online (UsbAudioSetIsochDrainOnline) only once hardware completes
 * its first batch, and drops offline on detach, overdue completion, or
 * fatal transfer error.
 */

namespace duetos::drivers::usb
{

/// Idempotently spawn the USB Audio isochronous playback drain task. Safe to
/// call from xHCI enumeration whenever a USB Audio configuration is attached.
void UsbAudioIsochStartDrainTask();

/// Retire any USB Audio isochronous binding (and reclaim quarantined DMA
/// buffers when `dma_released` is true) for `device_token`. Lock-free fast
/// path for unrelated unplugs so non-audio hotplug never stalls behind an
/// in-flight USB Audio bind.
bool UsbAudioIsochDetachDevice(u64 device_token, bool dma_released);

} // namespace duetos::drivers::usb
