#pragma once

#include "arch/aarch64/hw/fdt.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 virtio-mmio transport discovery, virtio-blk (IRQ-driven
 * multi-sector read/write) and virtio-net (RX/TX virtqueues, ARP probe).
 *
 * Discovery walks every "virtio,mmio" node from the DTB (PlatformInfo::
 * virtio; MmuInitFinal maps them device-nGnRnE in the direct map), checks
 * the magic, and records version (1 = legacy, 2 = modern) and device ID.
 * Both transport versions are driven: legacy through GuestPageSize/
 * QueuePFN, modern through FEATURES_OK + QueueDesc/Driver/Device + Ready
 * with VIRTIO_F_VERSION_1.
 *
 * Virtqueues: kQueueSize-entry split rings in two PMM frames each
 * (descriptors + avail ring in the first, used ring at +4 KiB, which is
 * also the legacy QueueAlign layout). Buffers are cleaned / invalidated
 * around every device access (no-ops on QEMU's coherent model, required
 * with non-coherent DMA).
 *
 * Completion is interrupt-driven: each device's SPI is routed to a chosen
 * CPU (GicSetSpiTarget); the handler acknowledges InterruptStatus, records
 * the used index and wakes the waiting thread (Wake from IRQ context on
 * that CPU). The requester sleeps in BlockTimeout - a lost interrupt is a
 * bounded failure, not a hang.
 *
 * virtio-blk: one request in flight at a time; each request is a
 * header / N x 512-byte data / status chain (N up to 8, one frame).
 * Reads (VIRTIO_BLK_T_IN) and writes (VIRTIO_BLK_T_OUT).
 *
 * virtio-net: features = MAC only (no checksum offload, no mergeable RX
 * buffers), so every frame carries a 10-byte (legacy) or 12-byte
 * (VERSION_1) virtio_net_hdr. RX queue 0 is filled with kQueueSize
 * 2 KiB buffers, TX queue 1 sends one frame at a time.
 *
 * Context: boot CPU thread context (sleeps), IRQs on. Ownership: drivers
 * keep their queue frames for the kernel's lifetime; request buffers are
 * freed after each request.
 */

namespace duetos::arch::aarch64::hw
{

struct VirtioReport
{
    u32 transports; // slots with a valid magic
    u32 blk_found;
    u32 net_found;
    bool blk_ok;
    bool net_ok;
};

/// Probe every transport; on the first virtio-blk device read sector 0,
/// write + read back 8 sectors and read 8 sectors in one request; on the
/// first virtio-net device read the MAC, bring up RX/TX and resolve the
/// QEMU user-network gateway (10.0.2.2) with ARP. Prints the [virtio]
/// lines.
VirtioReport VirtioProbeAll(const PlatformInfo& info);

} // namespace duetos::arch::aarch64::hw
