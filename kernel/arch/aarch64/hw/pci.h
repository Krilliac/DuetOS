#pragma once

#include "arch/aarch64/hw/fdt.h"
#include "util/types.h"

/*
 * DuetOS - AArch64 PCIe through the generic ECAM host bridge
 * ("pci-host-ecam-generic" in the DTB; QEMU virt's GPEX).
 *
 * Config space is memory mapped: function (b, d, f) at ECAM + (b << 20 |
 * d << 15 | f << 12), reached through the direct map (MmuInitFinal maps
 * the whole ECAM window and the first 2 MiB of the 32-bit MMIO window as
 * device-nGnRnE). Only 32-bit config accesses are used.
 *
 * PciProbe enumerates bus 0 (functions 1-7 of multi-function devices
 * too) and logs vendor:device, class and header type. For a modern
 * virtio-pci function (vendor 0x1af4, device 0x1040 + type) it walks the
 * capability list for the virtio vendor capabilities (common, notify,
 * ISR, device config) and MSI-X, sizes and assigns its memory BARs from
 * the 32-bit window (firmware did not, the kernel is booted directly),
 * enables memory decode and reads the device's feature word and queue
 * count through the common config.
 *
 * virtio-rng (1af4:1044) is then driven as a driver: FEATURES_OK, one
 * virtqueue, bus mastering, DRIVER_OK, two 64-byte entropy requests each
 * completed by an interrupt. The interrupt is MSI-X vector 0 aimed at the
 * GICv2m frame's MSI_SETSPI_NS (GICv2) or, without a v2m frame (GICv3:
 * QEMU provides an ITS, which this tier does not drive), legacy INTx
 * through the host bridge's DTB interrupt-map (level SPI, the ISR read
 * acknowledges it).
 *
 * Context: boot CPU, thread context, once (sleeps while waiting for the
 * rng interrupt). Allocates two frames for the rng queue, freed after the
 * test. Bus numbers > 0 (bridges) are not scanned in this tier.
 */

namespace duetos::arch::aarch64::hw
{

struct PciReport
{
    bool host_found;
    u32 functions;  // functions found on bus 0
    u32 virtio_pci; // modern virtio-pci functions brought up
    bool virtio_ok; // every virtio-pci function answered through its BAR
};

/// Enumerate bus 0 of the ECAM host bridge from `info` (no-op report if
/// the DTB has none). Prints the [pci] lines.
PciReport PciProbe(const PlatformInfo& info, u32 virtio_mmio_devices);

} // namespace duetos::arch::aarch64::hw
