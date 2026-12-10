#pragma once

#include "util/types.h"

/*
 * DuetOS - minimal flattened-device-tree (DTB v17) reader for the aarch64
 * bring-up tier.
 *
 * Extracts exactly what early boot needs from QEMU `virt` (and any
 * firmware producing a standard DTB): RAM ranges (/memory), reserved
 * ranges (/memreserve/ + /reserved-memory children), the PL011 console,
 * the GIC (v2 or v3) register frames, the generic-timer PPIs, the PSCI
 * conduit, the CPU list (/cpus), the virtio-mmio transports, the generic
 * PCIe host bridge ("pci-host-ecam-generic": ECAM window, bus range and
 * the 32-bit MMIO window from `ranges`) and /chosen/bootargs.
 *
 * Ownership: the parser reads the blob in place through the direct map
 * and copies results into a caller-owned PlatformInfo (no allocation, no
 * pointers into the blob are retained). Not thread-safe; boot CPU only.
 * Every read is bounds-checked against the header's totalsize - a
 * malformed blob yields `false`, never an out-of-range access.
 */

namespace duetos::arch::aarch64::hw
{

struct PhysRange
{
    u64 base;
    u64 size;
};

enum class GicVersion : u8
{
    kNone = 0,
    kV2 = 2,
    kV3 = 3,
};

struct VirtioMmioSlot
{
    u64 pa;
    u64 size;
    u32 intid; // GIC INTID (SPI + 32)
    bool edge; // interrupt flags: edge (1/2) vs level (4/8)
};

// One decoded interrupt-map entry of the PCIe host bridge: a (masked)
// child unit address + INTx pin -> GIC INTID.
struct PciIntMapEntry
{
    u32 child_addr[3]; // phys.hi, phys.mid, phys.lo as listed in the map
    u32 pin;           // 1 = INTA .. 4 = INTD
    u32 intid;         // GIC INTID (SPI + 32)
    bool edge;
};

struct PlatformInfo
{
    static constexpr u32 kMaxMem = 8;
    static constexpr u32 kMaxReserved = 16;
    static constexpr u32 kMaxCpus = 8;
    static constexpr u32 kMaxVirtio = 32;
    static constexpr u32 kMaxPciIntMap = 32;

    u64 dtb_pa = 0;
    u32 dtb_size = 0;

    PhysRange mem[kMaxMem]{};
    u32 mem_count = 0;
    PhysRange reserved[kMaxReserved]{};
    u32 reserved_count = 0;
    bool reserved_overflow = false;

    u64 uart_pa = 0;
    bool uart_found = false;

    GicVersion gic_version = GicVersion::kNone;
    u64 gicd_pa = 0;
    u64 gicd_size = 0;
    u64 gic_cpu_pa = 0; // GICv2: GICC frame. GICv3: first GICR frame.
    u64 gic_cpu_size = 0;

    bool timer_found = false;
    u32 timer_phys_intid = 30; // EL1 non-secure physical timer (PPI 14)
    u32 timer_virt_intid = 27; // EL1 virtual timer (PPI 11)

    bool psci_found = false;
    bool psci_use_hvc = true;

    // /cpus/cpu@N (device_type "cpu"): MPIDR affinity from `reg`, in DTB
    // order. psci_cpu_on: every listed CPU uses enable-method "psci".
    u64 cpu_mpidr[kMaxCpus]{};
    u32 cpu_count = 0;
    bool cpu_overflow = false;
    bool cpus_all_psci = true;

    // virtio,mmio transports (QEMU virt: 32 slots, most of them empty).
    VirtioMmioSlot virtio[kMaxVirtio]{};
    u32 virtio_count = 0;

    // pci-host-ecam-generic (first one): ECAM config window, bus range,
    // and the first 32-bit memory window of `ranges` (CPU PA and PCI bus
    // address; equal on QEMU virt).
    bool pci_found = false;
    u64 pci_ecam_pa = 0;
    u64 pci_ecam_size = 0;
    u32 pci_bus_start = 0;
    u32 pci_bus_end = 0;
    u64 pci_mmio32_pa = 0;
    u64 pci_mmio32_bus = 0;
    u64 pci_mmio32_size = 0;
    // Legacy INTx routing from the host bridge's interrupt-map /
    // interrupt-map-mask, decoded against the GIC node (phandle,
    // #address-cells, #interrupt-cells) after the walk. Entries whose
    // parent is not the GIC are not decoded (pci_intmap_count stays 0).
    PciIntMapEntry pci_intmap[kMaxPciIntMap]{};
    u32 pci_intmap_count = 0;
    u32 pci_intmap_mask[4]{}; // 3 address cells + pin

    // GICv2m MSI frame ("arm,gic-v2m-frame" under the GICv2 node) and the
    // GICv3 ITS ("arm,gic-v3-its" under the GICv3 node; its.cpp).
    bool gic_v2m_found = false;
    u64 gic_v2m_pa = 0;
    u64 gic_v2m_size = 0;
    bool gic_its_found = false;
    u64 gic_its_pa = 0;
    u64 gic_its_size = 0;
    u32 gic_its_phandle = 0;

    // First msi-map entry of the PCIe host bridge (<rid-base msi-controller
    // msi-base length>): requester ID rid in [rid_base, rid_base + length)
    // reaches msi-controller `pci_msi_phandle` as DeviceID
    // rid - rid_base + msi_base.
    bool pci_msi_map_found = false;
    u32 pci_msi_rid_base = 0;
    u32 pci_msi_phandle = 0;
    u32 pci_msi_base = 0;
    u32 pci_msi_length = 0;

    char bootargs[128]{}; // /chosen/bootargs (NUL-terminated, truncated)

    char model[64]{};
};

/// True if `dtb_pa` (reached via the direct map) carries the FDT magic and
/// a plausible header. Does not walk the structure block.
bool FdtProbe(u64 dtb_pa);

/// Parse the blob at `dtb_pa` into `out`. Returns false on a malformed
/// blob or when no /memory range was found.
bool FdtParse(u64 dtb_pa, PlatformInfo* out);

} // namespace duetos::arch::aarch64::hw
