#pragma once

#include "drivers/net/nic_ids.h"
#include "util/types.h"

/*
 * DuetOS — Intel wired NIC driver contracts and kernel interface for modern
 * igb (I210/I211/I350), igc (I225/I226 2.5GbE), and PCH I219-V/LM controllers.
 *
 * Distinct from the three QEMU-emulated functional profiles (8086:100E,
 * 8086:100F and 8086:10D3) owned by the legacy e1000 path in `net.cpp`. Every hardware
 * register offset and status bit below is taken from the Linux `e1000e`,
 * `igb`, and `igc` register definitions (`e1000_regs.h` / `igc_regs.h` /
 * `igc_defines.h`).
 *
 * Context: `intel_wired_contract` is freestanding and host-testable; the
 * bring-up / quiesce / health-poll entry points run in kernel context and
 * touch live MMIO only for verified matched BAR0 devices.
 */

namespace duetos::drivers::net
{

struct NicInfo;

namespace intel_wired_contract
{

enum class Generation : u8
{
    None = 0,
    I219, // Modern PCH I219-LM/V (e1000e register file, legacy ring base 0x2800/0x3800)
    Igb,  // 82575/82576/82580/I350/I210/I211 (queue-based ring base 0xC000/0xE000)
    Igc,  // I220/I221/I225/I226 2.5GbE (queue-based ring base 0xC000/0xE000, STATUS bit 22 = 2500M)
};

constexpr Generation GenerationFromDeviceId(u16 did)
{
    if (nic_ids::IntelIsIgcId(did))
        return Generation::Igc;
    if (nic_ids::IntelIsIgbId(did))
        return Generation::Igb;
    if (nic_ids::IntelIsI219Id(did))
        return Generation::I219;
    return Generation::None;
}

constexpr const char* GenerationName(Generation gen)
{
    switch (gen)
    {
    case Generation::I219:
        return "intel-i219";
    case Generation::Igb:
        return "intel-igb";
    case Generation::Igc:
        return "intel-igc";
    case Generation::None:
    default:
        return "intel-unknown";
    }
}

// Common Intel wired BAR0 register offsets.
inline constexpr u32 kRegCtrl = 0x00000u;
inline constexpr u32 kRegStatus = 0x00008u;
inline constexpr u32 kRegIcr = 0x000C0u;
inline constexpr u32 kRegImc = 0x000D8u;
inline constexpr u32 kRegRctl = 0x00100u;
inline constexpr u32 kRegTctl = 0x00400u;
inline constexpr u32 kRegEims = 0x01524u;
inline constexpr u32 kRegEimc = 0x01528u;
inline constexpr u32 kRegEicr = 0x01580u;
inline constexpr u32 kRegIvar0 = 0x01700u;
inline constexpr u32 kRegIvarMisc = 0x01740u;
inline constexpr u32 kRegRal0 = 0x05400u;
inline constexpr u32 kRegRah0 = 0x05404u;

// Queue-0 descriptor ring register base offsets.
inline constexpr u32 kI219RxRingBase = 0x02800u;
inline constexpr u32 kI219TxRingBase = 0x03800u;
inline constexpr u32 kQueueRxRingBase0 = 0x0C000u;
inline constexpr u32 kQueueTxRingBase0 = 0x0E000u;

// Per-ring register offsets relative to the RX/TX queue base.
inline constexpr u32 kRingOffDbal = 0x00u;
inline constexpr u32 kRingOffDbah = 0x04u;
inline constexpr u32 kRingOffDlen = 0x08u;
inline constexpr u32 kRingOffDhead = 0x10u;
inline constexpr u32 kRingOffDtail = 0x18u;
inline constexpr u32 kRingOffDctl = 0x28u;

// STATUS (0x00008) bit definitions (e1000e / igb / igc).
inline constexpr u32 kStatusFd = 1u << 0;    // Full Duplex
inline constexpr u32 kStatusLu = 1u << 1;    // Link Up
inline constexpr u32 kStatusSpeedShift = 6u; // Bits 7:6 encode 10 / 100 / 1000M
inline constexpr u32 kStatusSpeedMask = 0x3u << 6u;
inline constexpr u32 kStatusSpeed2500 = 1u << 22; // IGC_STATUS_SPEED_2500 (I225/I226)
inline constexpr u32 kRahAddressValid = 1u << 31;
inline constexpr u32 kMmioGone = 0xFFFFFFFFu;

inline constexpr u16 kPciCommandMemorySpace = 1u << 1;
inline constexpr u16 kPciCommandBusMaster = 1u << 2;

inline constexpr u32 kRingSlots = 256u;
inline constexpr u32 kBufferBytes = 2048u;
inline constexpr u32 kRingAlignBytes = 128u;

// Advanced 16-byte RX descriptor (igb/igc/e1000e compatible stride).
struct alignas(16) AdvRxDesc
{
    u64 pkt_addr;
    u64 hdr_addr;
};
static_assert(sizeof(AdvRxDesc) == 16);

// Advanced 16-byte TX descriptor (igb/igc/e1000e compatible stride).
struct alignas(16) AdvTxDesc
{
    u64 buf_addr;
    u32 cmd_type_len;
    u32 olinfo_status;
};
static_assert(sizeof(AdvTxDesc) == 16);

constexpr u64 MinimumBar0Bytes(Generation gen)
{
    switch (gen)
    {
    case Generation::I219:
        return static_cast<u64>(kRegRah0) + sizeof(u32);
    case Generation::Igb:
    case Generation::Igc:
        return static_cast<u64>(kQueueTxRingBase0) + kRingOffDctl + sizeof(u32);
    case Generation::None:
    default:
        return 0;
    }
}

constexpr u32 RxRingBaseOffset(Generation gen)
{
    switch (gen)
    {
    case Generation::I219:
        return kI219RxRingBase;
    case Generation::Igb:
    case Generation::Igc:
        return kQueueRxRingBase0;
    case Generation::None:
    default:
        return 0;
    }
}

constexpr u32 TxRingBaseOffset(Generation gen)
{
    switch (gen)
    {
    case Generation::I219:
        return kI219TxRingBase;
    case Generation::Igb:
    case Generation::Igc:
        return kQueueTxRingBase0;
    case Generation::None:
    default:
        return 0;
    }
}

constexpr bool Bar0MatchesContract(Generation gen, u64 bar0_phys, u64 bar0_size, bool is_io)
{
    const u64 min_bytes = MinimumBar0Bytes(gen);
    return min_bytes != 0 && !is_io && bar0_phys != 0 && bar0_size >= min_bytes;
}

constexpr bool StatusGone(u32 status)
{
    return status == kMmioGone;
}

struct LinkStatus
{
    bool valid = false;
    bool link_up = false;
    bool full_duplex = false;
    u32 speed_mbps = 0; // 0, 10, 100, 1000, 2500
};

/// Decode Intel STATUS (0x00008) for I219, igb, and igc.
/// On igc (I225/I226), hardware asserts the 1000M speed encoding together
/// with bit 22 (`IGC_STATUS_SPEED_2500`) to indicate 2500 Mbps full duplex.
constexpr LinkStatus DecodeStatus(Generation gen, u32 status)
{
    if (gen == Generation::None || StatusGone(status))
        return {};
    LinkStatus out{};
    out.valid = true;
    out.link_up = (status & kStatusLu) != 0;
    out.full_duplex = (status & kStatusFd) != 0;
    if (!out.link_up)
        return out;

    const u32 speed_bits = (status & kStatusSpeedMask) >> kStatusSpeedShift;
    if (speed_bits == 0u)
    {
        out.speed_mbps = 10u;
    }
    else if (speed_bits == 1u)
    {
        out.speed_mbps = 100u;
    }
    else if (gen == Generation::Igc && (status & kStatusSpeed2500) != 0)
    {
        out.speed_mbps = 2500u;
        out.full_duplex = true;
    }
    else
    {
        out.speed_mbps = 1000u;
    }
    return out;
}

/// Extract and validate a unicast MAC address from RAL0 (0x5400) and RAH0 (0x5404).
constexpr bool DecodeMacFromRalRah(u32 ral, u32 rah, u8 out[6])
{
    if (out == nullptr || ral == kMmioGone || rah == kMmioGone || (rah & kRahAddressValid) == 0)
        return false;
    u8 mac[6]{
        static_cast<u8>(ral & 0xFFu),         static_cast<u8>((ral >> 8) & 0xFFu), static_cast<u8>((ral >> 16) & 0xFFu),
        static_cast<u8>((ral >> 24) & 0xFFu), static_cast<u8>(rah & 0xFFu),        static_cast<u8>((rah >> 8) & 0xFFu),
    };
    if ((mac[0] & 0x01u) != 0)
        return false;
    if ((mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0)
        return false;
    for (u32 i = 0; i < 6; ++i)
        out[i] = mac[i];
    return true;
}

constexpr bool RingBaseValid(u64 phys, u64 ring_bytes)
{
    return phys != 0 && (phys & (kRingAlignBytes - 1u)) == 0 && ring_bytes != 0 && (ring_bytes & 0x7Fu) == 0 &&
           phys <= 0xFFFFFFFFu && phys <= 0xFFFFFFFFu - ring_bytes;
}

/// Encode one 8-bit IVAR allocation field for igb/igc MSI-X vector mapping.
constexpr u8 EncodeIvarByte(u8 msix_vector, bool valid)
{
    return static_cast<u8>((msix_vector & 0x1Fu) | (valid ? 0x80u : 0x00u));
}

/// Encode IVAR0 (0x1700) for queue-0 RX (byte 0) and TX (byte 1) MSI-X causes.
constexpr u32 EncodeIvar0RxTx(u8 rx_vector, bool rx_valid, u8 tx_vector, bool tx_valid)
{
    return static_cast<u32>(EncodeIvarByte(rx_vector, rx_valid)) |
           (static_cast<u32>(EncodeIvarByte(tx_vector, tx_valid)) << 8);
}

constexpr bool LiveIdentityMatchesProbed(u32 live_vendor_device, u32 live_class_revision, u32 live_subsystem,
                                         u16 probed_vendor, u16 probed_device, u8 probed_revision,
                                         u16 probed_subsys_vendor, u16 probed_subsys_device, bool probed_subsys_known)
{
    const u16 live_vendor = static_cast<u16>(live_vendor_device & 0xFFFFu);
    const u16 live_device = static_cast<u16>((live_vendor_device >> 16) & 0xFFFFu);
    const u8 live_rev = static_cast<u8>(live_class_revision & 0xFFu);
    const u16 live_sub_vendor = static_cast<u16>(live_subsystem & 0xFFFFu);
    const u16 live_sub_device = static_cast<u16>((live_subsystem >> 16) & 0xFFFFu);
    if (live_vendor != kVendorIntel || live_vendor != probed_vendor || live_device != probed_device ||
        live_rev != probed_revision)
        return false;
    if (GenerationFromDeviceId(live_device) == Generation::None)
        return false;
    const bool live_sub_known = live_sub_vendor != 0 && live_sub_vendor != 0xFFFFu;
    if (live_sub_known != probed_subsys_known)
        return false;
    if (probed_subsys_known && (live_sub_vendor != probed_subsys_vendor || live_sub_device != probed_subsys_device))
        return false;
    return true;
}

} // namespace intel_wired_contract

struct IntelWiredStatus
{
    bool active;
    bool link_up;
    bool full_duplex;
    bool msix_bound;
    u16 device_id;
    u32 iface_index;
    u32 speed_mbps;
    u64 irq_count;
    intel_wired_contract::Generation generation;
};

/// Probe BAR0 MMIO, read MAC (`RAL0`/`RAH0`), decode `STATUS` link/speed,
/// stage aligned RX/TX descriptor rings (with BME kept off), and bind the
/// MSI-X vector scaffold for a verified Intel igb/igc/I219 controller.
bool IntelWiredBringUp(NicInfo& nic, u32 iface_index);

/// Quiesce all active Intel igb/igc/I219 controllers, mask interrupts/MSI-X,
/// verify BME off, restore PCI Command, and release staged ring DMA buffers.
bool IntelWiredQuiesceAll();

/// Periodic 1 Hz health poll for active Intel igb/igc/I219 controllers:
/// detects surprise removal (`STATUS == 0xFFFFFFFF`) and updates link state.
void IntelWiredHealthPoll();

u32 IntelWiredCount();
bool IntelWiredStatusSnapshot(u32 slot, IntelWiredStatus* out);

} // namespace duetos::drivers::net
