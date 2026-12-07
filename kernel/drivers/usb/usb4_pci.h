#pragma once

#include "drivers/pci/pci.h"
#include "drivers/usb/usb4.h"
#include "util/types.h"

/*
 * DuetOS — PCIe USB4 Native Host Interface (NHI) Enumeration, Ring/Doorbell
 * Health State Machine, and Device Manager Telemetry Bridge.
 *
 * Freestanding C++23 implementation over `duetos::drivers::pci` and
 * `duetos::drivers::usb::usb4` with zero direct hardware MMIO:
 *   - PCIe class/subclass/prog-if matcher (`0x0C / 0x03 / 0x40`, USB4 NHI;
 *     rejects xHCI `0x30` and non-endpoint headers).
 *   - BAR0 probe & NHI controller bring-up with fail-closed `0xFFFFFFFF`
 *     MMIO absence guards across probe, ring init, doorbell ring, and poll.
 *   - Bounded TX/RX descriptor rings (`kNhiRingDepth = 16`) and doorbell
 *     consumer-index health verification (`Usb4NhiController`).
 *   - Device Manager telemetry snapshot (`Usb4BusTelemetry`) and freestanding
 *     UI summary formatter (`FormatUsb4BusTelemetry`).
 *   - Kernel PCI bus scanner (`ScanKernelPciForUsb4Nhi` under
 *     `#if !defined(DUETOS_HOST_TEST)`).
 */

namespace duetos::drivers::usb::usb4
{

// ---------------------------------------------------------------------------
// PCIe USB4 Host Interface Class Triple & Constants
// ---------------------------------------------------------------------------
inline constexpr u8 kPciClassSerialBus = 0x0Cu;
inline constexpr u8 kPciSubclassUsb = 0x03u;
inline constexpr u8 kPciProgIfXhci = 0x30u;
inline constexpr u8 kPciProgIfUsb4Nhi = 0x40u;

inline constexpr u32 kMaxUsb4NhiControllers = 4u;
inline constexpr u32 kNhiRingDepth = 16u;
inline constexpr u64 kNhiMinBar0SizeBytes = 0x40000ULL; // 256 KiB MMIO aperture
inline constexpr u16 kNhiMaxPacketBytes = 4095u;
inline constexpr const char* kUsb4NhiDriverName = "usb4-nhi";

// ---------------------------------------------------------------------------
// USB4 NHI MMIO Register Offsets (USB4 Host Interface Spec §12.4)
// ---------------------------------------------------------------------------
namespace nhi_reg
{

inline constexpr u32 kTxRingBaseLo = 0x00000u;
inline constexpr u32 kTxRingBaseHi = 0x00004u;
inline constexpr u32 kTxRingProdCons = 0x00008u; // [15:0]=consumer, [31:16]=producer
inline constexpr u32 kTxRingSize = 0x0000Cu;     // [15:0]=ring depth
inline constexpr u32 kRxRingBaseLo = 0x08000u;
inline constexpr u32 kRxRingBaseHi = 0x08004u;
inline constexpr u32 kRxRingProdCons = 0x08008u; // [15:0]=consumer, [31:16]=producer
inline constexpr u32 kRxRingSize = 0x0800Cu;     // [15:0]=ring depth, [31:16]=buf size
inline constexpr u32 kTxRingControl = 0x19800u;
inline constexpr u32 kRxRingControl = 0x29800u;
inline constexpr u32 kIntStatus = 0x37800u;
inline constexpr u32 kIntMask = 0x38200u;
inline constexpr u32 kHostCapBits = 0x39640u; // [11:0]=max hop/ring count
inline constexpr u32 kFwReady = 0x39644u;     // bit 31 = firmware / ICM ready

inline constexpr u32 kRingCtrlValid = (1u << 31u);
inline constexpr u32 kRingCtrlRawMode = (1u << 30u);
inline constexpr u32 kFwReadyBit = (1u << 31u);

} // namespace nhi_reg

// NHI Ring Descriptor Attribute Bits
inline constexpr u32 kNhiDescLenMask = 0x00000FFFu;
inline constexpr u32 kNhiDescEofPdfShift = 12u;
inline constexpr u32 kNhiDescSofPdfShift = 16u;
inline constexpr u32 kNhiDescDone = (1u << 20u);
inline constexpr u32 kNhiDescReqSts = (1u << 21u);
inline constexpr u32 kNhiDescIrqEn = (1u << 22u);
inline constexpr u32 kNhiDescCrcErr = (1u << 23u);
inline constexpr u32 kNhiDescBufOvf = (1u << 24u);

// ---------------------------------------------------------------------------
// Enums & Data Structures
// ---------------------------------------------------------------------------
enum class Usb4NhiStatus : u8
{
    Ok = 0,
    InvalidArg,
    NotUsb4Nhi,
    InvalidBar,
    DeviceAbsent,
    NotProbed,
    RingFull,
    RingEmpty,
    ControllerFault,
    RegistryFull,
};

enum class Usb4NhiState : u8
{
    Uninitialized = 0,
    Probed,
    RingsReady,
    Healthy,
    Degraded,
    Faulted,
};

/// Abstract NHI MMIO register ops (zero direct hardware MMIO in core logic).
struct Usb4NhiRegOps
{
    void* ctx;
    u32 (*read32)(void* ctx, u32 offset);
    void (*write32)(void* ctx, u32 offset, u32 value);
};

/// USB4 NHI 16-byte Basic Ring Descriptor (TX / RX control rings).
struct NhiRingDesc
{
    u64 phys_addr;
    u32 attributes;
    u32 offset_time;
};
static_assert(sizeof(NhiRingDesc) == 16u, "NhiRingDesc must be 16 bytes");

/// USB4 Native Host Interface Controller & Ring/Doorbell Health State Machine.
struct Usb4NhiController
{
    pci::Device pci_dev;
    u64 bar0_phys;
    u64 bar0_size;
    bool bar0_is_64bit;
    const Usb4NhiRegOps* reg_ops;

    Usb4NhiState state;
    u32 host_cap_bits;
    u16 max_hop_rings;
    bool fw_ready;
    bool online;

    u16 tx_prod;
    u16 tx_cons;
    u16 tx_in_flight;
    u16 rx_prod;
    u16 rx_cons;
    u16 rx_posted;

    u32 tx_doorbell_count;
    u32 rx_doorbell_count;
    u32 tx_completions;
    u32 rx_completions;
    u32 fault_count;

    NhiRingDesc tx_ring[kNhiRingDepth];
    NhiRingDesc rx_ring[kNhiRingDepth];
};

/// PCI enumeration result for discovered USB4 NHI endpoints.
struct Usb4NhiScanResult
{
    u32 scanned_pci_devices;
    u32 matched_nhi_devices;
    u32 recorded_nhi_devices;
    pci::DeviceAddress addrs[kMaxUsb4NhiControllers];
    u16 vendor_ids[kMaxUsb4NhiControllers];
    u16 device_ids[kMaxUsb4NhiControllers];
};

/// Device Manager telemetry snapshot for the USB4 bus subsystem.
struct Usb4BusTelemetry
{
    u32 nhi_count;
    u32 healthy_nhi_count;
    u32 router_count;
    u32 active_tunnels;
    u32 total_down_mbps;
    u32 total_up_mbps;
    const char* driver_name;
};

// ---------------------------------------------------------------------------
// PCIe Class Matcher, Probe, Ring/Doorbell & Telemetry APIs
// ---------------------------------------------------------------------------

/// True iff `(class_code, subclass, prog_if)` matches PCIe USB4 Host Interface
/// (`0x0C / 0x03 / 0x40`). Rejects xHCI (`0x30`), EHCI (`0x20`), etc.
constexpr bool IsUsb4NhiPciDevice(u8 class_code, u8 subclass, u8 prog_if)
{
    return class_code == kPciClassSerialBus && subclass == kPciSubclassUsb && prog_if == kPciProgIfUsb4Nhi;
}

/// True iff `dev` is a valid type-0 PCIe endpoint with the USB4 NHI class triple.
constexpr bool IsUsb4NhiPciDevice(const pci::Device& dev)
{
    const bool valid_vendor = (dev.vendor_id != 0u && dev.vendor_id != 0xFFFFu);
    const bool is_endpoint = ((dev.header_type & 0x7Fu) == 0u);
    const u8 pif = (dev.programming_interface != 0u) ? dev.programming_interface : dev.prog_if;
    return valid_vendor && is_endpoint && IsUsb4NhiPciDevice(dev.class_code, dev.subclass, pif);
}

/// Reset a `Usb4NhiController` to a clean uninitialized state.
void ResetUsb4NhiController(Usb4NhiController* ctrl);

/// Probe a USB4 NHI controller from a PCIe device record and pre-decoded BAR0.
/// If `reg_ops != nullptr`, validates MMIO reachability (fail-closed on
/// `0xFFFFFFFF`), reads `kHostCapBits` and `kFwReady`, and marks `online = true`.
Usb4NhiStatus ProbeUsb4NhiFromBar(const pci::Device& dev, const pci::Bar& bar0, const Usb4NhiRegOps* reg_ops,
                                  Usb4NhiController* out);

/// Probe a USB4 NHI controller from a PCIe device record and raw BAR0 probe
/// dwords (`bar0_lo`, `bar0_hi`, `bar0_probe_lo`, `bar0_probe_hi`), decoding
/// BAR0 via `pci::detail::DecodeBarProbe`.
Usb4NhiStatus ProbeUsb4NhiFromPciDevice(const pci::Device& dev, u32 bar0_lo, u32 bar0_hi, u32 bar0_probe_lo,
                                        u32 bar0_probe_hi, const Usb4NhiRegOps* reg_ops, Usb4NhiController* out);

/// Program TX/RX ring base addresses, depth (`kNhiRingDepth`), and enable
/// `kRingCtrlValid | kRingCtrlRawMode` with fail-closed `0xFFFFFFFF` readback.
Usb4NhiStatus InitUsb4NhiRings(Usb4NhiController* ctrl, u64 tx_ring_phys, u64 rx_ring_phys);

/// Enqueue one TX control descriptor into `ctrl->tx_ring` and ring the TX
/// doorbell (`kTxRingProdCons`) with fail-closed `0xFFFFFFFF` verification.
Usb4NhiStatus SubmitTxDescriptor(Usb4NhiController* ctrl, u64 payload_phys, u16 length, u8 sof_pdf, u8 eof_pdf);

/// Post one RX receive buffer descriptor into `ctrl->rx_ring` and ring the RX
/// doorbell (`kRxRingProdCons`) with fail-closed `0xFFFFFFFF` verification.
Usb4NhiStatus PostRxDescriptor(Usb4NhiController* ctrl, u64 buf_phys, u16 buf_len);

/// Poll NHI doorbell consumer pointers, ring-control validity, and ISR status.
/// Reconciles completions, rejects out-of-range consumer pointers or dropped
/// valid bits, and fails closed on any `0xFFFFFFFF` MMIO decode.
Usb4NhiStatus PollNhiDoorbellHealth(Usb4NhiController* ctrl);

/// Scan an explicit array of PCI devices for USB4 NHI endpoints.
/// Returns the total number of matched USB4 NHI devices.
u32 ScanPciForUsb4Nhi(const pci::Device* devices, u32 device_count, Usb4NhiScanResult* out);

#if !defined(DUETOS_HOST_TEST)
/// Kernel PCI bus scanner walking `pci::PciDeviceCount()` / `pci::PciDevice()`.
/// Returns the total number of matched USB4 NHI devices on the system PCI bus.
u32 ScanKernelPciForUsb4Nhi(Usb4NhiScanResult* out);
#endif

/// Collect a Device Manager telemetry snapshot across `controllers[0..controller_count-1]`
/// and an optional `Usb4ConnMgr` topology/tunnel manager.
void CollectUsb4BusTelemetry(const Usb4NhiController* controllers, u32 controller_count, const Usb4ConnMgr* conn_mgr,
                             Usb4BusTelemetry* out);

/// Format `tel` as a compact single-line Device Manager UI string into `out_buf`
/// (always NUL-terminated when `buf_cap > 0`). Returns characters written
/// excluding the trailing NUL. Zero heap, zero snprintf, zero float.
u32 FormatUsb4BusTelemetry(const Usb4BusTelemetry& tel, char* out_buf, u32 buf_cap);

// ---------------------------------------------------------------------------
// Synthetic NHI Register Backend (Host Tests & Boot Self-Test; Zero Heap)
// ---------------------------------------------------------------------------
struct Usb4NhiSyntheticHw
{
    u32 host_cap_bits;
    u32 fw_ready_reg;
    u32 tx_ring_base_lo;
    u32 tx_ring_base_hi;
    u32 tx_ring_size;
    u32 tx_ring_ctrl;
    u32 rx_ring_base_lo;
    u32 rx_ring_base_hi;
    u32 rx_ring_size;
    u32 rx_ring_ctrl;
    u32 int_status;
    u32 int_mask;

    u16 tx_prod;
    u16 tx_cons;
    u16 rx_prod;
    u16 rx_cons;

    bool auto_complete_tx;
    bool auto_complete_rx;
    bool device_absent;
    bool corrupt_tx_cons;
    bool drop_ring_valid;
};

/// Initialize a healthy synthetic USB4 NHI MMIO device.
void Usb4NhiSyntheticHwInit(Usb4NhiSyntheticHw* hw, u16 max_hop_rings = 16u, bool auto_complete = true);

/// Build `Usb4NhiRegOps` targeting `hw`.
Usb4NhiRegOps Usb4NhiMakeSyntheticRegOps(Usb4NhiSyntheticHw* hw);

} // namespace duetos::drivers::usb::usb4

namespace duetos::drivers
{

/// Wave 21 Track 11 boot self-test exercising SDHCI block-device I/O + USB4 PCIe NHI & telemetry.
void SdhciUsb4BusSelfTest();

} // namespace duetos::drivers
