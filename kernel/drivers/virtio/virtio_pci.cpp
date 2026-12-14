#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/paging.h"
#include "time/timekeeper.h"

namespace duetos::drivers::virtio
{

namespace
{

// PCI capability IDs + virtio cfg-types (virtio 1.0 §4.1.4).
constexpr u8 kPciCapVirtio = 0x09;
constexpr u8 kCfgCommon = 1;
constexpr u8 kCfgNotify = 2;
constexpr u8 kCfgIsr = 3;
constexpr u8 kCfgDevice = 4;

// Common-config register offsets (virtio 1.0 §4.1.4.3). Only the
// ones v0 actually reads / writes are listed — extend as queue
// setup lands.
constexpr u64 kCcDeviceFeatureSelect = 0x00;
constexpr u64 kCcDeviceFeature = 0x04;
constexpr u64 kCcDriverFeatureSelect = 0x08;
constexpr u64 kCcDriverFeature = 0x0C;
constexpr u64 kCcNumQueues = 0x12;
constexpr u64 kCcDeviceStatus = 0x14;

// PCI command-register bits (offset 0x04). Same values as the
// NVMe driver's EnablePciBusMaster — memory-space decode + bus
// mastering.
constexpr u16 kPciCmdMmio = 1U << 1;
constexpr u16 kPciCmdBusMaster = 1U << 2;

// How long a reset (device_status <- 0) may take to read back 0. The virtio
// spec has the driver wait for device_status to read 0 but sets no bound;
// hardware and vDPA functions can take milliseconds, so a fixed pause count
// is not a time bound. A time::SpinDeadline also ends with no
// clocksource (TSC budget), so this never spins forever.
constexpr u64 kResetAckTimeoutNs = 100'000'000ULL; // 100 ms

struct CachedCapMapping
{
    u64 base_phys;
    u64 bytes;
    void* virt;
};

constexpr u32 kMaxCachedCapMappings = 64;
constinit CachedCapMapping g_cap_cache[kMaxCachedCapMappings] = {};
constinit u32 g_cap_cache_count = 0;

volatile u8* MapCapRegion(pci::DeviceAddress addr, u8 bir, u32 offset, u32 length, u64* out_phys)
{
    const pci::Bar bar = pci::PciReadBar(addr, bir);
    if (bar.is_io || !VirtioCapRangeValid(bar.size, offset, length))
        return nullptr;
    const u64 region_phys = bar.address + offset;
    *out_phys = region_phys;
    // MapMmio's alignment is page-granular; pad on both sides
    // and return the offset pointer. Cache mappings by (base_phys, bytes)
    // so a driver-domain restart reuses existing MMIO arena VAs instead of
    // burning the monotonic bump allocator.
    constexpr u64 kPageMask = 0xFFFu;
    const u64 base_phys = region_phys & ~kPageMask;
    const u64 leading = region_phys - base_phys;
    const u64 bytes = (leading + length + kPageMask) & ~kPageMask;
    for (u32 i = 0; i < g_cap_cache_count; ++i)
    {
        if (g_cap_cache[i].base_phys == base_phys && g_cap_cache[i].bytes >= bytes && g_cap_cache[i].virt != nullptr)
            return static_cast<volatile u8*>(g_cap_cache[i].virt) + leading;
    }
    void* virt = mm::MapMmio(base_phys, bytes);
    if (virt == nullptr)
        return nullptr;
    if (g_cap_cache_count < kMaxCachedCapMappings)
        g_cap_cache[g_cap_cache_count++] = {base_phys, bytes, virt};
    return static_cast<volatile u8*>(virt) + leading;
}

u8 RdStatus(const VirtioPciLayout* L)
{
    return *reinterpret_cast<volatile u8*>(L->common_cfg + kCcDeviceStatus);
}

void WrStatus(VirtioPciLayout* L, u8 v)
{
    *reinterpret_cast<volatile u8*>(L->common_cfg + kCcDeviceStatus) = v;
}

// Driver tag for DMA-domain and fault lines ("virtio-blk", ...). Static strings.
const char* VirtioDmaTag(VirtioClass c)
{
    switch (c)
    {
    case VirtioClass::kNetwork:
        return "virtio-net";
    case VirtioClass::kBlock:
        return "virtio-blk";
    case VirtioClass::kConsole:
        return "virtio-console";
    case VirtioClass::kEntropy:
        return "virtio-rng";
    case VirtioClass::kBalloon:
        return "virtio-balloon";
    case VirtioClass::kScsi:
        return "virtio-scsi";
    case VirtioClass::kGpu:
        return "virtio-gpu";
    case VirtioClass::kInput:
        return "virtio-input";
    case VirtioClass::kSocket:
        return "virtio-vsock";
    case VirtioClass::kInvalid:
    default:
        return "virtio";
    }
}

// Clear BME (verified by readback), reset and mark FAILED (body of
// VirtioPciParkUnclaimed; the header documents the return value).
bool ParkUnclaimedDevice(VirtioPciLayout* L)
{
    // W1C-safe PCI Command write FIRST: clear Bus Master Enable without
    // echoing upper-word Status W1C bits, stopping any further inbound DMA
    // or MSI-X memory writes before resetting the function or removing an ISR.
    const u16 raw_cmd = pci::PciConfigRead16(L->addr, 0x04);
    if (VirtioMmioGone16(raw_cmd))
        return false;
    const u16 cmd = static_cast<u16>(raw_cmd & ~kPciCmdBusMaster);
    pci::PciConfigWrite32(L->addr, 0x04, static_cast<u32>(cmd));
    // Read the write back: a config write that did not land (a function that
    // stopped answering mid-park, a bridge that dropped it) leaves the device
    // able to DMA, and the caller must then keep its pages.
    const u16 cmd_after = pci::PciConfigRead16(L->addr, 0x04);
    const bool bme_off = !VirtioMmioGone16(cmd_after) && (cmd_after & kPciCmdBusMaster) == 0u;
    if (L->common_cfg == nullptr)
        return false; // no reset register: BME cleared, reset unconfirmed
    if (VirtioStatusGone(RdStatus(L)))
        return false;
    WrStatus(L, 0);
    bool reset_acked = false;
    const auto deadline = duetos::time::SpinDeadlineAfterNs(kResetAckTimeoutNs);
    for (;;)
    {
        const u8 st = RdStatus(L);
        if (st == 0)
        {
            reset_acked = true;
            break;
        }
        if (VirtioStatusGone(st) || duetos::time::SpinDeadlineExpired(deadline))
            break;
        asm volatile("pause" ::: "memory");
    }
    if (!VirtioStatusGone(RdStatus(L)))
        WrStatus(L, kStatusFailed);
    return reset_acked && bme_off;
}

// Probe-time reset (virtio 1.0 §3.1.1 step 1): write status 0 and poll until
// the device reads back 0, for up to kResetAckTimeoutNs. Stores the last
// status read in L->device_status_after_reset. Returns true only for a
// confirmed reset; false on timeout or when the function reads as gone.
bool ResetDevice(VirtioPciLayout* L)
{
    L->device_status_after_reset = RdStatus(L);
    if (VirtioStatusGone(L->device_status_after_reset))
        return false;
    WrStatus(L, 0);
    const auto deadline = duetos::time::SpinDeadlineAfterNs(kResetAckTimeoutNs);
    for (;;)
    {
        const u8 st = RdStatus(L);
        L->device_status_after_reset = st;
        if (VirtioStatusGone(st))
            return false;
        if (st == 0)
            return true;
        if (duetos::time::SpinDeadlineExpired(deadline))
            return false;
        asm volatile("pause" ::: "memory");
    }
}

// VirtioPciProbe bail-out after DmaDeviceAttach (the device vanished mid-probe):
// the caller skips a non-present layout without parking it, so release the
// registry slot and destroy the domain fail-closed here instead of leaking it.
// Only an identity this probe created: a re-probe (virtio-blk reinit) got the
// slot its driver keeps, with that driver's rings still mapped in it.
VirtioPciLayout ReleaseProbeDma(VirtioPciLayout& L, bool created)
{
    if (L.dma_device != nullptr && created)
        mm::DmaDeviceDetach(L.dma_device);
    L.dma_device = nullptr;
    return L;
}

} // namespace

VirtioClass VirtioClassFromDeviceId(u16 device_id)
{
    if (device_id < kVirtioDeviceIdBase || device_id >= kVirtioDeviceIdBase + 64)
        return VirtioClass::kInvalid;
    const u16 sub = static_cast<u16>(device_id - kVirtioDeviceIdBase);
    switch (sub)
    {
    case 1:
        return VirtioClass::kNetwork;
    case 2:
        return VirtioClass::kBlock;
    case 3:
        return VirtioClass::kConsole;
    case 4:
        return VirtioClass::kEntropy;
    case 5:
        return VirtioClass::kBalloon;
    case 8:
        return VirtioClass::kScsi;
    case 16:
        return VirtioClass::kGpu;
    case 18:
        return VirtioClass::kInput;
    case 19:
        return VirtioClass::kSocket;
    default:
        return VirtioClass::kInvalid;
    }
}

const char* VirtioClassName(VirtioClass c)
{
    switch (c)
    {
    case VirtioClass::kNetwork:
        return "net";
    case VirtioClass::kBlock:
        return "blk";
    case VirtioClass::kConsole:
        return "console";
    case VirtioClass::kEntropy:
        return "rng";
    case VirtioClass::kBalloon:
        return "balloon";
    case VirtioClass::kScsi:
        return "scsi";
    case VirtioClass::kGpu:
        return "gpu";
    case VirtioClass::kInput:
        return "input";
    case VirtioClass::kSocket:
        return "vsock";
    case VirtioClass::kInvalid:
    default:
        return "unknown";
    }
}

VirtioPciLayout VirtioPciProbe(pci::DeviceAddress addr)
{
    VirtioPciLayout L = {};
    L.addr = addr;
    const u32 vendor_device = pci::PciConfigRead32(addr, 0x00);
    if (VirtioPciIdGone(vendor_device) || static_cast<u16>(vendor_device & 0xFFFFu) != kVirtioVendorId)
        return L;
    L.cls = VirtioClassFromDeviceId(static_cast<u16>(vendor_device >> 16));

    // Capabilities-list present? PCI Status reg bit 4.
    const u16 status = pci::PciConfigRead16(addr, 0x06);
    if (VirtioMmioGone16(status) || (status & (1U << 4)) == 0)
        return L;
    u8 cursor = pci::PciConfigRead8(addr, 0x34) & 0xFC;
    for (int hops = 0; hops < 48 && cursor != 0; ++hops)
    {
        const u8 id = pci::PciConfigRead8(addr, cursor);
        const u8 next = pci::PciConfigRead8(addr, static_cast<u8>(cursor + 1)) & 0xFC;
        if (id == kPciCapVirtio)
        {
            const u8 cap_len = pci::PciConfigRead8(addr, static_cast<u8>(cursor + 2));
            const u8 cfg_type = pci::PciConfigRead8(addr, static_cast<u8>(cursor + 3));
            const u8 bir = pci::PciConfigRead8(addr, static_cast<u8>(cursor + 4));
            const u32 offset = pci::PciConfigRead32(addr, static_cast<u8>(cursor + 8));
            const u32 length = pci::PciConfigRead32(addr, static_cast<u8>(cursor + 12));
            u64 phys = 0;
            volatile u8* mapped = MapCapRegion(addr, bir, offset, length, &phys);
            if (mapped != nullptr)
            {
                switch (cfg_type)
                {
                case kCfgCommon:
                    if (length >= 0x38u)
                    {
                        L.common_cfg = mapped;
                        L.common_cfg_phys = phys;
                        L.common_cfg_length = length;
                    }
                    break;
                case kCfgNotify:
                    if (length >= sizeof(u16))
                    {
                        L.notify = mapped;
                        L.notify_phys = phys;
                        L.notify_length = length;
                        if (cap_len >= 20)
                            L.notify_off_multiplier = pci::PciConfigRead32(addr, static_cast<u8>(cursor + 16));
                    }
                    break;
                case kCfgIsr:
                    L.isr = mapped;
                    L.isr_phys = phys;
                    L.isr_length = length;
                    break;
                case kCfgDevice:
                    L.device_cfg = mapped;
                    L.device_cfg_phys = phys;
                    L.device_cfg_length = length;
                    break;
                default:
                    break;
                }
            }
        }
        if (next == cursor)
            break;
        cursor = next;
    }

    if (L.common_cfg == nullptr)
    {
        KLOG_WARN("drivers/virtio", "common_cfg capability not found; device skipped");
        return L;
    }

    // DP-20: claim the function's DMA identity BEFORE bus mastering, so an
    // isolated domain (Strict IOMMU) is in place before the device can
    // issue its first DMA. A failed attach (domain pool exhausted, IOMMU
    // flush failure) means the driver must not bind. virtio-gpu is skipped:
    // its driver (drivers/gpu) is not converted and keeps the legacy
    // identity domain for display-class functions.
    bool dma_created = false;
    if (L.cls != VirtioClass::kGpu)
    {
        auto dma = mm::DmaDeviceAttach(0, addr.bus, addr.device, addr.function, VirtioDmaTag(L.cls), &dma_created);
        if (!dma.has_value())
        {
            KLOG_WARN_V("drivers/virtio", "DMA domain attach failed; device not bound, class", static_cast<u64>(L.cls));
            return L;
        }
        L.dma_device = dma.value();
    }

    // Enable memory-space decode + bus mastering before driving
    // the device. MSI-X messages are inbound memory writes FROM
    // the device — QEMU (and real silicon) will not deliver them
    // while Bus Master Enable is clear, and BAR MMIO needs the
    // decode bit. Same shape as nvme.cpp's EnablePciBusMaster:
    // read the 32-bit command/status word, OR the command bits,
    // write the word back.
    {
        const u32 cmd_status = pci::PciConfigRead32(addr, 0x04);
        if (VirtioMmioGone32(cmd_status))
            return ReleaseProbeDma(L, dma_created);
        u16 cmd = static_cast<u16>(cmd_status & 0xFFFFu);
        cmd |= (kPciCmdMmio | kPciCmdBusMaster);
        // W1C-safe write: leave upper 16-bit Status word zero.
        pci::PciConfigWrite32(addr, 0x04, static_cast<u32>(cmd));
    }

    // Reset → wait for status to clear → ACK + DRIVER. A device that never
    // reads back 0 has not dropped the rings and buffers it held before this
    // probe (firmware, a previous boot stage, a driver that detached without
    // confirming its reset): driving it further would hand it new rings on
    // top of old ones. Stop it (BME off, FAILED) and fail the probe; the
    // non-zero status stays in device_status_after_reset for the caller.
    if (!ResetDevice(&L))
    {
        if (!VirtioStatusGone(L.device_status_after_reset))
        {
            KLOG_WARN_V("drivers/virtio", "device reset not acknowledged; function parked, status",
                        static_cast<u64>(L.device_status_after_reset));
            (void)ParkUnclaimedDevice(&L);
        }
        return ReleaseProbeDma(L, dma_created);
    }
    WrStatus(&L, kStatusAck);
    WrStatus(&L, kStatusAck | kStatusDriver);
    if (VirtioStatusGone(RdStatus(&L)))
        return ReleaseProbeDma(L, dma_created);

    L.num_queues = *reinterpret_cast<volatile u16*>(L.common_cfg + kCcNumQueues);
    if (VirtioMmioGone16(L.num_queues))
        return ReleaseProbeDma(L, dma_created);

    // Snapshot device_features (low + high u32).
    *reinterpret_cast<volatile u32*>(L.common_cfg + kCcDeviceFeatureSelect) = 0;
    L.device_features_lo = *reinterpret_cast<volatile u32*>(L.common_cfg + kCcDeviceFeature);
    *reinterpret_cast<volatile u32*>(L.common_cfg + kCcDeviceFeatureSelect) = 1;
    L.device_features_hi = *reinterpret_cast<volatile u32*>(L.common_cfg + kCcDeviceFeature);
    if (VirtioMmioGone32(L.device_features_lo) && VirtioMmioGone32(L.device_features_hi))
        return ReleaseProbeDma(L, dma_created);

    L.present = true;
    KLOG_INFO_2V("drivers/virtio", "device probed", "device-id", static_cast<u64>(pci::PciConfigRead16(addr, 0x02)),
                 "num-queues", static_cast<u64>(L.num_queues));
    return L;
}

bool VirtioNegotiate(VirtioPciLayout* L, u64 driver_features)
{
    if (L == nullptr || !L->present)
        return false;

    // DP-20: accept VIRTIO_F_ACCESS_PLATFORM whenever it is offered, so the
    // device's DMA goes through the IOMMU (and its per-device domain).
    const u64 offered = (static_cast<u64>(L->device_features_hi) << 32) | L->device_features_lo;
    L->access_platform = (offered & kFeatureAccessPlatform) != 0;
    if (L->access_platform)
        driver_features |= kFeatureAccessPlatform;
    else if (L->dma_device != nullptr && mm::DmaDeviceIsolated(*L->dma_device))
    {
        // Strict isolation is active but this device's DMA bypasses the IOMMU,
        // so its domain would enforce nothing: refuse the bind (the caller
        // parks the function, which clears bus mastering and detaches).
        arch::SerialWrite("[virtio] device class=");
        arch::SerialWrite(VirtioClassName(L->cls));
        arch::SerialWrite(" did not offer ACCESS_PLATFORM: DMA would bypass the IOMMU; bind refused (strict)\n");
        KLOG_WARN_V("drivers/virtio", "no ACCESS_PLATFORM under strict isolation; bind refused, class",
                    static_cast<u64>(L->cls));
        return false;
    }

    // Tell the device which features we accept (must be a subset
    // of what it offered). Includes VIRTIO_F_VERSION_1 — we are a
    // modern driver only.
    const u32 driver_lo = static_cast<u32>(driver_features & 0xFFFFFFFFULL);
    const u32 driver_hi = static_cast<u32>((driver_features >> 32) & 0xFFFFFFFFULL);
    *reinterpret_cast<volatile u32*>(L->common_cfg + kCcDriverFeatureSelect) = 0;
    *reinterpret_cast<volatile u32*>(L->common_cfg + kCcDriverFeature) = driver_lo;
    *reinterpret_cast<volatile u32*>(L->common_cfg + kCcDriverFeatureSelect) = 1;
    *reinterpret_cast<volatile u32*>(L->common_cfg + kCcDriverFeature) = driver_hi;

    // Set FEATURES_OK and read back — device clears the bit if it
    // doesn't accept our subset.
    const u8 cur = RdStatus(L);
    if (VirtioStatusGone(cur))
        return false;
    WrStatus(L, static_cast<u8>(cur | kStatusFeaturesOk));
    const u8 reread = RdStatus(L);
    if (VirtioStatusGone(reread) || (reread & kStatusFeaturesOk) == 0)
    {
        if (!VirtioStatusGone(reread))
            WrStatus(L, kStatusFailed);
        KLOG_WARN("drivers/virtio", "device rejected driver feature subset");
        return false;
    }
    // Negotiation ends at FEATURES_OK. DRIVER_OK is deliberately
    // NOT set here: spec §3.1.1 requires virtqueue configuration
    // (step 7) to complete BEFORE the DRIVER_OK transition (step
    // 8). Each per-device probe owns its queue setup and calls
    // `VirtioMarkDriverOk` once its rings are up.
    return true;
}

bool VirtioPciDeviceGone(const VirtioPciLayout* L)
{
    if (L == nullptr || !L->present)
        return true;
    const u32 vendor_device = pci::PciConfigRead32(L->addr, 0x00);
    if (VirtioPciIdGone(vendor_device) || static_cast<u16>(vendor_device & 0xFFFFu) != kVirtioVendorId)
        return true;
    if (L->common_cfg != nullptr && VirtioStatusGone(RdStatus(L)))
        return true;
    return false;
}

bool VirtioPciParkUnclaimed(VirtioPciLayout* L)
{
    if (L == nullptr)
        return false;
    const bool quiescent = ParkUnclaimedDevice(L);
    // Release the DMA identity whatever the reset outcome: the domain is
    // destroyed fail-closed, so a device that ignored the reset is blocked.
    // Unpublish first (atomic: virtio-blk's I/O path reads the pointer
    // lock-free) so nobody picks up a slot DmaDeviceDetach is releasing.
    mm::DmaDevice* const dma =
        __atomic_exchange_n(&L->dma_device, static_cast<mm::DmaDevice*>(nullptr), __ATOMIC_ACQ_REL);
    if (dma != nullptr)
        mm::DmaDeviceDetach(dma);
    return quiescent;
}

} // namespace duetos::drivers::virtio
