#include "drivers/net/rtl8125.h"

#include "debug/probes.h"
#include "diag/fma/ereport.h"
#include "drivers/net/nic_absent.h"
#include "drivers/net/rtl8125_contract.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/pci/pci.h"
#include "drivers/net/net.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "security/driver_domain.h"
#include "sync/spinlock.h"

namespace duetos::drivers::net
{
namespace
{
using namespace rtl8125::contract;

constexpr u8 kCmdReset = 0x10;
constexpr u8 kCmdRxEnable = 0x08;
constexpr u8 kCmdTxEnable = 0x04;

bool SameAddress(const pci::DeviceAddress& left, const pci::DeviceAddress& right)
{
    return left.bus == right.bus && left.device == right.device && left.function == right.function;
}

struct Descriptor
{
    u32 options1;
    u32 options2;
    u64 address;
};
static_assert(sizeof(Descriptor) == 16);

struct Context
{
    DriverOperationGate operations{};
    DriverWorkerLease worker{};
    sync::SpinLock tx_lock{};
    pci::DeviceAddress address{};
    volatile u8* mmio = nullptr;
    bool mmio_access_ready = false;
    // DP-20 DMA identity, attached by AllocateDmaStorage while BME is off;
    // the four buffers below are mapped in its domain. Non-owning registry
    // slot, released by ReleaseDmaStorage after the buffers are unmapped.
    mm::DmaDevice* dma_device = nullptr;
    mm::DmaBuffer rx_ring_dma{};
    mm::DmaBuffer tx_ring_dma{};
    mm::DmaBuffer rx_buf_dma{};
    mm::DmaBuffer tx_buf_dma{};
    Descriptor* rx_ring = nullptr;
    Descriptor* tx_ring = nullptr;
    u8* rx_buffers = nullptr;
    u8* tx_buffers = nullptr;
    ::duetos::net::NetInterfaceBinding binding{};
    u32 iface = 0;
    u32 rx_cursor = 0;
    u32 tx_cursor = 0;
    u32 tx_clean = 0;
    u32 tx_in_flight = 0;
    u16 device_id = 0;
    u16 xid = 0;
    u8 mmio_bar = kInvalidBar;
    u8 legacy_irq_line = 0xFF;
    u8 legacy_irq_pin = 0;
    ChipRevision chip_rev = ChipRevision::Unknown;
    InterruptMode irq_mode = InterruptMode::PollFallback;
    LinkState link_state{};
    // Cached MSI-X allocation survives NetShutdown/NetInit restart so monotonic
    // kernel IRQ vectors and MSI-X table MMIO mappings are reused rather than leaked.
    bool msix_cached = false;
    pci::DeviceAddress msix_address{};
    u8 msix_vector = 0;
    pci::MsixRoute msix_route{};
    u64 irq_count = 0;
    bool irq_gone_seen = false;
    bool bound = false;
    bool dma_armed = false;
    bool pci_command_saved = false;
    u16 pci_command_original = 0;
    bool online = false;
    bool quarantined = false;
    bool gone = false;
    bool worker_started = false;
};

Context g_context{};

u8 Read8(const Context& c, u32 offset)
{
    return *reinterpret_cast<volatile u8*>(c.mmio + offset);
}
u16 Read16(const Context& c, u32 offset)
{
    return *reinterpret_cast<volatile u16*>(c.mmio + offset);
}
u32 Read32(const Context& c, u32 offset)
{
    return *reinterpret_cast<volatile u32*>(c.mmio + offset);
}
void Write8(const Context& c, u32 offset, u8 value)
{
    *reinterpret_cast<volatile u8*>(c.mmio + offset) = value;
}
void Write16(const Context& c, u32 offset, u16 value)
{
    *reinterpret_cast<volatile u16*>(c.mmio + offset) = value;
}
void Write32(const Context& c, u32 offset, u32 value)
{
    *reinterpret_cast<volatile u32*>(c.mmio + offset) = value;
}

bool LiveIdentityMatches(const pci::DeviceAddress& address, const NicInfo& nic)
{
    const u32 id = pci::PciConfigRead32(address, 0x00);
    const u32 class_revision = pci::PciConfigRead32(address, 0x08);
    const u32 subsystem = pci::PciConfigRead32(address, 0x2C);
    return LiveIdentityMatchesProbed(id, class_revision, subsystem, nic.vendor_id, nic.device_id, nic.revision_id,
                                     nic.subsystem_vendor_id, nic.subsystem_device_id, nic.subsystem_known);
}

// Unmap + free every DMA buffer, then destroy the domain (the device is
// blocked fail-closed afterwards). A buffer whose unmap fails is leaked by
// FreeDmaCoherent rather than returned to the allocator.
void ReleaseDmaStorage(Context& c)
{
    mm::FreeDmaCoherent(c.rx_buf_dma);
    mm::FreeDmaCoherent(c.tx_buf_dma);
    mm::FreeDmaCoherent(c.rx_ring_dma);
    mm::FreeDmaCoherent(c.tx_ring_dma);
    if (c.dma_device != nullptr)
    {
        mm::DmaDeviceDetach(c.dma_device);
        c.dma_device = nullptr;
    }
    c.rx_ring_dma = {};
    c.tx_ring_dma = {};
    c.rx_buf_dma = {};
    c.tx_buf_dma = {};
    c.rx_ring = nullptr;
    c.tx_ring = nullptr;
    c.rx_buffers = nullptr;
    c.tx_buffers = nullptr;
}

// Claims the function's DMA identity (BME is off: RunPciPreflight returned
// ReadyForMmio, and BME is set only after the datapath is staged) and
// allocates the rings and packet buffers mapped in it, then points every RX
// descriptor at its buffer. A failed attach refuses the bind. On any failure
// the caller's rollback (AbortPreactivation -> FreeDma) unmaps what was mapped
// and detaches.
bool AllocateDmaStorage(Context& c)
{
    auto dma_device = mm::DmaDeviceAttach(0, c.address.bus, c.address.device, c.address.function, "rtl8125");
    if (!dma_device)
    {
        KLOG_WARN_V("drivers/net/rtl8125", "DMA domain attach failed; controller not bound",
                    static_cast<u64>(dma_device.error()));
        return false;
    }
    c.dma_device = dma_device.value();

    auto rx_ring = mm::AllocDmaCoherent(*c.dma_device, kRingSlots * sizeof(Descriptor), mm::Zone::Dma32);
    if (!rx_ring)
        return false;
    c.rx_ring_dma = rx_ring.value();
    auto tx_ring = mm::AllocDmaCoherent(*c.dma_device, kRingSlots * sizeof(Descriptor), mm::Zone::Dma32);
    if (!tx_ring)
        return false;
    c.tx_ring_dma = tx_ring.value();
    auto rx_buf = mm::AllocDmaCoherent(*c.dma_device, u64(kRingSlots) * kBufferStrideBytes, mm::Zone::Dma32);
    if (!rx_buf)
        return false;
    c.rx_buf_dma = rx_buf.value();
    auto tx_buf = mm::AllocDmaCoherent(*c.dma_device, u64(kRingSlots) * kBufferStrideBytes, mm::Zone::Dma32);
    if (!tx_buf)
        return false;
    c.tx_buf_dma = tx_buf.value();
    c.rx_ring = static_cast<Descriptor*>(c.rx_ring_dma.virt);
    c.tx_ring = static_cast<Descriptor*>(c.tx_ring_dma.virt);
    c.rx_buffers = static_cast<u8*>(c.rx_buf_dma.virt);
    c.tx_buffers = static_cast<u8*>(c.tx_buf_dma.virt);
    if (!RingBaseValid(c.rx_ring_dma.phys, kRingSlots * sizeof(Descriptor)) ||
        !RingBaseValid(c.tx_ring_dma.phys, kRingSlots * sizeof(Descriptor)) ||
        !DescriptorAddressValid(c.rx_buf_dma.phys, u64(kRingSlots) * kBufferStrideBytes) ||
        !DescriptorAddressValid(c.tx_buf_dma.phys, u64(kRingSlots) * kBufferStrideBytes))
        return false;
    for (u32 i = 0; i < kRingSlots; ++i)
    {
        c.rx_ring[i].address = c.rx_buf_dma.phys + u64(i) * kBufferStrideBytes;
        c.rx_ring[i].options2 = 0; // Checksum offload & VLAN tagging disabled.
        if (!DescriptorAddressValid(c.rx_ring[i].address, kBufferBytes))
            return false;
        c.rx_ring[i].options1 = EncodeRx(c.rx_ring[i].address, kBufferBytes, i == kRingSlots - 1);
        c.tx_ring[i] = {};
    }
    mm::DmaSyncForDevice(c.rx_ring_dma, 0, c.rx_ring_dma.bytes);
    mm::DmaSyncForDevice(c.tx_ring_dma, 0, c.tx_ring_dma.bytes);
    return true;
}

void FreeDma(Context& c)
{
    ReleaseDmaStorage(c);
    c.mmio = nullptr;
    c.mmio_access_ready = false;
    c.bound = false;
    c.dma_armed = false;
    c.pci_command_saved = false;
    c.pci_command_original = 0;
    c.worker_started = false;
    __atomic_store_n(&c.online, false, __ATOMIC_RELEASE);
    c.address = {};
    c.binding = {};
    c.iface = 0;
    c.rx_cursor = 0;
    c.tx_cursor = 0;
    c.tx_clean = 0;
    c.tx_in_flight = 0;
    c.device_id = 0;
    c.xid = 0;
    c.mmio_bar = kInvalidBar;
    c.legacy_irq_line = 0xFF;
    c.legacy_irq_pin = 0;
    c.chip_rev = ChipRevision::Unknown;
    c.irq_mode = InterruptMode::PollFallback;
    c.link_state = {};
    __atomic_store_n(&c.irq_gone_seen, false, __ATOMIC_RELEASE);
    c.quarantined = false;
    __atomic_store_n(&c.gone, false, __ATOMIC_RELEASE);
}

bool Rtl8125IsGone(const Context& c)
{
    return __atomic_load_n(&c.gone, __ATOMIC_ACQUIRE);
}

// Hard-IRQ handler for MSI-X vector 0. Lock-free and log-free: W1C-acks
// ISR0_8125 and defers surprise-removal reporting to task context.
void Rtl8125IrqHandler()
{
    if (g_context.mmio == nullptr || !g_context.mmio_access_ready ||
        !__atomic_load_n(&g_context.online, __ATOMIC_ACQUIRE) || Rtl8125IsGone(g_context))
        return;
    const u32 isr = Read32(g_context, kRegIsr0_8125);
    if (MmioWordGone(isr))
    {
        __atomic_store_n(&g_context.irq_gone_seen, true, __ATOMIC_RELEASE);
        return;
    }
    if (isr != 0)
    {
        Write32(g_context, kRegIsr0_8125, isr);
        __atomic_fetch_add(&g_context.irq_count, u64{1}, __ATOMIC_RELAXED);
    }
}

void DisableInterruptsLockedOrIdle(Context& c)
{
    if (c.mmio != nullptr && c.mmio_access_ready && !Rtl8125IsGone(c))
    {
        Write32(c, kRegImr0_8125, 0u);
        Write32(c, kRegIsr0_8125, 0xFFFFFFFFu);
    }
    if (c.irq_mode == InterruptMode::Msix && c.msix_cached && c.msix_route.table_base != nullptr)
    {
        pci::PciMsixMaskEntry(c.msix_route.table_base, c.msix_route.table_size, c.msix_route.entry_index);
        pci::PciMsixFunctionMask(c.address);
    }
}

void ConfigureInterrupts(Context& c)
{
    Write32(c, kRegImr0_8125, 0u);
    Write32(c, kRegIsr0_8125, 0xFFFFFFFFu);

    if (c.msix_cached && SameAddress(c.msix_address, c.address) && c.msix_route.table_base != nullptr)
    {
        pci::PciMsixUnmaskEntry(c.msix_route.table_base, c.msix_route.table_size, c.msix_route.entry_index);
        pci::PciMsixFunctionUnmask(c.address);
        pci::PciMsixEnable(c.address);
        c.irq_mode = InterruptMode::Msix;
        return;
    }

    pci::MsixRoute route{};
    auto bind_result = pci::PciMsixBindSimple(c.address, 0, Rtl8125IrqHandler, &route);
    if (bind_result)
    {
        c.msix_cached = true;
        c.msix_address = c.address;
        c.msix_vector = bind_result.value();
        c.msix_route = route;
        c.irq_mode = InterruptMode::Msix;
        return;
    }

    // Record PCI legacy INTx metadata for diagnostics while keeping IMR0_8125
    // masked in poll fallback mode so unrouted INTx lines never storm.
    c.legacy_irq_line = pci::PciConfigRead8(c.address, 0x3C);
    c.legacy_irq_pin = pci::PciConfigRead8(c.address, 0x3D);
    c.irq_mode = InterruptMode::PollFallback;
}

void Rtl8125MarkGone(Context& c, u32 reg_word, const char* where)
{
    if (__atomic_exchange_n(&c.gone, true, __ATOMIC_ACQ_REL))
        return;
    __atomic_store_n(&c.online, false, __ATOMIC_RELEASE);
    (void)DriverOperationGateClose(&c.operations);
    NetRegistryMarkOffline(c.iface);
    KLOG_WARN_2V("drivers/net/rtl8125", "controller vanished — marking offline (surprise-removal)", "iface", c.iface,
                 "reg", reg_word);
    KLOG_DEBUG_S("drivers/net/rtl8125", "device-gone detected at", "where", where);
    KBP_PROBE_V(::duetos::debug::ProbeId::kProbeFail, c.iface);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::DriverFault,
                                     ::duetos::diag::fma::EreportSeverity::Critical, c.iface, reg_word, 0,
                                     "drv.rtl8125");
}

bool RestorePciCommandSafe(const pci::DeviceAddress& address, u16 original)
{
    // An empty slot reads as ones, bus-master bit included.
    return RunPciSafeRestore(
               original, [&](u16 command) { pci::PciConfigWrite32(address, 0x04, command); },
               [&]() { return pci::PciConfigRead16(address, 0x04); }) ||
           PciFunctionAbsent(address);
}

bool AbortPreactivation(Context& c)
{
    if (c.pci_command_saved && !RestorePciCommandSafe(c.address, c.pci_command_original))
    {
        c.quarantined = true;
        return false;
    }
    FreeDma(c);
    return true;
}

void ReclaimTxLocked(Context& c)
{
    while (c.tx_in_flight != 0)
    {
        mm::DmaSyncForCpu(c.tx_ring_dma, u64(c.tx_clean) * sizeof(Descriptor), sizeof(Descriptor));
        if ((c.tx_ring[c.tx_clean].options1 & kDescOwn) != 0)
            break;
        c.tx_clean = (c.tx_clean + 1) % kRingSlots;
        --c.tx_in_flight;
    }
}

bool StackTx(void* opaque, u32 iface, const void* frame, u64 len)
{
    auto* c = static_cast<Context*>(opaque);
    const u16 wire_length = PrepareTxLength(len);
    if (c == nullptr || Rtl8125IsGone(*c) || !__atomic_load_n(&c->online, __ATOMIC_ACQUIRE) || iface != c->iface ||
        frame == nullptr || wire_length == 0 || !DriverOperationGateTryAcquire(&c->operations))
        return false;
    bool sent = false;
    {
        const sync::SpinLockGuard guard(c->tx_lock);
        ReclaimTxLocked(*c);
        if (c->tx_in_flight < kRingSlots - 1)
        {
            const u32 slot = c->tx_cursor;
            const u64 buffer_offset = u64(slot) * kBufferStrideBytes;
            const u64 buffer_address = c->tx_buf_dma.phys + buffer_offset;
            const u32 encoded = EncodeTx(buffer_address, wire_length, true, true, slot == kRingSlots - 1);
            if (encoded != 0)
            {
                for (u32 i = 0; i < wire_length; ++i)
                    c->tx_buffers[buffer_offset + i] = 0;
                for (u32 i = 0; i < len; ++i)
                    c->tx_buffers[buffer_offset + i] = static_cast<const u8*>(frame)[i];
                const u64 desc_offset = u64(slot) * sizeof(Descriptor);
                Descriptor& d = c->tx_ring[slot];
                d.address = buffer_address;
                d.options2 = 0;
                d.options1 = encoded;
                mm::DmaSyncForDevice(c->tx_buf_dma, buffer_offset, wire_length);
                mm::DmaSyncForDevice(c->tx_ring_dma, desc_offset, sizeof(Descriptor));
                // Publish OWN strictly after the payload and non-OWN fields are synced.
                d.options1 = encoded | kDescOwn;
                mm::DmaSyncForDevice(c->tx_ring_dma, desc_offset, sizeof(d.options1));
                c->tx_cursor = (slot + 1) % kRingSlots;
                ++c->tx_in_flight;
                Write16(*c, kRegTxPoll8125, kTxDoorbellQueue0);
                sent = true;
            }
        }
    }
    (void)DriverOperationGateRelease(&c->operations);
    return sent;
}

void Poll(void* opaque)
{
    auto* c = static_cast<Context*>(opaque);
    if (c == nullptr)
        return;
    const u64 generation = DriverWorkerLeaseActiveGeneration(&c->worker);
    if (generation == 0)
        return;
    while (DriverWorkerLeaseShouldRun(&c->worker, generation))
    {
        if (__atomic_load_n(&c->irq_gone_seen, __ATOMIC_ACQUIRE))
        {
            Rtl8125MarkGone(*c, kMmioGone, "irq");
            break;
        }
        if (Rtl8125IsGone(*c))
            break;
        u32 processed = 0; // damaged frames included
        if (DriverOperationGateTryAcquire(&c->operations))
        {
            while (processed < kPollBudget)
            {
                const u32 slot = c->rx_cursor;
                const u64 desc_offset = u64(slot) * sizeof(Descriptor);
                Descriptor& d = c->rx_ring[slot];
                mm::DmaSyncForCpu(c->rx_ring_dma, desc_offset, sizeof(Descriptor));
                const u32 options = d.options1;
                const u16 length = static_cast<u16>(options & 0x3FFFu);
                const RxDisposition disposition = ValidateRx(options, length, kBufferBytes);
                if (disposition == RxDisposition::NotReady)
                    break;
                ++processed;
                const u64 offset = u64(slot) * kBufferStrideBytes;
                if (disposition == RxDisposition::Deliver)
                {
                    mm::DmaSyncForCpu(c->rx_buf_dma, offset, length);
                    const u16 payload_length = RxPayloadLength(length);
                    if (payload_length != 0)
                        ::duetos::net::NetStackInjectRx(c->binding, c->rx_buffers + offset, payload_length);
                }
                // Always restore the canonical DMA buffer address so a hostile
                // or buggy NIC cannot redirect subsequent RX writes.
                const u64 expected_addr = c->rx_buf_dma.phys + offset;
                d.address = expected_addr;
                d.options2 = 0;
                d.options1 = 0;
                mm::DmaSyncForDevice(c->rx_ring_dma, desc_offset, sizeof(Descriptor));
                d.options1 = EncodeRx(expected_addr, kBufferBytes, slot == kRingSlots - 1);
                mm::DmaSyncForDevice(c->rx_ring_dma, desc_offset, sizeof(d.options1));
                c->rx_cursor = (slot + 1) % kRingSlots;
            }
            {
                const sync::SpinLockGuard guard(c->tx_lock);
                ReclaimTxLocked(*c);
            }
            (void)DriverOperationGateRelease(&c->operations);
        }
        // A full budget means more frames may be waiting: go on at once, but
        // let others run first so that a flood cannot hold this CPU.
        if (processed == kPollBudget)
            sched::SchedYield();
        else
            sched::SchedSleepTicks(1);
    }
    (void)DriverWorkerLeaseFinish(&c->worker, generation, [] { sched::SchedSleepTicks(kNicGoneSleepTicks); });
}

} // namespace

bool Rtl8125BringUp(NicInfo& nic, u32 iface_index)
{
    if (!rtl8125::contract::IsSupportedHardware(nic.vendor_id, nic.device_id, nic.subsystem_vendor_id,
                                                nic.subsystem_device_id, nic.revision_id) ||
        nic.mmio_virt == nullptr || nic.mmio_size < kMinimumMmioBytes)
        return false;
    if (g_context.online || g_context.quarantined || g_context.pci_command_saved || g_context.mmio_access_ready ||
        g_context.mmio != nullptr)
        return false;

    pci::DeviceAddress candidate{};
    candidate.bus = nic.bus;
    candidate.device = nic.device;
    candidate.function = nic.function;
    if (!LiveIdentityMatches(candidate, nic))
        return false;

    const u16 original_command = pci::PciConfigRead16(candidate, 0x04);
    const auto preflight_result = RunPciPreflight(
        original_command, [&](u16 command) { pci::PciConfigWrite32(candidate, 0x04, command); },
        [&]() { return pci::PciConfigRead16(candidate, 0x04); });
    if (preflight_result != PciPreflightResult::ReadyForMmio)
    {
        if (preflight_result == PciPreflightResult::QuarantinePciOnly)
        {
            // Retain only the PCI identity needed to retry a safe BME-off
            // restore. MMIO was never published and must not be touched.
            g_context.address = candidate;
            g_context.pci_command_original = original_command;
            g_context.pci_command_saved = true;
            g_context.quarantined = true;
        }
        return false;
    }

    g_context.address = candidate;
    g_context.iface = iface_index;
    g_context.device_id = nic.device_id;
    g_context.mmio_bar = nic.mmio_bar;
    g_context.mmio = static_cast<volatile u8*>(nic.mmio_virt);
    g_context.mmio_access_ready = true;
    g_context.pci_command_original = original_command;
    g_context.pci_command_saved = true;

    if (!AllocateDmaStorage(g_context))
    {
        (void)AbortPreactivation(g_context);
        return false;
    }

    // Mask IMR0_8125 and clear stale ISR0_8125 before chip reset.
    Write32(g_context, kRegImr0_8125, 0u);
    Write32(g_context, kRegIsr0_8125, 0xFFFFFFFFu);

    // The reset is the only chip-wide control write. No PHY, OCP, or firmware
    // writes are attempted; RTL8125 firmware upload remains a documented gap.
    Write8(g_context, kRegChipCmd, kCmdReset);
    for (u32 tries = 0; tries < 10000 && (Read8(g_context, kRegChipCmd) & kCmdReset) != 0; ++tries)
    {
        if (MmioWordGone(Read32(g_context, kRegRxConfig)))
            break;
        sched::SchedSleepTicks(1);
    }
    if ((Read8(g_context, kRegChipCmd) & kCmdReset) != 0)
    {
        (void)AbortPreactivation(g_context);
        return false;
    }

    const u32 tx_config = Read32(g_context, kRegTxConfig);
    if (MmioWordGone(tx_config))
    {
        (void)AbortPreactivation(g_context);
        return false;
    }
    g_context.xid = ExtractTxConfigXid(tx_config);
    g_context.chip_rev = DecodeChipRevisionFromTxConfig(tx_config);
    nic.chip_id = tx_config;

    const u32 mac0 = Read32(g_context, kRegMac0);
    const u16 mac4 = Read16(g_context, kRegMac4);
    for (u32 i = 0; i < 4; ++i)
        nic.mac[i] = static_cast<u8>(mac0 >> (8 * i));
    nic.mac[4] = static_cast<u8>(mac4 & 0xFFu);
    nic.mac[5] = static_cast<u8>((mac4 >> 8) & 0xFFu);
    nic.mac_valid = rtl8125::contract::MacIsUsable(nic.mac);
    if (!nic.mac_valid)
    {
        (void)AbortPreactivation(g_context);
        return false;
    }

    // Explicitly disable hardware RX checksum offload and VLAN detagging in C+ Command.
    const u16 cp_cmd = Read16(g_context, kRegCpCmd);
    Write16(g_context, kRegCpCmd, CpCmdChecksumOffloadDisabled(cp_cmd));

    Write32(g_context, kRegTxDescLow, static_cast<u32>(g_context.tx_ring_dma.phys));
    Write32(g_context, kRegTxDescHigh, static_cast<u32>(g_context.tx_ring_dma.phys >> 32));
    Write32(g_context, kRegRxDescLow, static_cast<u32>(g_context.rx_ring_dma.phys));
    Write32(g_context, kRegRxDescHigh, static_cast<u32>(g_context.rx_ring_dma.phys >> 32));
    Write16(g_context, kRegRxMaxSize, static_cast<u16>(kBufferBytes));

    ConfigureInterrupts(g_context);

    const u64 generation = DriverWorkerLeasePrepare(&g_context.worker);
    ::duetos::net::MacAddress mac{};
    for (u32 i = 0; i < 6; ++i)
        mac.octets[i] = nic.mac[i];
    if (generation == 0 ||
        !::duetos::net::NetStackBindInterfaceOwned(iface_index, mac, ::duetos::net::Ipv4Address{{0, 0, 0, 0}}, StackTx,
                                                   &g_context, &g_context.binding))
    {
        DisableInterruptsLockedOrIdle(g_context);
        // No thread runs for this lease yet, so both sides of the handshake
        // are ours. A release alone is refused and would block every retry.
        if (generation != 0 && !(DriverWorkerLeaseRequestRetire(&g_context.worker, generation) &&
                                 DriverWorkerLeaseAcknowledge(&g_context.worker, generation) &&
                                 DriverWorkerLeaseRelease(&g_context.worker, generation)))
            KLOG_ERROR("drivers/net/rtl8125", "worker lease not released after a failed bind");
        (void)AbortPreactivation(g_context);
        return false;
    }
    g_context.bound = true;
    if (sched::SchedCreate(Poll, &g_context, "rtl8125-rx-poll") == nullptr)
    {
        g_context.quarantined = true;
        (void)Rtl8125QuiesceAll();
        return false;
    }
    g_context.worker_started = true;
    const u16 command = pci::PciConfigRead16(g_context.address, 0x04);
    pci::PciConfigWrite32(g_context.address, 0x04,
                          static_cast<u32>(command | kPciCommandMemorySpace | kPciCommandBusMaster));
    if ((pci::PciConfigRead16(g_context.address, 0x04) & (kPciCommandMemorySpace | kPciCommandBusMaster)) !=
        (kPciCommandMemorySpace | kPciCommandBusMaster))
    {
        g_context.quarantined = true;
        (void)Rtl8125QuiesceAll();
        return false;
    }
    g_context.dma_armed = true;
    // Linux programs these after it enables both directions (rtl_hw_start).
    // The multicast hash goes in before RxConfig starts to accept frames.
    Write8(g_context, kRegChipCmd, kCmdRxEnable | kCmdTxEnable);
    Write32(g_context, kRegTxConfig, kTxConfigValue);
    Write32(g_context, kRegMar4, kMulticastHashAcceptAll);
    Write32(g_context, kRegMar0, kMulticastHashAcceptAll);
    Write32(g_context, kRegRxConfig, RxConfigFor(g_context.chip_rev));
    if (!DriverOperationGateOpen(&g_context.operations))
    {
        g_context.quarantined = true;
        (void)Rtl8125QuiesceAll();
        return false;
    }
    __atomic_store_n(&g_context.online, true, __ATOMIC_RELEASE);
    if (g_context.irq_mode == InterruptMode::Msix)
        Write32(g_context, kRegImr0_8125, kIntrMaskDefault);
    nic.driver_online = true;
    // Decode 16-bit PHYstatus (0x6C): LinkStatus + FullDup + 10/100/1000/2500/5000M.
    g_context.link_state = DecodePhyStatus(Read16(g_context, kRegPhyStatus));
    nic.link_up = g_context.link_state.link_up;
    nic.wireless_fw_state = NicInfo::WirelessFwState::NotApplicable;
    KLOG_INFO_S("drivers/net/rtl8125", "controller online", "chip", ChipRevisionName(g_context.chip_rev));
    KLOG_INFO_2V("drivers/net/rtl8125", "hardware identity and link", "xid", g_context.xid, "speed_mbps",
                 g_context.link_state.speed_mbps);
    KLOG_INFO_2V("drivers/net/rtl8125", "aperture and interrupt mode", "bar", g_context.mmio_bar, "msix",
                 g_context.irq_mode == InterruptMode::Msix ? 1u : 0u);
    ::duetos::net::DhcpStart(iface_index); // without a cable too: it keeps asking
    return true;
}

bool Rtl8125QuiesceAll()
{
    const bool was_online = __atomic_load_n(&g_context.online, __ATOMIC_ACQUIRE);
    if (!was_online && !g_context.bound && !g_context.quarantined && !g_context.pci_command_saved &&
        !g_context.dma_armed && !g_context.mmio_access_ready)
        return true;
    __atomic_store_n(&g_context.online, false, __ATOMIC_RELEASE);
    (void)DriverOperationGateClose(&g_context.operations);
    if (DriverOperationGateIsOpen(&g_context.operations))
    {
        g_context.quarantined = true;
        return false;
    }
    const u64 generation = DriverWorkerLeaseActiveGeneration(&g_context.worker);
    if (generation != 0)
    {
        if (!DriverWorkerLeaseRequestRetire(&g_context.worker, generation))
        {
            g_context.quarantined = true;
            return false;
        }
        if (!g_context.worker_started && !DriverWorkerLeaseAcknowledge(&g_context.worker, generation))
        {
            g_context.quarantined = true;
            return false;
        }
    }
    // The gate is closed: a send or health poll that is still inside holds its
    // pin for microseconds. Wait for it and for the worker together.
    bool worker_joined = false;
    bool operations_drained = false;
    for (u32 waited = 0; waited <= 1000; ++waited)
    {
        worker_joined = generation == 0 || DriverWorkerLeaseIsAcknowledged(&g_context.worker, generation);
        operations_drained = DriverOperationGatePinCount(&g_context.operations) == 0;
        if (worker_joined && operations_drained)
            break;
        if (waited != 1000)
            sched::SchedSleepTicks(1);
    }
    if (!worker_joined || !operations_drained)
    {
        KLOG_ERROR_2V("drivers/net/rtl8125", "join timed out; context and DMA retained", "worker-joined",
                      worker_joined ? 1 : 0, "operation-pins", DriverOperationGatePinCount(&g_context.operations));
        g_context.quarantined = true;
        return false;
    }
    if (g_context.bound)
    {
        if (::duetos::net::NetStackUnbindInterface(g_context.binding, 1000) !=
            ::duetos::net::NetInterfaceUnbindResult::Unbound)
        {
            g_context.quarantined = true;
            return false;
        }
        g_context.bound = false;
    }
    bool stopped = !g_context.mmio_access_ready;
    if (g_context.mmio_access_ready && !Rtl8125IsGone(g_context))
    {
        DisableInterruptsLockedOrIdle(g_context);
        Write8(g_context, kRegChipCmd, 0);
        for (u32 waited = 0; waited < 1000; ++waited)
        {
            if (MmioWordGone(Read32(g_context, kRegRxConfig)))
            {
                Rtl8125MarkGone(g_context, kMmioGone, "quiesce");
                break;
            }
            if ((Read8(g_context, kRegChipCmd) & (kCmdRxEnable | kCmdTxEnable)) == 0)
            {
                stopped = true;
                break;
            }
            sched::SchedSleepTicks(1);
        }
    }
    else
    {
        DisableInterruptsLockedOrIdle(g_context);
    }
    // Registers that read as ones prove nothing by themselves; an empty slot
    // proves both that the card stopped and that it cannot do DMA.
    const bool absent = !stopped && PciFunctionAbsent(g_context.address);
    stopped = stopped || absent;
    if (!stopped)
    {
        g_context.quarantined = true;
        return false;
    }
    bool bus_master_off = true;
    if (g_context.pci_command_saved && !RestorePciCommandSafe(g_context.address, g_context.pci_command_original))
    {
        g_context.quarantined = true;
        return false;
    }
    if (g_context.pci_command_saved)
        bus_master_off = absent || (pci::PciConfigRead16(g_context.address, 0x04) & kPciCommandBusMaster) == 0;
    if (!TeardownProof(!DriverOperationGateIsOpen(&g_context.operations), worker_joined, !g_context.bound, stopped,
                       bus_master_off))
    {
        g_context.quarantined = true;
        return false;
    }
    if (generation != 0)
    {
        if (!DriverWorkerLeaseRelease(&g_context.worker, generation))
        {
            g_context.quarantined = true;
            return false;
        }
    }
    FreeDma(g_context);
    return true;
}

void Rtl8125HealthPoll()
{
    if (__atomic_load_n(&g_context.irq_gone_seen, __ATOMIC_ACQUIRE))
    {
        Rtl8125MarkGone(g_context, kMmioGone, "irq-poll");
        return;
    }
    if (Rtl8125IsGone(g_context) || !DriverOperationGateTryAcquire(&g_context.operations))
        return;
    if (__atomic_load_n(&g_context.online, __ATOMIC_ACQUIRE) && g_context.mmio_access_ready)
    {
        const u32 rx_cfg = Read32(g_context, kRegRxConfig);
        if (MmioWordGone(rx_cfg))
        {
            Rtl8125MarkGone(g_context, rx_cfg, "poll");
        }
        else
        {
            const u16 phy = Read16(g_context, kRegPhyStatus);
            if (PhyStatus16Gone(phy))
            {
                Rtl8125MarkGone(g_context, kMmioGone, "phy-poll");
            }
            else
            {
                g_context.link_state = DecodePhyStatus(phy);
                NetRegistrySetLinkState(g_context.iface, g_context.link_state.link_up);
            }
        }
    }
    (void)DriverOperationGateRelease(&g_context.operations);
}

bool Rtl8125StatusSnapshot(Rtl8125Status* out)
{
    if (out == nullptr || !__atomic_load_n(&g_context.online, __ATOMIC_ACQUIRE))
        return false;
    out->online = true;
    out->link_up = g_context.link_state.link_up;
    out->full_duplex = g_context.link_state.full_duplex;
    out->mmio_bar = g_context.mmio_bar;
    out->device_id = g_context.device_id;
    out->xid = g_context.xid;
    out->speed_mbps = g_context.link_state.speed_mbps;
    out->irq_count = __atomic_load_n(&g_context.irq_count, __ATOMIC_RELAXED);
    out->chip_revision = g_context.chip_rev;
    out->irq_mode = g_context.irq_mode;
    return true;
}

} // namespace duetos::drivers::net
