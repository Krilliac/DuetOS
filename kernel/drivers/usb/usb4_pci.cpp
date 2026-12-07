#include "drivers/usb/usb4_pci.h"

#include "arch/x86_64/serial.h"
#include "core/boot_safety_policy.h"
#include "debug/probes.h"
#include "drivers/storage/sdhci_blk.h"

namespace duetos::drivers::usb::usb4
{

namespace
{

bool ValidRegOps(const Usb4NhiRegOps* ops)
{
    return ops != nullptr && ops->read32 != nullptr && ops->write32 != nullptr;
}

u32 SaturatingAddU32(u32 a, u32 b)
{
    return (a > (0xFFFFFFFFu - b)) ? 0xFFFFFFFFu : (a + b);
}

void MarkFaulted(Usb4NhiController* ctrl, bool absent)
{
    if (ctrl == nullptr)
    {
        return;
    }
    if (absent)
    {
        ctrl->online = false;
    }
    ctrl->state = Usb4NhiState::Faulted;
    ++ctrl->fault_count;
}

u32 AppendStr(char* dst, u32 cap, u32 pos, const char* s)
{
    if (dst == nullptr || cap == 0u || s == nullptr)
    {
        return pos;
    }
    while (*s != '\0' && pos + 1u < cap)
    {
        dst[pos] = *s;
        ++pos;
        ++s;
    }
    dst[pos] = '\0';
    return pos;
}

u32 AppendU32(char* dst, u32 cap, u32 pos, u32 val)
{
    if (dst == nullptr || cap == 0u)
    {
        return pos;
    }
    char digits[12] = {};
    u32 count = 0u;
    if (val == 0u)
    {
        digits[0] = '0';
        count = 1u;
    }
    else
    {
        u32 tmp = val;
        while (tmp > 0u && count < 10u)
        {
            digits[count] = static_cast<char>('0' + (tmp % 10u));
            tmp /= 10u;
            ++count;
        }
    }
    while (count > 0u && pos + 1u < cap)
    {
        --count;
        dst[pos] = digits[count];
        ++pos;
    }
    dst[pos] = '\0';
    return pos;
}

// ---------------------------------------------------------------------------
// Synthetic NHI MMIO Backend
// ---------------------------------------------------------------------------
u32 SynthNhiRead32(void* ctx, u32 off)
{
    const auto* hw = static_cast<const Usb4NhiSyntheticHw*>(ctx);
    if (hw == nullptr || hw->device_absent)
    {
        return 0xFFFFFFFFu;
    }
    switch (off)
    {
    case nhi_reg::kTxRingBaseLo:
        return hw->tx_ring_base_lo;
    case nhi_reg::kTxRingBaseHi:
        return hw->tx_ring_base_hi;
    case nhi_reg::kTxRingProdCons:
    {
        const u16 cons = hw->corrupt_tx_cons ? static_cast<u16>(kNhiRingDepth + 3u) : hw->tx_cons;
        return (static_cast<u32>(hw->tx_prod) << 16u) | static_cast<u32>(cons);
    }
    case nhi_reg::kTxRingSize:
        return hw->tx_ring_size;
    case nhi_reg::kRxRingBaseLo:
        return hw->rx_ring_base_lo;
    case nhi_reg::kRxRingBaseHi:
        return hw->rx_ring_base_hi;
    case nhi_reg::kRxRingProdCons:
        return (static_cast<u32>(hw->rx_prod) << 16u) | static_cast<u32>(hw->rx_cons);
    case nhi_reg::kRxRingSize:
        return hw->rx_ring_size;
    case nhi_reg::kTxRingControl:
        return hw->drop_ring_valid ? (hw->tx_ring_ctrl & ~nhi_reg::kRingCtrlValid) : hw->tx_ring_ctrl;
    case nhi_reg::kRxRingControl:
        return hw->drop_ring_valid ? (hw->rx_ring_ctrl & ~nhi_reg::kRingCtrlValid) : hw->rx_ring_ctrl;
    case nhi_reg::kIntStatus:
        return hw->int_status;
    case nhi_reg::kIntMask:
        return hw->int_mask;
    case nhi_reg::kHostCapBits:
        return hw->host_cap_bits;
    case nhi_reg::kFwReady:
        return hw->fw_ready_reg;
    default:
        return 0u;
    }
}

void SynthNhiWrite32(void* ctx, u32 off, u32 val)
{
    auto* hw = static_cast<Usb4NhiSyntheticHw*>(ctx);
    if (hw == nullptr || hw->device_absent)
    {
        return;
    }
    switch (off)
    {
    case nhi_reg::kTxRingBaseLo:
        hw->tx_ring_base_lo = val;
        break;
    case nhi_reg::kTxRingBaseHi:
        hw->tx_ring_base_hi = val;
        break;
    case nhi_reg::kTxRingProdCons:
        hw->tx_prod = static_cast<u16>((val >> 16u) & 0xFFFFu);
        if (hw->auto_complete_tx)
        {
            hw->tx_cons = hw->tx_prod;
            hw->int_status |= 0x1u;
        }
        break;
    case nhi_reg::kTxRingSize:
        hw->tx_ring_size = val;
        break;
    case nhi_reg::kRxRingBaseLo:
        hw->rx_ring_base_lo = val;
        break;
    case nhi_reg::kRxRingBaseHi:
        hw->rx_ring_base_hi = val;
        break;
    case nhi_reg::kRxRingProdCons:
        hw->rx_prod = static_cast<u16>((val >> 16u) & 0xFFFFu);
        if (hw->auto_complete_rx)
        {
            hw->rx_cons = hw->rx_prod;
            hw->int_status |= 0x2u;
        }
        break;
    case nhi_reg::kRxRingSize:
        hw->rx_ring_size = val;
        break;
    case nhi_reg::kTxRingControl:
        hw->tx_ring_ctrl = val;
        break;
    case nhi_reg::kRxRingControl:
        hw->rx_ring_ctrl = val;
        break;
    case nhi_reg::kIntStatus:
        hw->int_status &= ~val;
        break;
    case nhi_reg::kIntMask:
        hw->int_mask = val;
        break;
    default:
        break;
    }
}

} // namespace

void ResetUsb4NhiController(Usb4NhiController* ctrl)
{
    if (ctrl == nullptr)
    {
        return;
    }
    *ctrl = {};
}

Usb4NhiStatus ProbeUsb4NhiFromBar(const pci::Device& dev, const pci::Bar& bar0, const Usb4NhiRegOps* reg_ops,
                                  Usb4NhiController* out)
{
    if (out == nullptr)
    {
        return Usb4NhiStatus::InvalidArg;
    }
    ResetUsb4NhiController(out);

    if (!IsUsb4NhiPciDevice(dev))
    {
        return Usb4NhiStatus::NotUsb4Nhi;
    }
    if (bar0.is_io || bar0.address == 0ULL || bar0.size < kNhiMinBar0SizeBytes)
    {
        return Usb4NhiStatus::InvalidBar;
    }

    out->pci_dev = dev;
    out->bar0_phys = bar0.address;
    out->bar0_size = bar0.size;
    out->bar0_is_64bit = bar0.is_64bit;
    out->reg_ops = reg_ops;

    if (reg_ops == nullptr)
    {
        out->state = Usb4NhiState::Probed;
        out->online = false;
        return Usb4NhiStatus::Ok;
    }
    if (!ValidRegOps(reg_ops))
    {
        ResetUsb4NhiController(out);
        return Usb4NhiStatus::InvalidArg;
    }

    const u32 raw_cap_bits = reg_ops->read32(reg_ops->ctx, nhi_reg::kHostCapBits);
    const u32 fw_reg = reg_ops->read32(reg_ops->ctx, nhi_reg::kFwReady);
    if (raw_cap_bits == 0xFFFFFFFFu || fw_reg == 0xFFFFFFFFu)
    {
        MarkFaulted(out, true);
        return Usb4NhiStatus::DeviceAbsent;
    }

    const u16 hop_rings = static_cast<u16>(raw_cap_bits & 0x0FFFu);
    out->host_cap_bits = raw_cap_bits;
    out->max_hop_rings = (hop_rings == 0u) ? 1u : hop_rings;
    out->fw_ready = (fw_reg & nhi_reg::kFwReadyBit) != 0u;
    out->online = true;
    out->state = Usb4NhiState::Probed;
    return Usb4NhiStatus::Ok;
}

Usb4NhiStatus ProbeUsb4NhiFromPciDevice(const pci::Device& dev, u32 bar0_lo, u32 bar0_hi, u32 bar0_probe_lo,
                                        u32 bar0_probe_hi, const Usb4NhiRegOps* reg_ops, Usb4NhiController* out)
{
    if (out == nullptr)
    {
        return Usb4NhiStatus::InvalidArg;
    }
    ResetUsb4NhiController(out);

    if (!IsUsb4NhiPciDevice(dev))
    {
        return Usb4NhiStatus::NotUsb4Nhi;
    }

    const pci::Bar bar0 = pci::detail::DecodeBarProbe(0u, bar0_lo, bar0_hi, bar0_probe_lo, bar0_probe_hi);
    return ProbeUsb4NhiFromBar(dev, bar0, reg_ops, out);
}

Usb4NhiStatus InitUsb4NhiRings(Usb4NhiController* ctrl, u64 tx_ring_phys, u64 rx_ring_phys)
{
    if (ctrl == nullptr || tx_ring_phys == 0ULL || rx_ring_phys == 0ULL || (tx_ring_phys & 15ULL) != 0ULL ||
        (rx_ring_phys & 15ULL) != 0ULL)
    {
        return Usb4NhiStatus::InvalidArg;
    }
    if (!ctrl->online || !ValidRegOps(ctrl->reg_ops) || ctrl->state == Usb4NhiState::Uninitialized ||
        ctrl->state == Usb4NhiState::Faulted)
    {
        return Usb4NhiStatus::NotProbed;
    }

    const Usb4NhiRegOps* ops = ctrl->reg_ops;

    // Zero local ring descriptors and cursor state before programming hardware.
    for (u32 i = 0u; i < kNhiRingDepth; ++i)
    {
        ctrl->tx_ring[i] = {};
        ctrl->rx_ring[i] = {};
    }
    ctrl->tx_prod = 0u;
    ctrl->tx_cons = 0u;
    ctrl->tx_in_flight = 0u;
    ctrl->rx_prod = 0u;
    ctrl->rx_cons = 0u;
    ctrl->rx_posted = 0u;

    // Program TX Ring 0.
    ops->write32(ops->ctx, nhi_reg::kTxRingControl, 0u);
    ops->write32(ops->ctx, nhi_reg::kTxRingBaseLo, static_cast<u32>(tx_ring_phys & 0xFFFFFFFFULL));
    ops->write32(ops->ctx, nhi_reg::kTxRingBaseHi, static_cast<u32>(tx_ring_phys >> 32u));
    ops->write32(ops->ctx, nhi_reg::kTxRingSize, kNhiRingDepth);
    ops->write32(ops->ctx, nhi_reg::kTxRingProdCons, 0u);
    const u32 ring_enable = nhi_reg::kRingCtrlValid | nhi_reg::kRingCtrlRawMode;
    ops->write32(ops->ctx, nhi_reg::kTxRingControl, ring_enable);

    // Program RX Ring 0 (4 KiB max buffer size in upper 16 bits).
    ops->write32(ops->ctx, nhi_reg::kRxRingControl, 0u);
    ops->write32(ops->ctx, nhi_reg::kRxRingBaseLo, static_cast<u32>(rx_ring_phys & 0xFFFFFFFFULL));
    ops->write32(ops->ctx, nhi_reg::kRxRingBaseHi, static_cast<u32>(rx_ring_phys >> 32u));
    ops->write32(ops->ctx, nhi_reg::kRxRingSize, (4096u << 16u) | kNhiRingDepth);
    ops->write32(ops->ctx, nhi_reg::kRxRingProdCons, 0u);
    ops->write32(ops->ctx, nhi_reg::kRxRingControl, ring_enable);

    // Fail-closed readback verification.
    const u32 tx_ctrl = ops->read32(ops->ctx, nhi_reg::kTxRingControl);
    const u32 rx_ctrl = ops->read32(ops->ctx, nhi_reg::kRxRingControl);
    if (tx_ctrl == 0xFFFFFFFFu || rx_ctrl == 0xFFFFFFFFu)
    {
        MarkFaulted(ctrl, true);
        return Usb4NhiStatus::DeviceAbsent;
    }
    if ((tx_ctrl & nhi_reg::kRingCtrlValid) == 0u || (rx_ctrl & nhi_reg::kRingCtrlValid) == 0u)
    {
        MarkFaulted(ctrl, false);
        return Usb4NhiStatus::ControllerFault;
    }

    ctrl->state = Usb4NhiState::RingsReady;
    return Usb4NhiStatus::Ok;
}

Usb4NhiStatus SubmitTxDescriptor(Usb4NhiController* ctrl, u64 payload_phys, u16 length, u8 sof_pdf, u8 eof_pdf)
{
    if (ctrl == nullptr || payload_phys == 0ULL || (payload_phys & 3ULL) != 0ULL || length == 0u ||
        length > kNhiMaxPacketBytes)
    {
        return Usb4NhiStatus::InvalidArg;
    }
    if (!ctrl->online || !ValidRegOps(ctrl->reg_ops) ||
        (ctrl->state != Usb4NhiState::RingsReady && ctrl->state != Usb4NhiState::Healthy &&
         ctrl->state != Usb4NhiState::Degraded))
    {
        return Usb4NhiStatus::NotProbed;
    }
    if (ctrl->tx_in_flight >= static_cast<u16>(kNhiRingDepth - 1u))
    {
        return Usb4NhiStatus::RingFull;
    }

    NhiRingDesc& desc = ctrl->tx_ring[ctrl->tx_prod];
    desc.phys_addr = payload_phys;
    desc.attributes = (static_cast<u32>(length) & kNhiDescLenMask) |
                      ((static_cast<u32>(eof_pdf) & 0x0Fu) << kNhiDescEofPdfShift) |
                      ((static_cast<u32>(sof_pdf) & 0x0Fu) << kNhiDescSofPdfShift) | kNhiDescReqSts | kNhiDescIrqEn;
    desc.offset_time = 0u;

    ctrl->tx_prod = static_cast<u16>((static_cast<u32>(ctrl->tx_prod) + 1u) % kNhiRingDepth);
    ++ctrl->tx_in_flight;
    ++ctrl->tx_doorbell_count;

    const Usb4NhiRegOps* ops = ctrl->reg_ops;
    const u32 doorbell = (static_cast<u32>(ctrl->tx_prod) << 16u) | static_cast<u32>(ctrl->tx_cons);
    ops->write32(ops->ctx, nhi_reg::kTxRingProdCons, doorbell);

    const u32 verify = ops->read32(ops->ctx, nhi_reg::kTxRingProdCons);
    if (verify == 0xFFFFFFFFu)
    {
        MarkFaulted(ctrl, true);
        return Usb4NhiStatus::DeviceAbsent;
    }
    return Usb4NhiStatus::Ok;
}

Usb4NhiStatus PostRxDescriptor(Usb4NhiController* ctrl, u64 buf_phys, u16 buf_len)
{
    if (ctrl == nullptr || buf_phys == 0ULL || (buf_phys & 3ULL) != 0ULL || buf_len == 0u ||
        buf_len > kNhiMaxPacketBytes)
    {
        return Usb4NhiStatus::InvalidArg;
    }
    if (!ctrl->online || !ValidRegOps(ctrl->reg_ops) ||
        (ctrl->state != Usb4NhiState::RingsReady && ctrl->state != Usb4NhiState::Healthy &&
         ctrl->state != Usb4NhiState::Degraded))
    {
        return Usb4NhiStatus::NotProbed;
    }
    if (ctrl->rx_posted >= static_cast<u16>(kNhiRingDepth - 1u))
    {
        return Usb4NhiStatus::RingFull;
    }

    NhiRingDesc& desc = ctrl->rx_ring[ctrl->rx_prod];
    desc.phys_addr = buf_phys;
    desc.attributes = (static_cast<u32>(buf_len) & kNhiDescLenMask) | kNhiDescReqSts | kNhiDescIrqEn;
    desc.offset_time = 0u;

    ctrl->rx_prod = static_cast<u16>((static_cast<u32>(ctrl->rx_prod) + 1u) % kNhiRingDepth);
    ++ctrl->rx_posted;
    ++ctrl->rx_doorbell_count;

    const Usb4NhiRegOps* ops = ctrl->reg_ops;
    const u32 doorbell = (static_cast<u32>(ctrl->rx_prod) << 16u) | static_cast<u32>(ctrl->rx_cons);
    ops->write32(ops->ctx, nhi_reg::kRxRingProdCons, doorbell);

    const u32 verify = ops->read32(ops->ctx, nhi_reg::kRxRingProdCons);
    if (verify == 0xFFFFFFFFu)
    {
        MarkFaulted(ctrl, true);
        return Usb4NhiStatus::DeviceAbsent;
    }
    return Usb4NhiStatus::Ok;
}

Usb4NhiStatus PollNhiDoorbellHealth(Usb4NhiController* ctrl)
{
    if (ctrl == nullptr)
    {
        return Usb4NhiStatus::InvalidArg;
    }
    if (!ctrl->online || !ValidRegOps(ctrl->reg_ops) || ctrl->state == Usb4NhiState::Uninitialized ||
        ctrl->state == Usb4NhiState::Probed || ctrl->state == Usb4NhiState::Faulted)
    {
        return Usb4NhiStatus::NotProbed;
    }

    const Usb4NhiRegOps* ops = ctrl->reg_ops;
    const u32 tx_ctrl = ops->read32(ops->ctx, nhi_reg::kTxRingControl);
    const u32 rx_ctrl = ops->read32(ops->ctx, nhi_reg::kRxRingControl);
    const u32 tx_pc = ops->read32(ops->ctx, nhi_reg::kTxRingProdCons);
    const u32 rx_pc = ops->read32(ops->ctx, nhi_reg::kRxRingProdCons);
    const u32 isr = ops->read32(ops->ctx, nhi_reg::kIntStatus);
    const u32 fw_reg = ops->read32(ops->ctx, nhi_reg::kFwReady);

    if (tx_ctrl == 0xFFFFFFFFu || rx_ctrl == 0xFFFFFFFFu || tx_pc == 0xFFFFFFFFu || rx_pc == 0xFFFFFFFFu ||
        isr == 0xFFFFFFFFu || fw_reg == 0xFFFFFFFFu)
    {
        MarkFaulted(ctrl, true);
        return Usb4NhiStatus::DeviceAbsent;
    }

    if ((tx_ctrl & nhi_reg::kRingCtrlValid) == 0u || (rx_ctrl & nhi_reg::kRingCtrlValid) == 0u)
    {
        MarkFaulted(ctrl, false);
        return Usb4NhiStatus::ControllerFault;
    }

    const u16 hw_tx_cons = static_cast<u16>(tx_pc & 0xFFFFu);
    const u16 hw_rx_cons = static_cast<u16>(rx_pc & 0xFFFFu);
    if (hw_tx_cons >= kNhiRingDepth || hw_rx_cons >= kNhiRingDepth)
    {
        MarkFaulted(ctrl, false);
        return Usb4NhiStatus::ControllerFault;
    }

    while (ctrl->tx_cons != hw_tx_cons)
    {
        if (ctrl->tx_in_flight == 0u)
        {
            MarkFaulted(ctrl, false);
            return Usb4NhiStatus::ControllerFault;
        }
        ctrl->tx_ring[ctrl->tx_cons].attributes |= kNhiDescDone;
        ctrl->tx_cons = static_cast<u16>((static_cast<u32>(ctrl->tx_cons) + 1u) % kNhiRingDepth);
        --ctrl->tx_in_flight;
        ++ctrl->tx_completions;
    }

    while (ctrl->rx_cons != hw_rx_cons)
    {
        if (ctrl->rx_posted == 0u)
        {
            MarkFaulted(ctrl, false);
            return Usb4NhiStatus::ControllerFault;
        }
        ctrl->rx_ring[ctrl->rx_cons].attributes |= kNhiDescDone;
        ctrl->rx_cons = static_cast<u16>((static_cast<u32>(ctrl->rx_cons) + 1u) % kNhiRingDepth);
        --ctrl->rx_posted;
        ++ctrl->rx_completions;
    }

    if (isr != 0u)
    {
        ops->write32(ops->ctx, nhi_reg::kIntStatus, isr);
    }

    ctrl->fw_ready = (fw_reg & nhi_reg::kFwReadyBit) != 0u;
    ctrl->state = ctrl->fw_ready ? Usb4NhiState::Healthy : Usb4NhiState::Degraded;
    return Usb4NhiStatus::Ok;
}

u32 ScanPciForUsb4Nhi(const pci::Device* devices, u32 device_count, Usb4NhiScanResult* out)
{
    if (out != nullptr)
    {
        *out = {};
    }
    if (devices == nullptr || device_count == 0u)
    {
        return 0u;
    }

    u32 matched = 0u;
    for (u32 i = 0u; i < device_count; ++i)
    {
        if (out != nullptr)
        {
            ++out->scanned_pci_devices;
        }
        if (IsUsb4NhiPciDevice(devices[i]))
        {
            if (out != nullptr && out->recorded_nhi_devices < kMaxUsb4NhiControllers)
            {
                const u32 slot = out->recorded_nhi_devices;
                out->addrs[slot] = devices[i].addr;
                out->vendor_ids[slot] = devices[i].vendor_id;
                out->device_ids[slot] = devices[i].device_id;
                ++out->recorded_nhi_devices;
            }
            ++matched;
        }
    }
    if (out != nullptr)
    {
        out->matched_nhi_devices = matched;
    }
    return matched;
}

#if !defined(DUETOS_HOST_TEST)
u32 ScanKernelPciForUsb4Nhi(Usb4NhiScanResult* out)
{
    if (out != nullptr)
    {
        *out = {};
    }
    const u64 count = pci::PciDeviceCount();
    u32 matched = 0u;
    for (u64 i = 0ULL; i < count; ++i)
    {
        const pci::Device& dev = pci::PciDevice(i);
        if (out != nullptr)
        {
            ++out->scanned_pci_devices;
        }
        if (IsUsb4NhiPciDevice(dev))
        {
            if (out != nullptr && out->recorded_nhi_devices < kMaxUsb4NhiControllers)
            {
                const u32 slot = out->recorded_nhi_devices;
                out->addrs[slot] = dev.addr;
                out->vendor_ids[slot] = dev.vendor_id;
                out->device_ids[slot] = dev.device_id;
                ++out->recorded_nhi_devices;
            }
            ++matched;
        }
    }
    if (out != nullptr)
    {
        out->matched_nhi_devices = matched;
    }
    return matched;
}
#endif

void CollectUsb4BusTelemetry(const Usb4NhiController* controllers, u32 controller_count, const Usb4ConnMgr* conn_mgr,
                             Usb4BusTelemetry* out)
{
    if (out == nullptr)
    {
        return;
    }
    *out = {};
    out->driver_name = kUsb4NhiDriverName;

    if (controllers != nullptr)
    {
        for (u32 i = 0u; i < controller_count; ++i)
        {
            if (controllers[i].state != Usb4NhiState::Uninitialized)
            {
                ++out->nhi_count;
                if (controllers[i].online && controllers[i].state == Usb4NhiState::Healthy)
                {
                    ++out->healthy_nhi_count;
                }
            }
        }
    }

    if (conn_mgr != nullptr)
    {
        out->router_count = conn_mgr->ActiveRouterCount();
        out->active_tunnels = conn_mgr->ActivePathCount();

        // Every active tunnel traverses a downstream Lane adapter on the Host Router
        // (route string 0x0), so summing Host Router Lane bandwidth gives exact
        // domain-wide downstream and upstream reservations without double-counting.
        const Usb4Router* host = conn_mgr->FindRouter(0ULL);
        if (host != nullptr)
        {
            for (u32 a = 0u; a < kMaxAdaptersPerRouter; ++a)
            {
                const Usb4Adapter& adp = host->adapters[a];
                if (adp.enabled && adp.type == AdapterType::Lane)
                {
                    out->total_down_mbps = SaturatingAddU32(out->total_down_mbps, adp.used_down_bw_mbps);
                    out->total_up_mbps = SaturatingAddU32(out->total_up_mbps, adp.used_up_bw_mbps);
                }
            }
        }
    }
}

u32 FormatUsb4BusTelemetry(const Usb4BusTelemetry& tel, char* out_buf, u32 buf_cap)
{
    if (out_buf == nullptr || buf_cap == 0u)
    {
        return 0u;
    }
    out_buf[0] = '\0';

    const char* name =
        (tel.driver_name != nullptr && tel.driver_name[0] != '\0') ? tel.driver_name : kUsb4NhiDriverName;
    u32 pos = 0u;
    pos = AppendStr(out_buf, buf_cap, pos, name);
    pos = AppendStr(out_buf, buf_cap, pos, ": nhi=");
    pos = AppendU32(out_buf, buf_cap, pos, tel.healthy_nhi_count);
    pos = AppendStr(out_buf, buf_cap, pos, "/");
    pos = AppendU32(out_buf, buf_cap, pos, tel.nhi_count);
    pos = AppendStr(out_buf, buf_cap, pos, " routers=");
    pos = AppendU32(out_buf, buf_cap, pos, tel.router_count);
    pos = AppendStr(out_buf, buf_cap, pos, " tunnels=");
    pos = AppendU32(out_buf, buf_cap, pos, tel.active_tunnels);
    pos = AppendStr(out_buf, buf_cap, pos, " bw=");
    pos = AppendU32(out_buf, buf_cap, pos, tel.total_down_mbps);
    pos = AppendStr(out_buf, buf_cap, pos, "/");
    pos = AppendU32(out_buf, buf_cap, pos, tel.total_up_mbps);
    pos = AppendStr(out_buf, buf_cap, pos, " Mbps");
    return pos;
}

void Usb4NhiSyntheticHwInit(Usb4NhiSyntheticHw* hw, u16 max_hop_rings, bool auto_complete)
{
    if (hw == nullptr)
    {
        return;
    }
    *hw = {};
    hw->host_cap_bits = static_cast<u32>(max_hop_rings & 0x0FFFu);
    hw->fw_ready_reg = nhi_reg::kFwReadyBit;
    hw->auto_complete_tx = auto_complete;
    hw->auto_complete_rx = auto_complete;
}

Usb4NhiRegOps Usb4NhiMakeSyntheticRegOps(Usb4NhiSyntheticHw* hw)
{
    return Usb4NhiRegOps{hw, &SynthNhiRead32, &SynthNhiWrite32};
}

} // namespace duetos::drivers::usb::usb4

// ---------------------------------------------------------------------------
// Wave 21 Track 11 Boot Self-Test: SDHCI Block Adapter + USB4 PCIe NHI & Telemetry
// ---------------------------------------------------------------------------
namespace duetos::drivers
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_BUS_W21_NOINLINE __declspec(noinline)
#else
#define DUETOS_BUS_W21_NOINLINE __attribute__((noinline))
#endif

// Keep heavy self-test state off the kernel stack (< 2 KiB stack frame budget).
inline constexpr u32 kSelfTestBackingSectors = 16u;
alignas(8) constinit u8 g_bus_selftest_sd_backing[kSelfTestBackingSectors * storage::sdhci::kSdhciSectorSize] = {};
alignas(8) constinit u8 g_bus_selftest_tx_buf[4u * storage::sdhci::kSdhciSectorSize] = {};
alignas(8) constinit u8 g_bus_selftest_rx_buf[4u * storage::sdhci::kSdhciSectorSize] = {};
constinit storage::sdhci::SdhciSyntheticCard g_bus_selftest_sd_card{};
constinit storage::sdhci::SdhciBlockDevice g_bus_selftest_sd_blk{};

constinit usb::usb4::Usb4NhiSyntheticHw g_bus_selftest_nhi_hw{};
constinit usb::usb4::Usb4NhiController g_bus_selftest_nhi_ctrl{};
constinit usb::usb4::Usb4ConnMgr g_bus_selftest_conn_mgr{};

DUETOS_BUS_W21_NOINLINE bool SelfTestSdhciBlockAdapter()
{
    using namespace storage;
    using namespace storage::sdhci;

    for (u32 i = 0u; i < sizeof(g_bus_selftest_sd_backing); ++i)
    {
        g_bus_selftest_sd_backing[i] = 0u;
    }
    SdhciSyntheticCardInit(&g_bus_selftest_sd_card, g_bus_selftest_sd_backing, kSelfTestBackingSectors, true, true);
    const SdhciRegOps reg_ops = SdhciSyntheticMakeRegOps(&g_bus_selftest_sd_card);
    const SdhciDmaOps dma_ops = SdhciSyntheticMakeDmaOps(&g_bus_selftest_sd_card);

    if (MountBlockDevice(&g_bus_selftest_sd_blk, &reg_ops, &dma_ops) != SdhciBlkStatus::Ok)
    {
        return false;
    }

    BlockDesc desc{};
    if (!SdhciMakeBlockDesc(&g_bus_selftest_sd_blk, "sd0-selftest", &desc) || desc.ops == nullptr ||
        desc.ops->read == nullptr || desc.ops->write == nullptr || desc.ops->flush == nullptr ||
        desc.sector_size != kSdhciSectorSize)
    {
        return false;
    }

    // Multi-sector write (CMD25) + readback (CMD18) + flush (CMD13) via BlockOps.
    const bool no_disk_write = core::BootNoDiskWrite();
    for (u32 i = 0u; i < 4u * kSdhciSectorSize; ++i)
    {
        g_bus_selftest_tx_buf[i] = static_cast<u8>((i * 13u + 7u) & 0xFFu);
        g_bus_selftest_rx_buf[i] = 0u;
    }
    if (no_disk_write)
    {
        // Under `no-disk-write=1` (`safe` / live-probe boots), persistent block writes
        // must fail closed without issuing CMD25 while reads and flushes still succeed.
        if (desc.ops->write(desc.cookie, 2ULL, 4u, g_bus_selftest_tx_buf) == 0 ||
            WriteSectors(&g_bus_selftest_sd_blk, 2ULL, 4u, g_bus_selftest_tx_buf) != SdhciBlkStatus::WriteProtected ||
            desc.ops->flush(desc.cookie) != 0 || desc.ops->read(desc.cookie, 2ULL, 4u, g_bus_selftest_rx_buf) != 0)
        {
            return false;
        }
        for (u32 i = 0u; i < 4u * kSdhciSectorSize; ++i)
        {
            if (g_bus_selftest_rx_buf[i] != 0u)
            {
                return false;
            }
        }
        if (g_bus_selftest_sd_card.cmd25_count != 0u || g_bus_selftest_sd_card.cmd18_count != 1u ||
            g_bus_selftest_sd_card.cmd13_count != 1u)
        {
            return false;
        }
    }
    else
    {
        if (desc.ops->write(desc.cookie, 2ULL, 4u, g_bus_selftest_tx_buf) != 0 || desc.ops->flush(desc.cookie) != 0 ||
            desc.ops->read(desc.cookie, 2ULL, 4u, g_bus_selftest_rx_buf) != 0)
        {
            return false;
        }
        for (u32 i = 0u; i < 4u * kSdhciSectorSize; ++i)
        {
            if (g_bus_selftest_rx_buf[i] != g_bus_selftest_tx_buf[i])
            {
                return false;
            }
        }
        if (g_bus_selftest_sd_card.cmd25_count != 1u || g_bus_selftest_sd_card.cmd18_count != 1u ||
            g_bus_selftest_sd_card.cmd13_count != 1u)
        {
            return false;
        }
    }

    // Write-protect pin refusal (present_state::kWriteProtectPin cleared).
    g_bus_selftest_sd_card.write_protected = true;
    if (WriteSectors(&g_bus_selftest_sd_blk, 0ULL, 1u, g_bus_selftest_tx_buf) != SdhciBlkStatus::WriteProtected)
    {
        return false;
    }
    g_bus_selftest_sd_card.write_protected = false;

    // Surprise-eject detection -> Faulted/detached -> refuse I/O -> hot-reattach recovery.
    g_bus_selftest_sd_card.card_inserted = false;
    if (PollMediaPresence(&g_bus_selftest_sd_blk) != SdhciBlkStatus::CardEjected ||
        g_bus_selftest_sd_blk.ctrl.state != SdhciCardState::Faulted || !g_bus_selftest_sd_blk.detached)
    {
        return false;
    }
    if (ReadSectors(&g_bus_selftest_sd_blk, 2ULL, 1u, g_bus_selftest_rx_buf) != SdhciBlkStatus::CardEjected)
    {
        return false;
    }

    g_bus_selftest_sd_card.card_inserted = true;
    if (HotReattach(&g_bus_selftest_sd_blk, nullptr) != SdhciBlkStatus::Ok ||
        g_bus_selftest_sd_blk.ctrl.state != SdhciCardState::Ready || g_bus_selftest_sd_blk.reattach_count != 1u)
    {
        return false;
    }
    const u8 expected_byte0 = no_disk_write ? 0u : g_bus_selftest_tx_buf[0];
    if (ReadSectors(&g_bus_selftest_sd_blk, 2ULL, 1u, g_bus_selftest_rx_buf) != SdhciBlkStatus::Ok ||
        g_bus_selftest_rx_buf[0] != expected_byte0)
    {
        return false;
    }
    return true;
}

DUETOS_BUS_W21_NOINLINE bool SelfTestUsb4PciNhiAndTelemetry()
{
    using namespace usb::usb4;

    if (!IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x40u) || IsUsb4NhiPciDevice(0x0Cu, 0x03u, 0x30u))
    {
        return false;
    }

    const pci::DeviceAddress addr{0u, 13u, 2u, 0u};
    const u32 vendor_device = (0x9A1Bu << 16u) | 0x8086u;
    const u32 class_rev = (0x0Cu << 24u) | (0x03u << 16u) | (0x40u << 8u) | 0x01u;
    const pci::Device nhi_dev = pci::detail::DecodeDeviceIdentity(addr, vendor_device, class_rev, 0u, 0u, false);

    Usb4NhiSyntheticHwInit(&g_bus_selftest_nhi_hw, 16u, true);
    const Usb4NhiRegOps nhi_ops = Usb4NhiMakeSyntheticRegOps(&g_bus_selftest_nhi_hw);

    // 64-bit MMIO BAR0 of 256 KiB (0x40000) at 0x00000001_80000000.
    if (ProbeUsb4NhiFromPciDevice(nhi_dev, 0x80000004u, 0x00000001u, 0xFFFC0004u, 0xFFFFFFFFu, &nhi_ops,
                                  &g_bus_selftest_nhi_ctrl) != Usb4NhiStatus::Ok)
    {
        return false;
    }
    if (InitUsb4NhiRings(&g_bus_selftest_nhi_ctrl, 0x00100000ULL, 0x00101000ULL) != Usb4NhiStatus::Ok)
    {
        return false;
    }
    if (SubmitTxDescriptor(&g_bus_selftest_nhi_ctrl, 0x00102000ULL, 64u, 1u, 1u) != Usb4NhiStatus::Ok ||
        PostRxDescriptor(&g_bus_selftest_nhi_ctrl, 0x00103000ULL, 256u) != Usb4NhiStatus::Ok ||
        PollNhiDoorbellHealth(&g_bus_selftest_nhi_ctrl) != Usb4NhiStatus::Ok)
    {
        return false;
    }
    if (g_bus_selftest_nhi_ctrl.state != Usb4NhiState::Healthy || g_bus_selftest_nhi_ctrl.tx_completions != 1u ||
        g_bus_selftest_nhi_ctrl.rx_completions != 1u)
    {
        return false;
    }

    // Build a 2-router USB4 domain with 2 active tunnels and snapshot Device Manager telemetry.
    g_bus_selftest_conn_mgr.Reset();
    if (g_bus_selftest_conn_mgr.AddHostRouter(0x8086u, 0x9A1Bu) != Usb4Status::Ok ||
        g_bus_selftest_conn_mgr.ConfigureAdapter(0ULL, 1u, AdapterType::Lane, kLinkBw40GbpsMbps, true) !=
            Usb4Status::Ok ||
        g_bus_selftest_conn_mgr.ConfigureAdapter(0ULL, 5u, AdapterType::PcieDown) != Usb4Status::Ok ||
        g_bus_selftest_conn_mgr.ConfigureAdapter(0ULL, 6u, AdapterType::DpIn) != Usb4Status::Ok)
    {
        return false;
    }
    const u64 dev_route = 0x01ULL;
    if (g_bus_selftest_conn_mgr.AddDeviceRouter(dev_route, 0x1B21u, 0x2421u, 1u, kLinkBw40GbpsMbps, true) !=
            Usb4Status::Ok ||
        g_bus_selftest_conn_mgr.ConfigureAdapter(dev_route, 5u, AdapterType::PcieUp) != Usb4Status::Ok ||
        g_bus_selftest_conn_mgr.ConfigureAdapter(dev_route, 6u, AdapterType::DpOut) != Usb4Status::Ok)
    {
        return false;
    }
    u32 pcie_id = 0u;
    u32 dp_id = 0u;
    if (g_bus_selftest_conn_mgr.CreateTunnel(TunnelType::Pcie, dev_route, 5u, 5u, 16000u, 16000u, &pcie_id) !=
            Usb4Status::Ok ||
        g_bus_selftest_conn_mgr.CreateTunnel(TunnelType::DisplayPort, dev_route, 6u, 6u, 12000u, 500u, &dp_id) !=
            Usb4Status::Ok)
    {
        return false;
    }

    Usb4BusTelemetry tel{};
    CollectUsb4BusTelemetry(&g_bus_selftest_nhi_ctrl, 1u, &g_bus_selftest_conn_mgr, &tel);
    if (tel.nhi_count != 1u || tel.healthy_nhi_count != 1u || tel.router_count != 2u || tel.active_tunnels != 2u ||
        tel.total_down_mbps != 28000u || tel.total_up_mbps != 16500u || tel.driver_name == nullptr)
    {
        return false;
    }

    char summary[96] = {};
    const u32 written = FormatUsb4BusTelemetry(tel, summary, static_cast<u32>(sizeof(summary)));
    if (written == 0u || summary[0] != 'u')
    {
        return false;
    }

    // Fail-closed 0xFFFFFFFF MMIO guard during doorbell health poll.
    g_bus_selftest_nhi_hw.device_absent = true;
    if (PollNhiDoorbellHealth(&g_bus_selftest_nhi_ctrl) != Usb4NhiStatus::DeviceAbsent ||
        g_bus_selftest_nhi_ctrl.online || g_bus_selftest_nhi_ctrl.state != Usb4NhiState::Faulted)
    {
        return false;
    }
    return true;
}

} // namespace

void SdhciUsb4BusSelfTest()
{
    const bool sdhci_ok = SelfTestSdhciBlockAdapter();
    const bool usb4_ok = SelfTestUsb4PciNhiAndTelemetry();

    if (sdhci_ok && usb4_ok)
    {
        arch::SerialWrite("[sdhci-usb4-bus-selftest] PASS (sdhci-blk+usb4-pci-nhi+telemetry)\n");
        return;
    }

    if (!sdhci_ok && !usb4_ok)
    {
        arch::SerialWrite("[sdhci-usb4-bus-selftest] FAIL (sdhci-blk+usb4-pci-nhi)\n");
    }
    else if (!sdhci_ok)
    {
        arch::SerialWrite("[sdhci-usb4-bus-selftest] FAIL (sdhci-blk)\n");
    }
    else
    {
        arch::SerialWrite("[sdhci-usb4-bus-selftest] FAIL (usb4-pci-nhi)\n");
    }
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x210Bu);
}

} // namespace duetos::drivers
