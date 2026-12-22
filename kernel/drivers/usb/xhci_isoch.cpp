/*
 * DuetOS -- xHCI driver: isochronous endpoint transfer surface (IN + OUT).
 *
 * Sibling TU of xhci_xfer.cpp. Configures / drops an isochronous IN or OUT
 * endpoint and submits / polls Isoch TDs (xHCI 1.2 sec. 4.11.2.5, sec. 6.4.1.3) for
 * USB Audio playback (OUT, batched IOC) and Bluetooth SCO voice (IN + OUT,
 * per-TD IOC). Completions arrive through the shared transfer-event side cache
 * populated by EventRingPopRouted; pointer-less Underrun/Overrun and non-IOC
 * Missed Service events are dropped before stashing so they never evict live
 * completions of HID/bulk/btusb consumers.
 *
 * Context: task. Lock order: InputContextScope (configure / drop only) ->
 * DeviceState::isoch_{in,out}_lock -> cache lock -> Runtime::db_lock.
 */

#include "drivers/usb/xhci.h"

#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/xhci_isoch_encode.h"
#include "log/klog.h"
#include "mm/page.h"
#include "sched/sched.h"

namespace duetos::drivers::usb::xhci
{

using namespace internal;

namespace
{

constexpr u8 kSpeedLow = 2u; // USB 2.0 sec. 5.6.3: Low-Speed devices cannot have isochronous endpoints.
constexpr u8 kReqTypeStdIfaceOut = 0x01u;
constexpr u8 kUsbReqSetInterface = 0x0Bu;

struct IsochRef
{
    IsochEndpoint* ep;
    XhciSpinLock* lock;
};

IsochRef IsochFor(DeviceState& dev, u8 ep_addr)
{
    if ((ep_addr & 0x80u) != 0u)
        return {&dev.isoch_in, &dev.isoch_in_lock};
    return {&dev.isoch_out, &dev.isoch_out_lock};
}

void ClearIsochEndpoint(IsochEndpoint& ep)
{
    ep.ready = false;
    ep.ep_addr = 0u;
    ep.dci = 0u;
    ep.mps = 0u;
    ep.max_burst = 0u;
    ep.ring_phys = 0u;
    ep.ring = nullptr;
    ep.ring_slots = 0u;
    ep.ring_idx = 0u;
    ep.ring_cycle = 0u;
}

bool ConfigureIsochEndpointForDevice(DeviceState* dev, u8 ep_addr, u16 w_max_packet, u8 b_interval,
                                     u8* out_xhci_interval)
{
    KLOG_TRACE_SCOPE("drivers/usb/xhci", "XhciConfigureIsochEndpoint");
    const u16 mps = static_cast<u16>(w_max_packet & 0x7FFu);
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || (ep_addr & 0x0Fu) == 0u || mps == 0u ||
        mps > kXhciIsochMaxPacket || dev->speed == kSpeedLow || dev->input_ctx_virt == nullptr)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureIsoch: bad slot/ep/mps/speed",
                     static_cast<u64>(ep_addr));
        return false;
    }

    const u8 burst = XhciIsochMaxBurst(dev->speed, w_max_packet);
    const u8 interval = XhciIsochInterval(dev->speed, b_interval);
    const u32 esit = XhciIsochMaxEsitPayload(dev->speed, w_max_packet);
    if (out_xhci_interval != nullptr)
        *out_xhci_interval = interval;

    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    InputContextScope ctx(*dev, rt);
    if (!ctx.Held())
        return false;
    const IsochRef ref = IsochFor(*dev, ep_addr);
    {
        XhciSpinLockGuard guard(*ref.lock);
        if (ref.ep->ready)
            return ref.ep->ep_addr == ep_addr && ref.ep->mps == mps && ref.ep->max_burst == burst;
        if (ref.ep->ring_phys != 0u)
        {
            KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                         "ConfigureIsoch: previous drop never completed - refusing", static_cast<u64>(ep_addr));
            return false;
        }
    }

    if (XhciCheckControllerGone(rt, "configure-isoch") || XhciIsDeviceGone(*dev) || rt.cmd_ring == nullptr ||
        rt.db_base == nullptr)
        return false;

    mm::PhysAddr ring_phys = 0u;
    void* ring_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &ring_phys, &ring_virt))
    {
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureIsoch: ring alloc failed");
        return false;
    }

    auto* ring = static_cast<Trb*>(ring_virt);
    const u32 slots = static_cast<u32>(mm::kPageSize / sizeof(Trb));
    Trb& link = ring[slots - 1u];
    link.param_lo = static_cast<u32>(ring_phys);
    link.param_hi = static_cast<u32>(ring_phys >> 32u);
    link.status = 0u;
    link.control = (kTrbTypeLink << 10u) | (1u << 1u) | 1u;

    const bool is_in = (ep_addr & 0x80u) != 0u;
    const u32 ep_type = is_in ? kEpTypeIsochIn : kEpTypeIsochOut;
    const u8 dci = EndpointDci(ep_addr);
    const u8 slot_id = dev->slot_id;

    if (XhciCheckControllerGone(rt, "configure-isoch"))
    {
        ReleaseFailedRing(ring_phys);
        return false;
    }

    const u8 next_hw = (dci > dev->ctx_entries_high_water) ? dci : dev->ctx_entries_high_water;
    BuildConfigureEndpointInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->port_num, dev->speed, dci, ep_type, mps,
                                       interval, ring_phys, next_hw);
    XhciPatchIsochEpContext(dev->input_ctx_virt, rt.ctx_bytes, dci, ep_type, mps, interval, burst, esit);

    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeConfigureEndpoint, static_cast<u32>(dev->input_ctx_phys),
                                   static_cast<u32>(dev->input_ctx_phys >> 32u), 0u, static_cast<u32>(slot_id) << 24u);
    if (cmd_phys == 0u)
    {
        ReleaseFailedRing(ring_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureIsoch: SubmitCmd returned 0");
        return false;
    }

    u32 cc = 0u;
    u8 sl = 0u;
    if (!WaitCmdCompletion(rt, cmd_phys, &cc, &sl))
    {
        KeepRingAfterTimedOutConfigure(ring_phys);
        return false;
    }

    const u32 code = (cc >> 24u) & 0xFFu;
    if (code != kCompletionCodeSuccess)
    {
        ReleaseFailedRing(ring_phys);
        KLOG_WARN_2V("drivers/usb/xhci", "ConfigureIsoch: HW rejected", "code", static_cast<u64>(code), "ep",
                     static_cast<u64>(ep_addr));
        KLOG_DEBUG_S("drivers/usb/xhci", "ConfigureIsoch completion", "name", CompletionCodeName(code));
        return false;
    }

    dev->ctx_entries_high_water = next_hw;
    {
        XhciSpinLockGuard guard(*ref.lock);
        ref.ep->ep_addr = ep_addr;
        ref.ep->dci = dci;
        ref.ep->mps = mps;
        ref.ep->max_burst = burst;
        ref.ep->ring_phys = ring_phys;
        ref.ep->ring = ring;
        ref.ep->ring_slots = slots;
        ref.ep->ring_idx = 0u;
        ref.ep->ring_cycle = 1u;
        ref.ep->ready = true;
    }
    return true;
}

bool DropIsochEndpointForDevice(DeviceState* dev, u8 ep_addr)
{
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || dev->input_ctx_virt == nullptr)
        return false;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    InputContextScope ctx(*dev, rt);
    if (!ctx.Held())
        return false;
    const IsochRef ref = IsochFor(*dev, ep_addr);
    u8 dci = 0u;
    mm::PhysAddr ring_phys = 0u;
    {
        XhciSpinLockGuard guard(*ref.lock);
        if (!ref.ep->ready || ref.ep->ep_addr != ep_addr)
            return false;
        // Stop accepting new TDs immediately; keep ring_phys recorded until
        // the controller confirms the drop so teardown retires it on failure.
        ref.ep->ready = false;
        dci = ref.ep->dci;
        ring_phys = ref.ep->ring_phys;
    }

    if (XhciCheckControllerGone(rt, "drop-isoch"))
        return false;

    BuildDropEndpointInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->port_num, dev->speed, dci,
                                  dev->ctx_entries_high_water);
    const u64 cmd_phys =
        SubmitCmd(rt, kTrbTypeConfigureEndpoint, static_cast<u32>(dev->input_ctx_phys),
                  static_cast<u32>(dev->input_ctx_phys >> 32u), 0u, static_cast<u32>(dev->slot_id) << 24u);
    u32 cc = 0u;
    u8 sl = 0u;
    const bool completed = (cmd_phys != 0u) && WaitCmdCompletion(rt, cmd_phys, &cc, &sl);
    ClearDropEndpointFlags(dev->input_ctx_virt);

    const u32 code = (cc >> 24u) & 0xFFu;
    if (!completed || code != kCompletionCodeSuccess)
    {
        KLOG_WARN_2V("drivers/usb/xhci", "DropIsoch failed - ring kept", "ep", static_cast<u64>(ep_addr), "code",
                     static_cast<u64>(completed ? code : 0xFFu));
        return false;
    }

    {
        XhciSpinLockGuard guard(*ref.lock);
        ClearIsochEndpoint(*ref.ep);
    }
    ReleaseFailedRing(ring_phys);
    return true;
}

u64 IsochSubmitForDevice(DeviceState* dev, u8 ep_addr, u64 buf_phys, u32 len, bool ioc, bool ring_doorbell)
{
    if (len == 0u || len > kMaxNormalTrbLen || buf_phys == 0u)
        return 0u;
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
        return 0u;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (!XhciPhysRangeAllowed(buf_phys, len, rt.ac64))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "IsochSubmit: buffer exceeds controller DMA address width, phys", buf_phys);
        return 0u;
    }
    const u8 slot_id = dev->slot_id;
    if (XhciIsDeviceGone(*dev) || XhciCheckControllerGone(rt, "isoch-submit") || rt.db_base == nullptr ||
        (rt.max_slots != 0u && slot_id > rt.max_slots))
        return 0u;

    const IsochRef ref = IsochFor(*dev, ep_addr);
    const bool is_in = (ep_addr & 0x80u) != 0u;
    XhciSpinLockGuard guard(*ref.lock);
    if (!ref.ep->ready || ref.ep->ep_addr != ep_addr || ref.ep->mps == 0u)
        return 0u;

    const u32 packets = (len + static_cast<u32>(ref.ep->mps) - 1u) / static_cast<u32>(ref.ep->mps);
    if (packets > static_cast<u32>(ref.ep->max_burst) + 1u)
        return 0u;

    // GAP: single-burst SIA=1 TDs only (no Frame ID scheduling, no SuperSpeed
    // Mult > 0) -- revisit when a low-latency / SuperSpeed consumer requires it.
    const u32 ctl = XhciIsochTrbExtraControl(len, ref.ep->mps, ref.ep->max_burst, is_in, ioc);
    const u64 trb_phys = EnqueueRingTrb(ref.ep->ring, ref.ep->ring_phys, ref.ep->ring_slots, ref.ep->ring_idx,
                                        ref.ep->ring_cycle, kTrbTypeIsoch, static_cast<u32>(buf_phys),
                                        static_cast<u32>(buf_phys >> 32u), len & kMaxNormalTrbLen, ctl);
    if (trb_phys != 0u)
    {
        // Reused ring slot: discard any stale cached completion at this TRB address.
        (void)TrbEventCacheTake(trb_phys, nullptr, nullptr, nullptr);
        if (ring_doorbell)
        {
            StoreFence();
            RingDoorbell(rt, slot_id, ref.ep->dci);
        }
    }
    return trb_phys;
}

bool IsochPollForDevice(DeviceState* dev, u8 ep_addr, u64 trb_phys, u32* out_bytes, u32* out_code, u64 timeout_us)
{
    if (out_bytes != nullptr)
        *out_bytes = 0u;
    if (out_code != nullptr)
        *out_code = 0u;
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || trb_phys == 0u)
        return false;

    const IsochRef ref = IsochFor(*dev, ep_addr);
    {
        XhciSpinLockGuard guard(*ref.lock);
        if (!ref.ep->ready || ref.ep->ep_addr != ep_addr)
            return false;
    }

    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    const u64 timeout_ticks = (timeout_us + 9'999u) / 10'000u;
    const u64 polls = (timeout_ticks == 0u) ? 1u : timeout_ticks;
    for (u64 i = 0u; i < polls; ++i)
    {
        u32 code = 0u;
        u32 residual = 0u;
        u32 len_unused = 0u;
        if (TrbEventCacheTake(trb_phys, &code, &residual, &len_unused))
        {
            if (out_code != nullptr)
                *out_code = code;
            if (out_bytes != nullptr && (code == kXhciCcSuccess || code == kXhciCcShortPacket))
            {
                XhciSpinLockGuard guard(*ref.lock);
                const IsochEndpoint& ep = *ref.ep;
                if (ep.ep_addr == ep_addr && ep.ring != nullptr && trb_phys >= ep.ring_phys &&
                    trb_phys < ep.ring_phys + static_cast<u64>(ep.ring_slots) * sizeof(Trb))
                {
                    const u32 trb_len = ep.ring[(trb_phys - ep.ring_phys) / sizeof(Trb)].status & 0x0001FFFFu;
                    *out_bytes = (trb_len > residual) ? (trb_len - residual) : 0u;
                }
            }
            return true;
        }
        if (XhciIsDeviceGone(*dev) || XhciCheckControllerGone(rt, "isoch-poll"))
            return false;
        if (timeout_ticks != 0u)
            duetos::sched::SchedSleepTicks(1u);
    }
    return false;
}

} // namespace

bool XhciSetInterface(u8 slot_id, u8 iface, u8 alt)
{
    return XhciControlOut(slot_id, kReqTypeStdIfaceOut, kUsbReqSetInterface, static_cast<u16>(alt),
                          static_cast<u16>(iface), nullptr, 0u);
}

bool XhciSetInterfaceByToken(u64 token, u8 iface, u8 alt)
{
    return XhciControlOutByToken(token, kReqTypeStdIfaceOut, kUsbReqSetInterface, static_cast<u16>(alt),
                                 static_cast<u16>(iface), nullptr, 0u);
}

bool XhciConfigureIsochEndpoint(u8 slot_id, u8 ep_addr, u16 w_max_packet, u8 b_interval, u8* out_xhci_interval)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return ConfigureIsochEndpointForDevice(pin.Get(), ep_addr, w_max_packet, b_interval, out_xhci_interval);
}

bool XhciConfigureIsochEndpointByToken(u64 token, u8 ep_addr, u16 w_max_packet, u8 b_interval, u8* out_xhci_interval)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return ConfigureIsochEndpointForDevice(pin.Get(), ep_addr, w_max_packet, b_interval, out_xhci_interval);
}

bool XhciDropIsochEndpoint(u8 slot_id, u8 ep_addr)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return DropIsochEndpointForDevice(pin.Get(), ep_addr);
}

bool XhciDropIsochEndpointByToken(u64 token, u8 ep_addr)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return DropIsochEndpointForDevice(pin.Get(), ep_addr);
}

u64 XhciIsochSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len, bool ioc, bool ring_doorbell)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return IsochSubmitForDevice(pin.Get(), ep_addr, buf_phys, len, ioc, ring_doorbell);
}

u64 XhciIsochSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len, bool ioc, bool ring_doorbell)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return IsochSubmitForDevice(pin.Get(), ep_addr, buf_phys, len, ioc, ring_doorbell);
}

bool XhciIsochPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u32* out_code, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return IsochPollForDevice(pin.Get(), ep_addr, trb_phys, out_bytes, out_code, timeout_us);
}

bool XhciIsochPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u32* out_code, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return IsochPollForDevice(pin.Get(), ep_addr, trb_phys, out_bytes, out_code, timeout_us);
}

} // namespace duetos::drivers::usb::xhci
