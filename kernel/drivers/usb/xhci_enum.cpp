/*
 * DuetOS — xHCI driver: device enumeration pipeline.
 *
 * Sibling TU. Houses the slot-allocation + Address Device +
 * descriptor-fetch + HID-bring-up sequence that turns a freshly
 * reset port into a fully-configured HID device the poll task
 * (HidPollEntry, in xhci.cpp) can drive:
 *
 *   ZeroBytes             — small volatile-byte memset
 *   AllocDeviceSlot       — claim a g_devices entry
 *   AddressDevice         — Enable Slot + Address Device commands
 *   FetchDeviceDescriptor — GET_DESCRIPTOR(Device) on EP0
 *   FetchAndParseConfig   — two-phase Config-descriptor fetch + parse
 *   SetConfiguration      — USB SET_CONFIGURATION on EP0
 *   BringUpHidKeyboard    — Configure Endpoint + prime first IN TRB
 *
 * Cross-TU surface in xhci_internal.h. xhci.cpp's InitOne walks
 * each port and calls these in sequence.
 */

#include "drivers/usb/xhci.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/input/hid_gamepad.h"

namespace duetos::drivers::usb::xhci::internal
{

// struct lowers to a memset call the linker can't resolve. Keep
// this local to the xHCI TU; a kernel-wide memset is a larger
// design decision than "reset my driver's per-device record".
void ZeroBytes(void* p, u64 n)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

void ResetDeviceState(DeviceState& dev, bool keep_gone)
{
    __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.in_use, false, __ATOMIC_RELEASE);
    for (u32 e = 0; e < kMaxHidInterfacesPerPort; ++e)
        __atomic_store_n(&dev.hid_eps[e].rumble.valid, false, __ATOMIC_RELEASE);
    // Advance the monotonic generation immediately (skipping 0 on wrap) so any
    // stale HidRumbleTransport snapshot fails fast even if the slot is reused.
    if (__atomic_add_fetch(&dev.device_gen, 1u, __ATOMIC_ACQ_REL) == 0u)
        (void)__atomic_add_fetch(&dev.device_gen, 1u, __ATOMIC_ACQ_REL);
    {
        XhciSpinLockGuard guard(dev.bulk_in_lock);
        dev.bulk_in_ready = false;
        dev.bulk_in_ring = nullptr;
        dev.bulk_in_ring_slots = 0;
    }
    {
        XhciSpinLockGuard guard(dev.bulk_out_lock);
        dev.bulk_out_ready = false;
        dev.bulk_out_ring = nullptr;
        dev.bulk_out_ring_slots = 0;
    }
    {
        XhciSpinLockGuard guard(dev.evt_in_lock);
        dev.evt_in_ready = false;
        dev.evt_in_ring = nullptr;
        dev.evt_in_ring_slots = 0;
    }
    {
        XhciSpinLockGuard guard(dev.int_out_lock);
        dev.int_out_ready = false;
        dev.int_out_ring = nullptr;
        dev.int_out_ring_slots = 0;
        dev.int_out_buf_virt = nullptr;
        dev.int_out_buf_phys = 0;
    }
    while (__atomic_exchange_n(&dev.ep0_in_use, 1u, __ATOMIC_ACQUIRE) != 0u)
    {
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" : : : "memory");
#endif
    }
    while (__atomic_exchange_n(&dev.int_out_busy, 1u, __ATOMIC_ACQUIRE) != 0u)
    {
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" : : : "memory");
#endif
    }
    ZeroBytes(&dev, __builtin_offsetof(DeviceState, ep0_in_use));
    if (keep_gone)
        __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.int_out_busy, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.ep0_in_use, 0u, __ATOMIC_RELEASE);
}

DeviceState* AllocDeviceSlot()
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (!g_devices[i].in_use)
        {
            ResetDeviceState(g_devices[i], /*keep_gone=*/false);
            __atomic_store_n(&g_devices[i].in_use, true, __ATOMIC_RELEASE);
            if (i >= g_device_count)
                g_device_count = i + 1;
            return &g_devices[i];
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------
// Device enumeration: Address Device + GET_DESCRIPTOR(Device).
// ---------------------------------------------------------------


bool AddressDevice(Runtime& rt, PortRecord& port)
{
    if (port.slot_id == 0 || port.slot_id > rt.max_slots || rt.dcbaa == nullptr)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "AddressDevice: slot_id out of max_slots",
                     static_cast<u64>(port.slot_id));
        return false;
    }
    DeviceState* dev = AllocDeviceSlot();
    if (dev == nullptr)
    {
        arch::SerialWrite("[xhci]   device table full, skipping port ");
        arch::SerialWriteHex(port.port_num);
        arch::SerialWrite("\n");
        return false;
    }
    dev->slot_id = port.slot_id;
    dev->port_num = port.port_num;
    dev->speed = port.speed;
    if (rt.info != nullptr && rt.info >= g_controllers && rt.info < g_controllers + kMaxControllers)
        dev->ctrlr_idx = u8(rt.info - g_controllers);
    else
        dev->ctrlr_idx = 0;

    // Device Context — sized ctx_bytes per entry, 32 entries, must
    // be 64-byte aligned. One 4 KiB page covers both 32B and 64B
    // contexts with room to spare.
    void* devctx_virt = nullptr;
    if (!AllocZeroPage(&dev->device_ctx_phys, &devctx_virt))
        return false;

    // Input Context — 1 control + 32 context slots.
    if (!AllocZeroPage(&dev->input_ctx_phys, &dev->input_ctx_virt))
        return false;

    // EP0 transfer ring — one page of Trb entries.
    void* ep0_virt = nullptr;
    if (!AllocZeroPage(&dev->ep0_ring_phys, &ep0_virt))
        return false;
    dev->ep0_ring = static_cast<Trb*>(ep0_virt);
    dev->ep0_slots = mm::kPageSize / sizeof(Trb);
    dev->ep0_idx = 0;
    dev->ep0_cycle = 1;
    // Install a trailing Link TRB so a future workload that fills
    // the ring doesn't crash — we don't expect to wrap during boot
    // but the structure should match spec.
    Trb& link = dev->ep0_ring[dev->ep0_slots - 1];
    link.param_lo = u32(dev->ep0_ring_phys);
    link.param_hi = u32(dev->ep0_ring_phys >> 32);
    link.status = 0;
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    // Scratch page for descriptor reads.
    void* scratch_virt = nullptr;
    if (!AllocZeroPage(&dev->scratch_phys, &scratch_virt))
        return false;
    dev->scratch_virt = static_cast<u8*>(scratch_virt);

    // Hand the device context to the controller via DCBAA[slot_id].
    rt.dcbaa[dev->slot_id] = dev->device_ctx_phys;

    // Build Input Context + submit Address Device.
    const u32 mps0 = DefaultMaxPacketSize0(dev->speed);
    BuildAddressDeviceInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->port_num, dev->speed, mps0,
                                   dev->ep0_ring_phys);

    // Address Device TRB: param = input_ctx_phys, control extra =
    // (slot_id << 24). BSR (Block Set Address Request) bit 9 is 0 —
    // we want the controller to both enable the slot AND issue the
    // SET_ADDRESS request in one shot.
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeAddressDevice, u32(dev->input_ctx_phys), u32(dev->input_ctx_phys >> 32),
                                   0, u32(dev->slot_id) << 24);
    if (cmd_phys == 0)
        return false;
    u32 status = 0;
    u8 slot_out = 0;
    if (!WaitCmdCompletion(rt, cmd_phys, &status, &slot_out))
    {
        arch::SerialWrite("[xhci]   Address Device timed out for slot ");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite("\n");
        return false;
    }
    const u32 code = (status >> 24) & 0xFF;
    if (code != kCompletionCodeSuccess)
    {
        // xHCI Address Device command refused — device won't be
        // usable. Klog summary captures the completion code (pin
        // its hex value so the operator can look up the meaning),
        // serial keeps the rich completion-code-name + slot dump
        // for boot-time visibility.
        KLOG_ERROR_V("drivers/usb/xhci", "Address Device failed (completion code)", code);
        arch::SerialWrite("[xhci]   Address Device failed code=");
        arch::SerialWriteHex(code);
        arch::SerialWrite(" (");
        arch::SerialWrite(CompletionCodeName(code));
        arch::SerialWrite(") slot=");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite("\n");
        return false;
    }
    port.addressed = true;
    // Address Device published a slot context whose Context Entries
    // field names EP0 (DCI 1). Every later Configure Endpoint must
    // republish at least this much or it would disable EP0.
    dev->ctx_entries_high_water = 1;
    return true;
}


bool FetchDeviceDescriptor(Runtime& rt, PortRecord& port)
{
    DeviceState* dev = DeviceForSlot(port.slot_id);
    if (dev == nullptr)
        return false;

    for (u32 i = 0; i < kDeviceDescriptorBytes; ++i)
        dev->scratch_virt[i] = 0;

    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x80, kUsbReqGetDescriptor, kUsbDescriptorDevice, /*wIndex=*/0,
                     /*wLength=*/u16(kDeviceDescriptorBytes), "GET_DESCRIPTOR(Device)"))
        return false;

    const u8* d = dev->scratch_virt;
    port.max_packet_size_0 = d[7];
    port.vendor_id = u16(d[8]) | (u16(d[9]) << 8);
    port.product_id = u16(d[10]) | (u16(d[11]) << 8);
    port.device_class = d[4];
    port.device_subclass = d[5];
    port.device_protocol = d[6];
    port.descriptor_ok = true;
    dev->dev_class = port.device_class;
    dev->dev_subclass = port.device_subclass;
    return true;
}

// Fetch the Configuration descriptor in two phases: first the
// 9-byte header to learn wTotalLength, then the full
// wTotalLength-byte tree (capped by the scratch page size). Then
// parse for a HID boot keyboard. On success the port record is
// populated with hid_* fields.
bool FetchAndParseConfig(Runtime& rt, PortRecord& port)
{
    DeviceState* dev = DeviceForSlot(port.slot_id);
    if (dev == nullptr)
        return false;

    // Phase 1 — just the 9-byte header so we can read wTotalLength.
    for (u32 i = 0; i < kConfigDescriptorHeaderBytes; ++i)
        dev->scratch_virt[i] = 0;
    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x80, kUsbReqGetDescriptor, kUsbDescriptorConfig, /*wIndex=*/0,
                     /*wLength=*/u16(kConfigDescriptorHeaderBytes), "GET_DESCRIPTOR(Config,hdr)"))
        return false;
    const u16 total_len = u16(dev->scratch_virt[2]) | (u16(dev->scratch_virt[3]) << 8);
    if (total_len < kConfigDescriptorHeaderBytes)
        return false;

    // Phase 2 — full tree. Cap at the scratch page so a pathological
    // device (wTotalLength > 4 KiB) doesn't overflow.
    u16 want = total_len;
    if (want > mm::kPageSize)
        want = u16(mm::kPageSize);
    for (u32 i = 0; i < want; ++i)
        dev->scratch_virt[i] = 0;
    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x80, kUsbReqGetDescriptor, kUsbDescriptorConfig, /*wIndex=*/0,
                     /*wLength=*/want, "GET_DESCRIPTOR(Config,full)"))
        return false;
    port.config_desc_ok = true;
    port.config_desc_bytes = want;

    // Best-effort USB Audio Class (UAC 1.0/2.0) registration if the
    // configuration exposes an Audio Control + Audio Streaming function.
    (void)UsbAudioAttachFromConfig(port.slot_id, dev->scratch_virt, want);

    return ParseConfigForHidBoot(dev->scratch_virt, want, port);
}

// ---------------------------------------------------------------
// HID Boot Keyboard / Mouse — SET_CONFIGURATION, optional Report
// descriptor fetch, Configure Endpoint.


bool SetConfiguration(Runtime& rt, DeviceState* dev, u8 config_value)
{
    return DoControlNoData(rt, dev, /*bmRequestType=*/0x00, kUsbReqSetConfiguration, /*wValue=*/u16(config_value),
                           /*wIndex=*/0, "SET_CONFIGURATION");
}

// A composite device brings up several HID interfaces off ONE
// Configuration. SET_CONFIGURATION is a device-level request, so it
// must be issued exactly once — re-issuing it after endpoints are
// configured resets the device's interface state.
bool EnsureConfigured(Runtime& rt, DeviceState* dev, u8 config_value)
{
    if (dev == nullptr)
        return false;
    if (dev->config_set)
        return true;
    if (!SetConfiguration(rt, dev, config_value))
        return false;
    dev->config_set = true;
    return true;
}

// Claim the next free per-device HID endpoint record. Returns
// nullptr once kMaxHidInterfacesPerPort endpoints are already live.
HidEndpoint* AllocHidEndpoint(DeviceState* dev)
{
    if (dev == nullptr || dev->hid_ep_count >= kMaxHidInterfacesPerPort)
        return nullptr;
    HidEndpoint* ep = &dev->hid_eps[dev->hid_ep_count];
    ZeroBytes(ep, sizeof(HidEndpoint));
    ++dev->hid_ep_count;
    return ep;
}

// Give back an endpoint record whose bring-up failed. Only the most
// recently claimed record can be released — that is the only one a
// failing bring-up can own, and it keeps the array contiguous so the
// poll loop's `i < hid_ep_count` walk never sees a hole. Without
// this a declined gamepad candidate would burn a slot on every
// interface of a composite device.
void ReleaseHidEndpoint(DeviceState* dev, HidEndpoint* ep)
{
    if (dev == nullptr || ep == nullptr || dev->hid_ep_count == 0)
        return;
    if (ep != &dev->hid_eps[dev->hid_ep_count - 1])
        return;
    ZeroBytes(ep, sizeof(HidEndpoint));
    --dev->hid_ep_count;
}

bool FetchHidMouseReportLayout(Runtime& rt, DeviceState* dev, const HidInterfaceRecord& iface, HidEndpoint* ep)
{
    if (dev == nullptr || ep == nullptr || iface.kind != HidIfaceKind::BootMouse || iface.report_desc_length == 0)
        return false;

    u16 reportLen = iface.report_desc_length;
    if (reportLen > mm::kPageSize)
        reportLen = u16(mm::kPageSize);
    for (u32 i = 0; i < reportLen; ++i)
        dev->scratch_virt[i] = 0;

    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x81, kUsbReqGetDescriptor, u16(u16(kDescTypeReport) << 8),
                     u16(iface.interface_num), reportLen, "GET_DESCRIPTOR(HID Report)"))
        return false;

    hid::HidMouseLayout layout{};
    if (!hid::HidExtractMouseLayout(dev->scratch_virt, reportLen, &layout))
        return false;

    ep->mouse_layout = layout;
    ep->mouse_layout_valid = true;
    arch::SerialWrite("[xhci]   HID mouse report layout: iface=");
    arch::SerialWriteHex(iface.interface_num);
    arch::SerialWrite(" bytes=");
    arch::SerialWriteHex(reportLen);
    arch::SerialWrite(" report_bits=");
    arch::SerialWriteHex(layout.report_size_bits);
    arch::SerialWrite("\n");
    return true;
}


// Shared tail of every HID interrupt-IN bring-up (keyboard, mouse,
// gamepad): allocate the transfer ring + report buffer, build +
// submit the Configure Endpoint command, seed the first Normal TRB,
// mark the endpoint ready. `ep` is the per-interface endpoint record
// claimed by AllocHidEndpoint — a composite device runs several of
// these concurrently behind one slot, so nothing here may touch
// device-wide HID state. The per-controller polling task picks up
// from the primed TRB.
bool ConfigureHidInterruptIn(Runtime& rt, DeviceState* dev, HidEndpoint* ep, const HidInterfaceRecord& iface)
{
    if (dev == nullptr || ep == nullptr || iface.ep_addr == 0)
        return false;

    // Allocate the transfer ring + report buffer.
    mm::PhysAddr ring_phys = 0;
    void* ring_virt = nullptr;
    if (!AllocZeroPage(&ring_phys, &ring_virt))
        return false;
    mm::PhysAddr buf_phys = 0;
    void* buf_virt = nullptr;
    if (!AllocZeroPage(&buf_phys, &buf_virt))
        return false;

    ep->ring_phys = ring_phys;
    ep->ring = static_cast<Trb*>(ring_virt);
    ep->ring_slots = mm::kPageSize / sizeof(Trb);
    ep->ring_idx = 0;
    ep->ring_cycle = 1;
    Trb& link = ep->ring[ep->ring_slots - 1];
    link.param_lo = u32(ring_phys);
    link.param_hi = u32(ring_phys >> 32);
    link.status = 0;
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    ep->buf_phys = buf_phys;
    ep->buf_virt = static_cast<u8*>(buf_virt);
    ep->ep_addr = iface.ep_addr;
    ep->ep_xhci_idx = EndpointDci(iface.ep_addr);
    ep->ep_max_packet = iface.ep_max_packet;
    ep->is_mouse = (iface.kind == HidIfaceKind::BootMouse);

    // Configure Endpoint command — uses the command ring, not EP0.
    // Raise the slot's context-entries high-water first so adding a
    // low-DCI endpoint after a high-DCI one can't disable the latter.
    if (ep->ep_xhci_idx > dev->ctx_entries_high_water)
        dev->ctx_entries_high_water = ep->ep_xhci_idx;
    const u32 interval = HidXhciInterval(dev->speed, iface.ep_interval);
    BuildConfigureEndpointInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->port_num, dev->speed, ep->ep_xhci_idx,
                                       kEpTypeInterruptIn, iface.ep_max_packet, interval, ep->ring_phys,
                                       dev->ctx_entries_high_water);
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeConfigureEndpoint, u32(dev->input_ctx_phys),
                                   u32(dev->input_ctx_phys >> 32), 0, u32(dev->slot_id) << 24);
    if (cmd_phys == 0)
        return false;
    u32 cc = 0;
    u8 slot_out = 0;
    if (!WaitCmdCompletion(rt, cmd_phys, &cc, &slot_out))
    {
        arch::SerialWrite("[xhci]   Configure Endpoint timed out slot=");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite("\n");
        return false;
    }
    const u32 code = (cc >> 24) & 0xFF;
    if (code != kCompletionCodeSuccess)
    {
        KLOG_ERROR_V("drivers/usb/xhci", "Configure Endpoint failed (completion code)", code);
        arch::SerialWrite("[xhci]   Configure Endpoint failed code=");
        arch::SerialWriteHex(code);
        arch::SerialWrite(" (");
        arch::SerialWrite(CompletionCodeName(code));
        arch::SerialWrite(") slot=");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite(" ep=");
        arch::SerialWriteHex(iface.ep_addr);
        arch::SerialWrite("\n");
        return false;
    }

    // Seed the first Normal TRB + ring doorbell so the endpoint
    // has a TRB to fill when the device has something to report.
    const u64 trb_phys = HidEnqueueNormalTrb(ep, ep->buf_phys, ep->ep_max_packet);
    if (trb_phys == 0)
        return false;
    ep->outstanding_phys = trb_phys;
    for (u32 i = 0; i < 8; ++i)
        ep->prev[i] = 0;
    RingDoorbell(rt, dev->slot_id, ep->ep_xhci_idx);

    ep->ready = true;
    return true;
}

// Bring ONE HID Boot Keyboard / Mouse interface all the way up. The
// per-controller polling task picks up from ConfigureHidInterruptIn's
// primed TRB.
bool BringUpHidKeyboard(Runtime& rt, PortRecord& port, HidInterfaceRecord& iface)
{
    DeviceState* dev = DeviceForSlot(port.slot_id);
    if (dev == nullptr)
        return false;

    // SET_CONFIGURATION first so the HID interfaces are selected.
    // Idempotent: a composite calls this once per interface.
    if (!EnsureConfigured(rt, dev, port.hid_config_value))
        return false;

    HidEndpoint* ep = AllocHidEndpoint(dev);
    if (ep == nullptr)
    {
        arch::SerialWrite("[xhci]   HID endpoint table full, skipping iface=");
        arch::SerialWriteHex(iface.interface_num);
        arch::SerialWrite("\n");
        return false;
    }

    // Boot-protocol mice still work without a Report descriptor,
    // but high-DPI / extra-button devices need the layout-aware
    // path. Failure is non-fatal: the polling loop falls back to
    // HidMouseInjectN when mouse_layout_valid remains false.
    if (iface.kind == HidIfaceKind::BootMouse)
        (void)FetchHidMouseReportLayout(rt, dev, iface, ep);

    if (!ConfigureHidInterruptIn(rt, dev, ep, iface))
    {
        ReleaseHidEndpoint(dev, ep);
        return false;
    }
    iface.bound = true;
    return true;
}

// Fetch the gamepad candidate's Report descriptor and extract the
// per-field layout. Unlike the mouse path this is mandatory: the
// interface descriptor alone cannot confirm a report-protocol
// device is a gamepad, and there is no boot-protocol fallback to
// decode its reports with.
bool FetchHidGamepadLayout(Runtime& rt, DeviceState* dev, const HidInterfaceRecord& iface, input::HidGamepadLayout* out)
{
    if (dev == nullptr || iface.kind != HidIfaceKind::GamepadCandidate || iface.report_desc_length == 0)
        return false;

    u16 reportLen = iface.report_desc_length;
    if (reportLen > mm::kPageSize)
        reportLen = u16(mm::kPageSize);
    for (u32 i = 0; i < reportLen; ++i)
        dev->scratch_virt[i] = 0;

    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x81, kUsbReqGetDescriptor, u16(u16(kDescTypeReport) << 8),
                     u16(iface.interface_num), reportLen, "GET_DESCRIPTOR(HID Report, gamepad)"))
        return false;

    return input::GamepadExtractLayout(dev->scratch_virt, reportLen, out);
}

// Bring a report-protocol HID gamepad candidate up. Declining is
// normal — any non-boot HID interface (consumer control, digitizer)
// lands here as a candidate, and the Report-descriptor parse is the
// step that decides. Only a confirmed gamepad allocates rings or a
// drivers/input slot.
bool BringUpHidGamepad(Runtime& rt, PortRecord& port, HidInterfaceRecord& iface)
{
    DeviceState* dev = DeviceForSlot(port.slot_id);
    if (dev == nullptr)
        return false;

    // A candidate without an interrupt-IN endpoint can never feed
    // reports; decline before touching the endpoint machinery
    // (EndpointDci(0) would alias the invalid DCI 0).
    if (iface.ep_addr == 0)
        return false;

    // SET_CONFIGURATION first so the HID interfaces are selected.
    // Idempotent: a composite calls this once per interface.
    if (!EnsureConfigured(rt, dev, port.hid_config_value))
        return false;

    input::HidGamepadLayout layout{};
    if (!FetchHidGamepadLayout(rt, dev, iface, &layout))
    {
        arch::SerialWrite("[xhci]   HID gamepad candidate declined (report descriptor) port=");
        arch::SerialWriteHex(port.port_num);
        arch::SerialWrite(" iface=");
        arch::SerialWriteHex(iface.interface_num);
        arch::SerialWrite("\n");
        return false;
    }

    const u32 slot = input::GamepadConnect(&layout);
    if (slot >= input::kGamepadMaxSlots)
    {
        arch::SerialWrite("[xhci]   gamepad slot table full, skipping port ");
        arch::SerialWriteHex(port.port_num);
        arch::SerialWrite("\n");
        return false;
    }

    HidEndpoint* ep = AllocHidEndpoint(dev);
    if (ep == nullptr)
    {
        input::GamepadDisconnect(slot);
        arch::SerialWrite("[xhci]   HID endpoint table full, skipping iface=");
        arch::SerialWriteHex(iface.interface_num);
        arch::SerialWrite("\n");
        return false;
    }

    // Configure the optional interrupt-OUT (rumble) endpoint BEFORE
    // the interrupt-IN ring is primed: Configure Endpoint completion
    // waiting consumes the shared event ring, and a pad that reports
    // right after its IN TRB is queued would have that Transfer Event
    // stashed away from the poll task, wedging the endpoint. A failed
    // configure just means output reports use HID SET_REPORT on EP0.
    u8 rumble_out_ep = 0;
    if (iface.out_ep_addr != 0 && iface.out_ep_max_packet != 0)
    {
        const u8 out_interval = u8(HidXhciInterval(dev->speed, iface.out_ep_interval));
        if (XhciConfigureInterruptOutEndpoint(dev->slot_id, iface.out_ep_addr, iface.out_ep_max_packet, out_interval))
        {
            rumble_out_ep = iface.out_ep_addr;
        }
        else
        {
            arch::SerialWrite("[xhci]   interrupt-OUT configure failed, rumble falls back to SET_REPORT ep=");
            arch::SerialWriteHex(iface.out_ep_addr);
            arch::SerialWrite("\n");
        }
    }

    if (!ConfigureHidInterruptIn(rt, dev, ep, iface))
    {
        // Roll back the input-driver registration so the connected
        // mask never advertises a pad whose endpoint isn't feeding it,
        // and hand the endpoint record back so a sibling interface on
        // the same composite can still use it.
        ReleaseHidEndpoint(dev, ep);
        input::GamepadDisconnect(slot);
        return false;
    }

    ep->is_gamepad = true;
    ep->gamepad_slot = slot;
    iface.bound = true;

    // Rumble transport: the interface's interrupt-OUT endpoint when
    // one was configured above, HID SET_REPORT on EP0 otherwise. Either
    // way the pad gets a sink, because every HID class device must
    // accept SET_REPORT.
    ep->rumble.slot_id = dev->slot_id;
    ep->rumble.interface_num = iface.interface_num;
    ep->rumble.int_out_ep = rumble_out_ep;
    ep->rumble.report_id = layout.rumble_present ? layout.rumble_report_id : u8(0);
    ep->rumble.device_gen = __atomic_load_n(&dev->device_gen, __ATOMIC_ACQUIRE);
    __atomic_store_n(&ep->rumble.valid, true, __ATOMIC_RELEASE);
    (void)input::GamepadBindRumbleSink(slot, HidGamepadRumbleSink, &ep->rumble);
    arch::SerialWrite("[xhci]   gamepad rumble transport: ");
    arch::SerialWrite(ep->rumble.int_out_ep != 0 ? "interrupt-OUT ep=" : "SET_REPORT iface=");
    arch::SerialWriteHex(ep->rumble.int_out_ep != 0 ? ep->rumble.int_out_ep : iface.interface_num);
    arch::SerialWrite("\n");
    arch::SerialWrite("[xhci]   HID gamepad layout: iface=");
    arch::SerialWriteHex(iface.interface_num);
    arch::SerialWrite(" report_bits=");
    arch::SerialWriteHex(layout.report_size_bits);
    arch::SerialWrite(" buttons=");
    arch::SerialWriteHex(layout.button_count);
    arch::SerialWrite(" pad_slot=");
    arch::SerialWriteHex(slot);
    arch::SerialWrite("\n");
    return true;
}

} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::drivers::usb::xhci
{

namespace
{

constinit bool g_hotplug_primed[internal::kMaxControllers] = {};

void ClearPortRecord(PortRecord& rec, u8 port_num)
{
    internal::ZeroBytes(&rec, sizeof(rec));
    rec.port_num = port_num;
}

} // namespace

bool XhciPortDetach(u32 ctrlr_idx, u8 port_num)
{
    using namespace internal;
    if (ctrlr_idx >= g_controller_count || ctrlr_idx >= kMaxControllers)
        return false;
    if (port_num == 0u || port_num > kMaxXhciPortsPerController)
        return false;

    ControllerInfo& info = g_controllers[ctrlr_idx];
    Runtime& rt = g_poll_rt[ctrlr_idx];
    PortRecord& rec = info.ports[port_num - 1u];

    DeviceState* dev = nullptr;
    for (u32 i = 0u; i < kMaxDevicesTotal; ++i)
    {
        if (__atomic_load_n(&g_devices[i].in_use, __ATOMIC_ACQUIRE) && g_devices[i].ctrlr_idx == ctrlr_idx &&
            g_devices[i].port_num == port_num)
        {
            dev = &g_devices[i];
            break;
        }
    }

    if (dev == nullptr && !rec.connected && !rec.slot_ok)
        return false;

    const u8 slot_id = (dev != nullptr) ? dev->slot_id : rec.slot_id;
    if (dev != nullptr)
    {
        __atomic_store_n(&dev->gone, true, __ATOMIC_RELEASE);
        for (u32 e = 0u; e < kMaxHidInterfacesPerPort; ++e)
        {
            __atomic_store_n(&dev->hid_eps[e].rumble.valid, false, __ATOMIC_RELEASE);
            dev->hid_eps[e].ready = false;
            dev->hid_eps[e].outstanding_phys = 0u;
        }
        for (u32 e = 0u; e < dev->hid_ep_count && e < kMaxHidInterfacesPerPort; ++e)
        {
            if (dev->hid_eps[e].is_gamepad)
                drivers::input::GamepadDisconnect(dev->hid_eps[e].gamepad_slot);
        }
    }

    if (slot_id != 0u)
        (void)UsbAudioDetachSlot(slot_id);

    // Issue xHCI Disable Slot command when the controller is still online.
    if (slot_id != 0u && !XhciIsControllerGone(rt) && rt.cmd_ring != nullptr && slot_id <= rt.max_slots)
    {
        const u64 cmd_phys = SubmitCmd(rt, kTrbTypeDisableSlot, 0u, 0u, 0u, static_cast<u32>(slot_id) << 24u);
        if (cmd_phys != 0u)
        {
            u32 status = 0u;
            u8 slot_out = 0u;
            (void)WaitCmdCompletion(rt, cmd_phys, &status, &slot_out);
        }
        if (rt.dcbaa != nullptr)
            rt.dcbaa[slot_id] = 0u;
    }

    if (dev != nullptr)
        ResetDeviceState(*dev, /*keep_gone=*/false);

    if (rec.slot_ok && info.slots_enabled > 0u)
        --info.slots_enabled;
    for (u8 f = 0u; f < rec.hid_iface_count && f < kMaxHidInterfacesPerPort; ++f)
    {
        const HidInterfaceRecord& iface = rec.hid_ifaces[f];
        if (!iface.bound)
            continue;
        if (iface.kind == HidIfaceKind::BootKeyboard && info.hid_keyboards_bound > 0u)
            --info.hid_keyboards_bound;
        else if (iface.kind == HidIfaceKind::BootMouse && info.hid_mice_bound > 0u)
            --info.hid_mice_bound;
        else if (iface.kind == HidIfaceKind::GamepadCandidate && info.hid_gamepads_bound > 0u)
            --info.hid_gamepads_bound;
    }

    ClearPortRecord(rec, port_num);

    // Acknowledge PORTSC.CSC without disturbing PED/other RW1C bits.
    if (!XhciIsControllerGone(rt) && rt.op != nullptr)
    {
        const u64 portsc_off = 0x400u + static_cast<u64>(port_num - 1u) * 0x10u;
        const u32 portsc = ReadMmio32(rt.op, portsc_off);
        if (portsc != kXhciMmioGone && (portsc & kPortScCsc) != 0u)
            WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
    }

    KLOG_INFO_2V("drivers/usb/xhci", "port detached cleanly", "ctrlr", static_cast<u64>(ctrlr_idx), "port",
                 static_cast<u64>(port_num));
    return true;
}

bool XhciPortReattach(u32 ctrlr_idx, u8 port_num)
{
    using namespace internal;
    if (ctrlr_idx >= g_controller_count || ctrlr_idx >= kMaxControllers)
        return false;
    if (port_num == 0u || port_num > kMaxXhciPortsPerController)
        return false;

    ControllerInfo& info = g_controllers[ctrlr_idx];
    Runtime& rt = g_poll_rt[ctrlr_idx];
    if (!info.init_ok || XhciIsControllerGone(rt) || rt.op == nullptr)
        return false;
    if (XhciCheckControllerGone(rt, "hotplug-reattach"))
        return false;

    const u64 portsc_off = 0x400u + static_cast<u64>(port_num - 1u) * 0x10u;
    u32 portsc = ReadMmio32(rt.op, portsc_off);
    if (portsc == kXhciMmioGone)
    {
        XhciMarkControllerGone(rt, portsc, "hotplug-reattach");
        return false;
    }
    if ((portsc & kPortScCcs) == 0u)
        return false;

    // Acknowledge CSC before initiating port reset.
    if ((portsc & kPortScCsc) != 0u)
    {
        WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
        portsc = ReadMmio32(rt.op, portsc_off);
    }

    if ((portsc & kPortScPed) == 0u)
    {
        WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScPr);
        for (u64 j = 0u; j < 1'000'000u; ++j)
        {
            const u32 cur = ReadMmio32(rt.op, portsc_off);
            if (cur == kXhciMmioGone)
            {
                XhciMarkControllerGone(rt, cur, "hotplug-reset");
                return false;
            }
            if ((cur & kPortScPr) == 0u && (cur & kPortScPed) != 0u)
            {
                portsc = cur;
                break;
            }
            asm volatile("pause" : : : "memory");
        }
    }

    portsc = ReadMmio32(rt.op, portsc_off);
    if (portsc == kXhciMmioGone || (portsc & kPortScPed) == 0u)
        return false;

    PortRecord& rec = info.ports[port_num - 1u];
    ClearPortRecord(rec, port_num);

    // Enable Slot command before marking the port connected so a failed
    // EnableSlot leaves the port cleanly detached for subsequent hotplug retry.
    const u64 cmd_p = SubmitCmd(rt, kTrbTypeEnableSlot, 0u, 0u, 0u, 0u);
    u32 cs = 0u;
    u8 slot_id = 0u;
    if (cmd_p == 0u || !WaitCmdCompletion(rt, cmd_p, &cs, &slot_id))
        return false;
    const u32 code = (cs >> 24u) & 0xFFu;
    if (code != kCompletionCodeSuccess || slot_id == 0u || slot_id > info.max_slots)
        return false;

    rec.connected = true;
    rec.reset_ok = true;
    rec.portsc_at_scan = portsc;
    rec.speed = static_cast<u8>((portsc >> 10u) & 0xFu);
    rec.slot_ok = true;
    rec.slot_id = slot_id;
    ++info.slots_enabled;

    if (!AddressDevice(rt, rec))
    {
        (void)XhciPortDetach(ctrlr_idx, port_num);
        return false;
    }
    ++info.devices_addressed;

    if (!FetchDeviceDescriptor(rt, rec))
    {
        (void)XhciPortDetach(ctrlr_idx, port_num);
        return false;
    }
    ++info.descriptors_fetched;

    if (FetchAndParseConfig(rt, rec))
        ++info.configs_parsed;

    for (u8 f = 0u; f < rec.hid_iface_count && f < kMaxHidInterfacesPerPort; ++f)
    {
        HidInterfaceRecord& iface = rec.hid_ifaces[f];
        if (iface.kind == HidIfaceKind::None)
            continue;
        const bool is_pad = (iface.kind == HidIfaceKind::GamepadCandidate);
        const bool bound = is_pad ? BringUpHidGamepad(rt, rec, iface) : BringUpHidKeyboard(rt, rec, iface);
        if (!bound)
            continue;
        if (iface.kind == HidIfaceKind::BootKeyboard)
            ++info.hid_keyboards_bound;
        else if (iface.kind == HidIfaceKind::BootMouse)
            ++info.hid_mice_bound;
        else if (iface.kind == HidIfaceKind::GamepadCandidate)
            ++info.hid_gamepads_bound;
    }

    KLOG_INFO_2V("drivers/usb/xhci", "port re-attached online", "port", static_cast<u64>(port_num), "slot",
                 static_cast<u64>(rec.slot_id));
    return true;
}

void XhciHotplugPoll()
{
    using namespace internal;
    for (u32 c = 0u; c < g_controller_count && c < kMaxControllers; ++c)
    {
        ControllerInfo& info = g_controllers[c];
        Runtime& rt = g_poll_rt[c];
        if (!info.init_ok || XhciIsControllerGone(rt) || rt.op == nullptr)
            continue;
        if (XhciCheckControllerGone(rt, "hotplug-poll"))
            continue;

        const bool first_poll = !g_hotplug_primed[c];
        g_hotplug_primed[c] = true;

        const u8 ports_to_scan = (info.max_ports < kMaxXhciPortsPerController)
                                     ? info.max_ports
                                     : static_cast<u8>(kMaxXhciPortsPerController);
        for (u8 p = 0u; p < ports_to_scan; ++p)
        {
            const u64 portsc_off = 0x400u + static_cast<u64>(p) * 0x10u;
            const u32 portsc = ReadMmio32(rt.op, portsc_off);
            if (portsc == kXhciMmioGone)
            {
                XhciMarkControllerGone(rt, portsc, "hotplug-portsc");
                break;
            }
            const PortRecord& rec = info.ports[p];
            const bool had_device = rec.connected || rec.slot_ok;

            // On the first hotplug poll after boot, clear any initial power-on
            // CSC latch on already-enumerated devices without detaching them so
            // boot-time QEMU USB HID stays completely undisturbed.
            if (first_poll && had_device && (portsc & kPortScCcs) != 0u)
            {
                if ((portsc & kPortScCsc) != 0u)
                    WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
                continue;
            }

            const XhciHotplugAction action = XhciEvaluatePortHotplug(had_device, portsc);
            if (action == XhciHotplugAction::Detach)
            {
                (void)XhciPortDetach(c, static_cast<u8>(p + 1u));
            }
            else if (action == XhciHotplugAction::Reattach)
            {
                (void)XhciPortReattach(c, static_cast<u8>(p + 1u));
            }
            else if (action == XhciHotplugAction::DetachThenReattach)
            {
                (void)XhciPortDetach(c, static_cast<u8>(p + 1u));
                (void)XhciPortReattach(c, static_cast<u8>(p + 1u));
            }
            else if ((portsc & kPortScCsc) != 0u)
            {
                WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
            }
        }
    }
}

} // namespace duetos::drivers::usb::xhci
