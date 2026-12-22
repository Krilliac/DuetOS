/*
 * DuetOS — xHCI driver: control-EP0 transfer helpers.
 *
 * Sibling TU. Houses the building blocks that every control
 * transfer on a device's default endpoint goes through:
 *
 *   DoControlInActual   — IN data stage, reports the bytes received
 *   DoControlIn         — the same, for callers that ignore the length
 *   DoControlNoData     — no data stage, SET_CONFIGURATION / SET_IDLE
 *   ControlOutWithData  — OUT with optional payload, class-specific
 *
 * Each function takes a Runtime + DeviceState* — both internal::
 * types — and a USB Setup Packet's worth of fields, then enqueues
 * the canonical Setup / Data / Status TRB chain on the device's
 * EP0 ring and waits for the transfer to end. A transfer that fails
 * or is never answered leaves EP0 recovered (Ep0Recover), so it does
 * not take the device's later transfers with it.
 *
 * The caller owns EP0 and the scratch page: enumeration until
 * DeviceState::enumerated is set, the Ep0Scope holder afterwards.
 */

#include "arch/x86_64/serial.h"
#include "drivers/usb/xhci_internal.h"

namespace duetos::drivers::usb::xhci::internal
{

namespace
{

// Before anything is queued: is it worth asking this device, and is EP0 ours?
bool Ep0Ready(Runtime& rt, DeviceState& dev)
{
    if (XhciIsDeviceGone(dev) || Ep0GivenUp(dev))
        return false;
    return !dev.ep0_recover_pending || Ep0Recover(rt, dev);
}

void DropControlTdEvents(const ControlTd& td)
{
    (void)TrbEventCacheTake(td.setup, nullptr, nullptr, nullptr);
    if (td.data != 0)
        (void)TrbEventCacheTake(td.data, nullptr, nullptr, nullptr);
    (void)TrbEventCacheTake(td.status, nullptr, nullptr, nullptr);
}

// Ring the doorbell for a queued control TD and see it through. False after a
// failed, unanswered or aborted transfer; EP0 is then usable again unless the
// device is gone (or ep0_recover_pending says otherwise).
bool RunControlTd(Runtime& rt, DeviceState& dev, const ControlTd& td, const char* kind, const char* diag,
                  ControlTdResult* out)
{
    // EP0 TRB slots are reused once the ring wraps: drop any orphan
    // completion an earlier transfer left at these addresses so it can't be
    // mistaken for this transfer's.
    DropControlTdEvents(td);

    RingDoorbell(rt, dev.slot_id, 1);

    const ControlWait wait = WaitControlTd(rt, dev, td, 4'000'000, out);
    if (wait == ControlWait::Completed && out->code == kCompletionCodeSuccess)
        return true;

    arch::SerialWrite("[xhci]   ");
    arch::SerialWrite(kind);
    arch::SerialWrite(" ");
    arch::SerialWrite(diag);
    if (wait == ControlWait::Completed)
    {
        arch::SerialWrite(" failed code=");
        arch::SerialWriteHex(out->code);
        arch::SerialWrite(" (");
        arch::SerialWrite(CompletionCodeName(out->code));
        arch::SerialWrite(")");
    }
    else
    {
        arch::SerialWrite(wait == ControlWait::TimedOut ? " timed out" : " aborted, device gone");
    }
    arch::SerialWrite(" slot=");
    arch::SerialWriteHex(dev.slot_id);
    arch::SerialWrite("\n");

    // The detach path disables the slot of a device that is gone.
    if (wait == ControlWait::Aborted)
        return false;
    if (wait == ControlWait::TimedOut)
        ++dev.ep0_timeouts;
    (void)Ep0Recover(rt, dev);
    DropControlTdEvents(td); // Stop Endpoint posts one for the abandoned TD
    return false;
}

} // namespace

// Generic USB control-IN transfer on EP0. Builds a three-TRB chain
// (Setup / Data / Status) and runs it.
//
// The Data Stage TRB carries ISP: when the device answers with fewer
// than wLength bytes the controller posts a Short Packet Transfer
// Event for the Data TRB (residual = bytes not transferred) and then
// still runs the Status Stage; WaitControlTd collects both.
//
// bmRequestType / bRequest / wValue / wIndex / wLength map to the
// USB 2.0 §9.3 Setup Packet. Direction bit is expected to be IN
// (bmRequestType & 0x80).
bool DoControlInActual(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                       u16 wLength, const char* diag, u16* out_actual)
{
    if (out_actual != nullptr)
        *out_actual = 0;
    if (!Ep0Ready(rt, *dev))
        return false;
    const u32 setup_lo = u32(bmRequestType) | (u32(bRequest) << 8) | (u32(wValue) << 16);
    const u32 setup_hi = u32(wIndex) | (u32(wLength) << 16);
    const u32 setup_status = 8u;
    const u32 setup_ctl = (kTransferTypeInData << 16) | kTrbCtlIdt;
    const u64 setup_phys =
        EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx, dev->ep0_cycle,
                       kTrbTypeSetupStage, setup_lo, setup_hi, setup_status, setup_ctl);

    const u64 data_phys = EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx,
                                         dev->ep0_cycle, kTrbTypeDataStage, u32(dev->scratch_phys),
                                         u32(dev->scratch_phys >> 32), wLength, kTrbCtlDirIn | kTrbCtlIsp);

    const u64 status_phys = EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx,
                                           dev->ep0_cycle, kTrbTypeStatusStage, 0, 0, 0, kTrbCtlIoc);
    if (setup_phys == 0 || data_phys == 0 || status_phys == 0)
        return false;

    ControlTdResult result{};
    if (!RunControlTd(rt, *dev, ControlTd{setup_phys, data_phys, status_phys}, "control-IN", diag, &result))
        return false;
    u16 actual = wLength;
    if (result.data_event)
        actual = result.data_residual >= wLength ? u16(0) : u16(wLength - result.data_residual);
    if (out_actual != nullptr)
        *out_actual = actual;
    return true;
}

bool DoControlIn(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, u16 wLength,
                 const char* diag)
{
    return DoControlInActual(rt, dev, bmRequestType, bRequest, wValue, wIndex, wLength, diag, nullptr);
}

// Generic USB control transfer with NO data stage. Used by
// SET_CONFIGURATION + HID class-specific SET_PROTOCOL / SET_IDLE.
// bmRequestType is HOST-to-device (bit 7 = 0). The status stage
// for a no-data control transfer travels in the IN direction
// (opposite of what would have been the data direction, which
// for host-to-device is OUT — so status is IN).
bool DoControlNoData(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                     const char* diag)
{
    if (!Ep0Ready(rt, *dev))
        return false;
    const u32 setup_lo = u32(bmRequestType) | (u32(bRequest) << 8) | (u32(wValue) << 16);
    const u32 setup_hi = u32(wIndex); // wLength = 0 for no-data transfer
    const u32 setup_status = 8u;
    const u32 setup_ctl = (kTransferTypeNoData << 16) | kTrbCtlIdt;
    const u64 setup_phys =
        EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx, dev->ep0_cycle,
                       kTrbTypeSetupStage, setup_lo, setup_hi, setup_status, setup_ctl);

    // Status Stage IN (direction opposite of implied OUT data), IOC=1.
    const u64 status_phys = EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx,
                                           dev->ep0_cycle, kTrbTypeStatusStage, 0, 0, 0, kTrbCtlIoc | kTrbCtlDirIn);
    if (setup_phys == 0 || status_phys == 0)
        return false;

    ControlTdResult result{};
    return RunControlTd(rt, *dev, ControlTd{setup_phys, 0, status_phys}, "control-NoData", diag, &result);
}

bool ControlOutWithData(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                        const void* buf, u16 len, const char* diag, u32* out_code)
{
    if (out_code != nullptr)
        *out_code = 0;
    if (!Ep0Ready(rt, *dev))
        return false;
    // bmRequestType bit 7 must be 0 (host-to-device).
    const u32 setup_lo = u32(bmRequestType) | (u32(bRequest) << 8) | (u32(wValue) << 16);
    const u32 setup_hi = u32(wIndex) | (u32(len) << 16);
    const u32 setup_status = 8u;
    const bool has_data = buf != nullptr && len > 0;
    const u32 transfer_type = has_data ? kTransferTypeOutData : kTransferTypeNoData;
    const u32 setup_ctl = (transfer_type << 16) | kTrbCtlIdt;

    const u64 setup_phys =
        EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx, dev->ep0_cycle,
                       kTrbTypeSetupStage, setup_lo, setup_hi, setup_status, setup_ctl);

    u64 data_phys = 0;
    if (has_data)
    {
        // Copy payload into the device's scratch page for DMA.
        const auto* src = static_cast<const u8*>(buf);
        for (u16 i = 0; i < len; ++i)
            dev->scratch_virt[i] = src[i];
        data_phys =
            EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx, dev->ep0_cycle,
                           kTrbTypeDataStage, u32(dev->scratch_phys), u32(dev->scratch_phys >> 32), len, /*ctl=*/0);
    }

    // Status stage IN (opposite of OUT data), IOC=1.
    const u64 status_phys = EnqueueRingTrb(dev->ep0_ring, dev->ep0_ring_phys, dev->ep0_slots, dev->ep0_idx,
                                           dev->ep0_cycle, kTrbTypeStatusStage, 0, 0, 0, kTrbCtlIoc | kTrbCtlDirIn);
    if (setup_phys == 0 || status_phys == 0 || (has_data && data_phys == 0))
        return false;

    ControlTdResult result{};
    const bool ok = RunControlTd(rt, *dev, ControlTd{setup_phys, data_phys, status_phys}, "control-OUT", diag, &result);
    if (out_code != nullptr)
        *out_code = result.code;
    return ok;
}

} // namespace duetos::drivers::usb::xhci::internal
