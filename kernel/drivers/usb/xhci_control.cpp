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
 * EP0 ring and waits for the transfer to end (RunControlTransfer).
 *
 * A STALL, another error or a timeout leaves EP0 Halted or still busy with
 * the old TRBs. The helper that saw it recovers the endpoint before it
 * returns; when that fails too, the next transfer tries again first.
 * Caller holds the EP0 claim (Ep0Scope, or enumeration).
 */

#include "arch/x86_64/serial.h"
#include "drivers/usb/xhci_internal.h"

namespace duetos::drivers::usb::xhci::internal
{

namespace
{

constexpr u64 kControlPolls = 4'000'000;

// The TRBs of one control transfer; data is 0 without a data stage.
struct ControlTrbs
{
    u64 setup;
    u64 data;
    u64 status;
};

struct ControlEnd
{
    u32 code;     // completion code, 0 = no event came
    u32 residual; // data bytes not transferred
};

void DropControlEvents(const ControlTrbs& trbs)
{
    (void)TrbEventCacheTake(trbs.setup, nullptr, nullptr, nullptr);
    (void)TrbEventCacheTake(trbs.data, nullptr, nullptr, nullptr); // 0 is never parked
    (void)TrbEventCacheTake(trbs.status, nullptr, nullptr, nullptr);
}

// Take a parked event of the data stage. True when it ends the transfer: a
// short or complete data stage is still followed by the status stage.
bool TakeDataEvent(const ControlTrbs& trbs, ControlEnd* end)
{
    u32 code = 0;
    u32 residual = 0;
    if (trbs.data == 0 || !TrbEventCacheTake(trbs.data, &code, &residual, nullptr))
        return false;
    if (code == kCompletionCodeSuccess || code == kCompletionCodeShortPacket)
    {
        end->residual = residual;
        return false;
    }
    end->code = code;
    return true;
}

// Wait until the transfer ends: with the event of the Status TRB, or with an
// error on any of the three, which the controller reports on the TRB it was
// executing. Gives up early when the device or the controller is gone; the
// teardown waits for us.
ControlEnd WaitControlEnd(Runtime& rt, const DeviceState& dev, const ControlTrbs& trbs)
{
    ControlEnd end{};
    if (XhciIsControllerGone(rt) || rt.evt_ring == nullptr || rt.evt_slots == 0)
        return end;
    for (u64 i = 0; i < kControlPolls; ++i)
    {
        if (TakeDataEvent(trbs, &end) || TrbEventCacheTake(trbs.setup, &end.code, nullptr, nullptr))
            return end;
        u32 code = 0;
        if (TrbEventCacheTake(trbs.status, &code, nullptr, nullptr))
        {
            // The data event is older, so it is parked by now even if another
            // consumer popped both since the look above.
            if (!TakeDataEvent(trbs, &end))
                end.code = code;
            return end;
        }
        // Without a claim every event is parked, ours included.
        if (EventRingPopRouted(rt, nullptr, nullptr, nullptr) == EventRouteResult::Empty)
        {
            if (XhciIsDeviceGone(dev) || XhciCheckControllerGone(rt, "control-wait"))
                return end;
            CpuRelax();
        }
    }
    return end;
}

// Hand the enqueued TRBs to the controller and see the transfer through.
bool RunControlTransfer(Runtime& rt, DeviceState* dev, const ControlTrbs& trbs, const char* kind, const char* diag,
                        ControlEnd* out_end)
{
    // EP0 TRB slots are reused once the ring wraps: drop any orphan
    // completion an earlier transfer left for these addresses.
    DropControlEvents(trbs);
    RingDoorbell(rt, dev->slot_id, 1);
    const ControlEnd end = WaitControlEnd(rt, *dev, trbs);
    if (out_end != nullptr)
        *out_end = end;
    if (end.code == kCompletionCodeSuccess)
        return true;

    arch::SerialWrite("[xhci]   ");
    arch::SerialWrite(kind);
    arch::SerialWrite(diag);
    if (end.code == 0)
    {
        arch::SerialWrite(XhciIsDeviceGone(*dev) ? " ended: device gone" : " timed out");
    }
    else
    {
        arch::SerialWrite(" failed code=");
        arch::SerialWriteHex(end.code);
        arch::SerialWrite(" (");
        arch::SerialWrite(CompletionCodeName(end.code));
        arch::SerialWrite(")");
    }
    arch::SerialWrite(" slot=");
    arch::SerialWriteHex(dev->slot_id);
    arch::SerialWrite("\n");

    (void)RecoverControlEndpoint(rt, dev);
    DropControlEvents(trbs); // Stop Endpoint reports the TRB it interrupted
    return false;
}

// False when an earlier failure still blocks EP0.
bool ControlEndpointReady(Runtime& rt, DeviceState* dev)
{
    return !dev->ep0_recovery_needed || RecoverControlEndpoint(rt, dev);
}

} // namespace

// Generic USB control-IN transfer on EP0. Builds a three-TRB chain
// (Setup / Data / Status) and runs it.
//
// The Data Stage TRB carries ISP: when the device answers with fewer
// than wLength bytes the controller posts a Short Packet Transfer
// Event for the Data TRB (residual = bytes not transferred) and then
// still runs the Status Stage.
//
// bmRequestType / bRequest / wValue / wIndex / wLength map to the
// USB 2.0 §9.3 Setup Packet. Direction bit is expected to be IN
// (bmRequestType & 0x80).
bool DoControlInActual(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                       u16 wLength, const char* diag, u16* out_actual)
{
    if (out_actual != nullptr)
        *out_actual = 0;
    if (!ControlEndpointReady(rt, dev))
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
    if (data_phys == 0 || status_phys == 0)
        return false;

    ControlEnd end{};
    if (!RunControlTransfer(rt, dev, {setup_phys, data_phys, status_phys}, "control-IN ", diag, &end))
        return false;
    if (out_actual != nullptr)
        *out_actual = end.residual >= wLength ? u16(0) : u16(wLength - end.residual);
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
    if (!ControlEndpointReady(rt, dev))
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
    if (status_phys == 0)
        return false;

    return RunControlTransfer(rt, dev, {setup_phys, 0, status_phys}, "control-NoData ", diag, nullptr);
}

bool ControlOutWithData(Runtime& rt, DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex,
                        const void* buf, u16 len, const char* diag, u32* out_code)
{
    if (out_code != nullptr)
        *out_code = 0;
    if (!ControlEndpointReady(rt, dev))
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
    if (status_phys == 0)
        return false;
    ControlEnd end{};
    const bool ok = RunControlTransfer(rt, dev, {setup_phys, data_phys, status_phys}, "control-OUT ", diag, &end);
    if (out_code != nullptr)
        *out_code = end.code;
    return ok;
}

} // namespace duetos::drivers::usb::xhci::internal
