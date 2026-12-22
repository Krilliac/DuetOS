/*
 * DuetOS — xHCI driver: HID input translation.
 *
 * Sibling TU to xhci.cpp / xhci_complete.cpp. Houses the boot-
 * protocol HID translation layer that lifts USB HID Keyboard/Keypad
 * page usages and boot-mouse reports into the kernel's PS/2-shaped
 * input queues so the shell + window manager don't care whether
 * the device behind a key event is on the USB bus or the legacy
 * 8042 controller.
 *
 * No xHCI controller / TRB / Runtime state is touched here — the
 * functions take already-decoded report bytes from HidPollEntry
 * over in xhci.cpp. Cross-TU surface lives in xhci_internal.h.
 */

#include "drivers/input/hid_keyboard.h"
#include "drivers/input/keyboard_leds.h"
#include "drivers/input/pointer_abs.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/xhci_internal.h"

namespace duetos::drivers::usb::xhci::internal
{

using namespace duetos::drivers::input;
// Decode a HID mouse report and inject one MousePacket. Reports
// come in every poll even when nothing moves; we do NOT filter
// zero-motion reports so a driver looking for button edges still
// sees the right stream.
//
// Layouts handled (the common forms a USB-HID mouse uses without
// negotiating SetProtocol — the host gets whichever the device
// powers up in):
//   - 3 bytes (boot protocol):
//       byte 0 = buttons (bit 0 = left, 1 = right, 2 = middle)
//       byte 1 = signed dx
//       byte 2 = signed dy
//   - 4 bytes (extended boot, the most common wheel-mouse layout):
//       same as 3-byte + byte 3 = signed wheel ticks
//   - 5+ bytes (extended boot + side buttons / tilt):
//       byte 0 also exposes bits 3 = button4, 4 = button5
//       byte 3 = wheel, byte 4 ignored (horizontal tilt — no
//       MousePacket field for it yet)
//
// Reports of zero length or smaller than 3 bytes are dropped.
// Reports longer than 8 bytes are clamped to 8 (typical interrupt
// IN endpoint max for a HID mouse — anything bigger is a
// non-standard layout we won't decode without the report descriptor
// parser landing field-level offsets).
void HidMouseInjectN(const u8* report, u32 len)
{
    using namespace duetos::drivers::input;
    if (report == nullptr || len < 3)
        return;
    if (len > 8)
        len = 8;
    MousePacket p{};
    p.buttons = 0;
    if (report[0] & 0x01)
        p.buttons |= kMouseButtonLeft;
    if (report[0] & 0x02)
        p.buttons |= kMouseButtonRight;
    if (report[0] & 0x04)
        p.buttons |= kMouseButtonMiddle;
    if (len >= 4)
    {
        if (report[0] & 0x08)
            p.buttons |= kMouseButton4;
        if (report[0] & 0x10)
            p.buttons |= kMouseButton5;
    }
    p.dx = static_cast<i32>(static_cast<i8>(report[1]));
    p.dy = static_cast<i32>(static_cast<i8>(report[2]));
    if (len >= 4)
        p.dz = static_cast<i32>(static_cast<i8>(report[3]));
    MouseInjectPacket(p);
}

void HidMouseInject(const u8 report[3])
{
    HidMouseInjectN(report, 3);
}

namespace
{

constexpr XhciMouseFieldSpec ToMouseFieldSpec(const hid::HidMouseField& f)
{
    XhciMouseFieldSpec spec{};
    spec.present = f.present;
    spec.is_signed = f.is_signed;
    spec.bit_size = f.bit_size;
    spec.bit_offset = f.bit_offset;
    return spec;
}

// Position of an absolute axis, normalised to the screen. False when the
// report is too short to hold the field or carries the null state: neither is
// a position, and reading it as 0 would throw the cursor into the corner.
bool ReadAbsoluteAxis(const hid::HidMouseField& f, i32 value, u32 payload_len, u16* out)
{
    if (u64{f.bit_offset} + f.bit_size > u64{payload_len} * 8u)
        return false;
    const i64 raw = f.is_signed ? i64{value} : i64{static_cast<u32>(value)};
    return input::PointerAbsNormalize(raw, f.logical_min, f.logical_max, out);
}

bool UsageListContains(const u8* list, u8 count, u8 usage)
{
    for (u8 i = 0u; i < count; ++i)
    {
        if (list[i] == usage)
            return true;
    }
    return false;
}

} // namespace

void HidMouseInjectWithLayout(const u8* report, u32 len, const void* layout_opaque)
{
    using namespace duetos::drivers::input;
    if (report == nullptr || layout_opaque == nullptr || len == 0u)
        return;
    const auto* layout = static_cast<const hid::HidMouseLayout*>(layout_opaque);
    if (!layout->valid)
        return;

    const XhciDecodedMouseReport decoded = XhciDecodeMouseReport(
        report, len, layout->report_id, ToMouseFieldSpec(layout->buttons), ToMouseFieldSpec(layout->x),
        ToMouseFieldSpec(layout->y), ToMouseFieldSpec(layout->wheel), ToMouseFieldSpec(layout->h_tilt));
    if (!decoded.valid)
        return;

    MousePacket p{};
    p.buttons = 0u;
    if ((decoded.buttons_5bit & 0x01u) != 0u)
        p.buttons |= kMouseButtonLeft;
    if ((decoded.buttons_5bit & 0x02u) != 0u)
        p.buttons |= kMouseButtonRight;
    if ((decoded.buttons_5bit & 0x04u) != 0u)
        p.buttons |= kMouseButtonMiddle;
    if ((decoded.buttons_5bit & 0x08u) != 0u)
        p.buttons |= kMouseButton4;
    if ((decoded.buttons_5bit & 0x10u) != 0u)
        p.buttons |= kMouseButton5;
    if (layout->x.is_absolute || layout->y.is_absolute)
    {
        // Tablet or touch screen. dx / dy stay 0: the reader moves the cursor
        // to the position. A device with only one absolute axis has no usable
        // position and keeps its buttons and wheel.
        const u32 clamped = (len > kXhciMaxHidMouseReportBytes) ? kXhciMaxHidMouseReportBytes : len;
        const u32 payload = clamped - ((layout->report_id != 0u) ? 1u : 0u);
        u16 ax = 0;
        u16 ay = 0;
        if (layout->x.is_absolute && layout->y.is_absolute && ReadAbsoluteAxis(layout->x, decoded.dx, payload, &ax) &&
            ReadAbsoluteAxis(layout->y, decoded.dy, payload, &ay))
        {
            p.absolute = true;
            p.abs_x = ax;
            p.abs_y = ay;
        }
    }
    else
    {
        p.dx = decoded.dx;
        p.dy = decoded.dy;
    }
    p.dz = decoded.dz;
    // AC Pan (`decoded.ac_pan`) is decoded and validated cleanly by
    // XhciDecodeMouseReport; MousePacket currently carries vertical Z only.
    MouseInjectPacket(p);
}

// drivers/input GamepadRumbleWriteFn for xHCI-attached gamepads. The
// ctx is the HidRumbleTransport the bring-up path filled in; valid is
// checked with acquire before and after snapshotting the fields, and
// XhciSendHidOutputReportByToken verifies the controller-qualified
// device_token against the live DeviceState (with legacy slot_id+gen
// fallback only when device_token == 0) so teardown or reuse fails fast.
bool HidGamepadRumbleSink(void* ctx, const u8* report, u32 len)
{
    const auto* t = static_cast<const HidRumbleTransport*>(ctx);
    if (t == nullptr || report == nullptr || len == 0)
        return false;
    if (!__atomic_load_n(&t->valid, __ATOMIC_ACQUIRE))
        return false;
    const u8 slot_id = t->slot_id;
    const u8 interface_num = t->interface_num;
    const u8 int_out_ep = t->int_out_ep;
    const u8 report_id = t->report_id;
    const u32 device_gen = t->device_gen;
    const u64 device_token = t->device_token;
    if (!__atomic_load_n(&t->valid, __ATOMIC_ACQUIRE) || device_gen == 0)
        return false;
    if (device_token != 0u)
        return XhciSendHidOutputReportByToken(device_token, interface_num, int_out_ep, report_id, report, len);
    return XhciSendHidOutputReportChecked(slot_id, device_gen, interface_num, int_out_ep, report_id, report, len);
}

// Boot-protocol keyboard report diffing lives in the transport-neutral
// input layer (drivers/input/hid_keyboard) so the USB and Bluetooth HID
// paths share one usage→KeyEvent table and one ErrorRollOver rule.
void HidKeyboardReportInject(HidEndpoint& ep, const u8* report, u32 len)
{
    using namespace duetos::drivers::input;
    if (report == nullptr || len < 8u)
        return;

    if (!ep.is_nkro_kbd && !ep.kbd_has_report_id && len == 8u)
    {
        u8 curr[8] = {};
        for (u32 b = 0u; b < 8u; ++b)
            curr[b] = report[b];
        // ErrorRollOver reports inject nothing and do not replace ep.prev.
        HidKeyboardBootReportStep(ep.prev, curr, &ep.held_keys);
        return;
    }

    XhciNkroDecodeResult decoded{};
    if (!XhciDecodeKeyboardReport(report, len, ep.kbd_has_report_id, ep.kbd_report_id, &decoded) || !decoded.valid)
        return;
    if (decoded.rollover_error)
        return;

    if (decoded.modifiers != ep.prev_nkro_mod)
    {
        HidKeyboardDeliverEvent(HidKeyboardMakeEvent(0u, decoded.modifiers, false));
    }

    for (u8 i = 0u; i < ep.prev_nkro_count; ++i)
    {
        const u8 usage = ep.prev_nkro_usages[i];
        if (UsageListContains(decoded.usages, decoded.usage_count, usage))
            continue;
        const KeyEvent ev = HidKeyboardKeyEvent(&ep.held_keys, usage, decoded.modifiers, true);
        if (ev.code != kKeyNone)
            HidKeyboardDeliverEvent(ev);
    }

    for (u8 i = 0u; i < decoded.usage_count; ++i)
    {
        const u8 usage = decoded.usages[i];
        if (UsageListContains(ep.prev_nkro_usages, ep.prev_nkro_count, usage))
            continue;
        const KeyEvent ev = HidKeyboardKeyEvent(&ep.held_keys, usage, decoded.modifiers, false);
        if (ev.code != kKeyNone)
            HidKeyboardDeliverEvent(ev);
    }

    ep.prev_nkro_mod = decoded.modifiers;
    ep.prev_nkro_count = decoded.usage_count;
    for (u8 i = 0u; i < decoded.usage_count; ++i)
        ep.prev_nkro_usages[i] = decoded.usages[i];
}

void HidKeyboardReleaseAll(HidEndpoint& ep)
{
    using namespace duetos::drivers::input;
    const u8 none_held[8] = {};
    HidKeyboardBootReportStep(ep.prev, none_held, &ep.held_keys); // no events when nothing was held

    if (ep.prev_nkro_mod != 0u)
        HidKeyboardDeliverEvent(HidKeyboardMakeEvent(0u, 0u, false));
    for (u8 i = 0u; i < ep.prev_nkro_count; ++i)
    {
        const KeyEvent ev = HidKeyboardKeyEvent(&ep.held_keys, ep.prev_nkro_usages[i], 0u, true);
        if (ev.code != kKeyNone)
            HidKeyboardDeliverEvent(ev);
    }
    ep.prev_nkro_mod = 0u;
    ep.prev_nkro_count = 0u;
}

} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::drivers::usb::xhci
{

bool XhciKeyboardsSetLeds(u8 mask)
{
    using namespace internal;
    const bool caps = (mask & input::kHidLedCapsLock) != 0u;
    bool all_ok = true;
    for (u32 i = 0u; i < kMaxDevicesTotal; ++i)
    {
        const u64 token = XhciMakeDeviceToken(i, __atomic_load_n(&g_devices[i].device_gen, __ATOMIC_ACQUIRE));
        for (u32 k = 0u; k < kMaxHidInterfacesPerPort; ++k)
        {
            // Copied under the pin; the send takes its own.
            u8 iface = 0u;
            HidKeyboardLight light{};
            {
                DeviceOpScope pin(DeviceOpAcquireByToken(token));
                const DeviceState* dev = pin.Get();
                if (dev == nullptr || !XhciIsEnumerated(*dev)) // XhciEnumerationFinished asks again
                    break;
                const HidEndpoint& ep = dev->hid_eps[k];
                if (!ep.ready || ep.is_mouse || ep.is_gamepad)
                    continue;
                iface = ep.iface_num;
                light = ep.kbd_light;
            }
            if (!light.present || light.lit == caps)
                continue;

            u8 report[kXhciMaxHidOutputReportBytes] = {};
            const u32 prefix = light.report_id != 0u ? 1u : 0u;
            report[0] = light.report_id;
            if (caps)
                report[prefix + light.caps_bit / 8u] |= static_cast<u8>(1u << (light.caps_bit % 8u));
            u32 code = 0u;
            const bool ok = XhciSendHidOutputReportByToken(token, iface, /*int_out_ep=*/0u, light.report_id, report,
                                                           prefix + light.bytes, &code);
            const bool refused = !ok && code == kCompletionCodeStall;
            if (!ok && !refused)
            {
                all_ok = false;
                continue;
            }
            DeviceOpScope pin(DeviceOpAcquireByToken(token));
            if (pin.Get() == nullptr)
                break;
            if (refused)
                pin.Get()->hid_eps[k].kbd_light.present = false; // asking again changes nothing
            else
                pin.Get()->hid_eps[k].kbd_light.lit = caps;
        }
    }
    return all_ok;
}

} // namespace duetos::drivers::usb::xhci
