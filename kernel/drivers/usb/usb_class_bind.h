#pragma once

/*
 * DuetOS - automatic binding of USB network and Bluetooth drivers.
 *
 * WHAT
 *   Enumeration reads every device's configuration descriptor anyway. The
 *   matcher below names the one class driver that can run it, the xHCI
 *   device record keeps the answer, and the "usb-bind" task brings exactly
 *   that driver up on exactly that device. Devices nobody claims get no
 *   extra control transfer.
 *
 * WHEN
 *   A device is offered once enumeration has sent its last control transfer
 *   to it (xhci::XhciDeviceClassDriver answers None before that). While the
 *   sign-in screen is up nothing new starts: a device plugged into an
 *   unattended PC waits, at no cost in attempts, until someone signs in. A
 *   running adapter keeps running.
 *
 *   The task is created when the first claimable device is enumerated (at
 *   boot or on hot-plug) and then sleeps until the next one arrives; a
 *   machine without such a device never has it.
 *
 * CONTEXT / LOCKING
 *   UsbClassBindArrived / UsbClassBindSignedIn: task context, never block,
 *   safe under the xHCI life lock and the compositor lock. The bring-up
 *   itself runs only in the "usb-bind" task, with no lock of this file held;
 *   each class driver serialises on its own lifetime mutex against the shell
 *   commands and against detach.
 */

#include "drivers/usb/usb_class_gate.h"
#include "util/types.h"

namespace duetos::drivers::usb
{

enum class UsbClassDriver : u8
{
    None = 0,
    CdcEcm,
    Rndis,
    Bluetooth,
};

enum class UsbClassBindResult : u8
{
    Bound,  ///< the driver runs this device
    Busy,   ///< the driver runs another device (one at a time)
    Failed, ///< bring-up did not succeed
};

/// Control interface of an RNDIS function: the communications class with the
/// vendor protocol (QEMU usb-net, Linux gadgets), the miscellaneous class,
/// or the wireless-controller class most Android phones tether with.
constexpr bool UsbIsRndisControl(u8 iface_class, u8 subclass, u8 protocol)
{
    return (iface_class == 0x02 && subclass == 0x02 && protocol == 0xFF) ||
           (iface_class == 0xEF && subclass == 0x04 && protocol == 0x01) ||
           (iface_class == 0xE0 && subclass == 0x01 && protocol == 0x03);
}

/// Name the driver for a device of class `device_class` with a configuration
/// descriptor tree of `len` bytes, or None. Asks for the same interfaces and
/// endpoints the drivers need, so a match is a device the driver can open; NCM,
/// modems and vendor-specific adapters are not matches, and a hub never is
/// (enumeration keeps using it). Malformed or truncated trees end the walk.
// GAP: a device that also has an audio, HID or storage function is left to
// `usbnet probe` / `bt probe` - those functions select the configuration on
// their own, and selecting it again resets their endpoints; revisit when
// SET_CONFIGURATION has one owner per device.
constexpr UsbClassDriver UsbClassMatchConfig(u8 device_class, const u8* cfg, u32 len)
{
    if (device_class == 0x09 || cfg == nullptr || len < 9 || cfg[0] < 9 || cfg[1] != 0x02)
        return UsbClassDriver::None;
    const u32 declared = u32(cfg[2]) | (u32(cfg[3]) << 8);
    const u32 total = declared < len ? declared : len;

    bool ecm_control = false;
    bool ecm_mac = false;
    bool rndis_control = false;
    bool data_in = false; // CDC data interface, any alternate setting
    bool data_out = false;
    bool ecm_in = false; // the same, alternate setting 1 (ECM's active one)
    bool ecm_out = false;
    bool bt_in = false;
    bool bt_out = false;
    bool bt_event = false;
    u8 iface_class = 0xFF;
    u8 alt = 0xFF;
    bool in_bt = false;
    for (u32 off = 0; off + 2 <= total;)
    {
        const u8* d = cfg + off;
        const u8 size = d[0];
        if (size < 2 || off + size > total)
            break;
        if (d[1] == 0x04 && size >= 9) // interface
        {
            alt = d[3];
            iface_class = d[5];
            const u8 sub = d[6];
            const u8 proto = d[7];
            if (iface_class == 0x01 || iface_class == 0x03 || iface_class == 0x08 || iface_class == 0x09)
                return UsbClassDriver::None;
            in_bt = iface_class == 0xE0 && sub == 0x01 && proto == 0x01;
            ecm_control = ecm_control || (iface_class == 0x02 && sub == 0x06);
            rndis_control = rndis_control || (alt == 0 && UsbIsRndisControl(iface_class, sub, proto));
        }
        else if (d[1] == 0x24 && size >= 13 && d[2] == 0x0F) // Ethernet functional descriptor
        {
            ecm_mac = true;
        }
        else if (d[1] == 0x05 && size >= 7) // endpoint
        {
            const bool in = (d[2] & 0x80) != 0;
            const u8 type = d[3] & 0x03;
            if (iface_class == 0x0A && type == 0x02)
            {
                (in ? data_in : data_out) = true;
                if (alt == 1)
                    (in ? ecm_in : ecm_out) = true;
            }
            else if (in_bt && type == 0x02)
            {
                (in ? bt_in : bt_out) = true;
            }
            else if (in_bt && type == 0x03 && in)
            {
                bt_event = true;
            }
        }
        off += size;
    }
    if (ecm_control && ecm_mac && ecm_in && ecm_out)
        return UsbClassDriver::CdcEcm;
    if (rndis_control && data_in && data_out)
        return UsbClassDriver::Rndis;
    if (bt_in && bt_out && bt_event)
        return UsbClassDriver::Bluetooth;
    return UsbClassDriver::None;
}

/// Result of a targeted probe, read from the driver's gate under the
/// driver's lifetime mutex.
inline UsbClassBindResult UsbClassBindOutcome(const UsbClassGate& gate, u64 device_token)
{
    if (!UsbClassGateIsOpen(gate))
        return UsbClassBindResult::Failed;
    return UsbClassGateToken(gate) == device_token ? UsbClassBindResult::Bound : UsbClassBindResult::Busy;
}

/// Enumeration finished with a device some class driver can run: create the
/// bind task if needed and wake it. Task context, does not block.
void UsbClassBindArrived();

/// The sign-in screen went away: start the devices that waited for it.
void UsbClassBindSignedIn();

#if defined(DUETOS_HOST_TEST)
/// One pass of the bind task at tick `now`; returns the tick of the next
/// pass it wants, 0 when it waits for an arrival.
u64 UsbClassBindTestScan(u64 now);
void UsbClassBindTestReset();
#endif

} // namespace duetos::drivers::usb
