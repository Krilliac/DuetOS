#pragma once

/*
 * DuetOS -- built-in laptop touchpads on an I2C bus: the kernel side.
 *
 * `I2cHidTouchpadInit` asks ACPI for HID-over-I2C devices. When there is none
 * it returns without an I2C transfer or a write to a controller register.
 * Otherwise it starts one task that opens the controller the firmware names, brings the touchpad up
 * (i2c_hid.h) and feeds the mouse packet ring.
 *
 * Off switches on the boot command line: `i2ctouchpad=off`, and `hw-safe=1`.
 *
 * Locks: none. The task owns the bus and all driver state; the suspend hooks
 * talk to it through three atomics.
 *
 * Unverified on silicon: no emulator models such a device.
 */

namespace duetos::drivers::input
{

/// Boot, process context, once, after PciEnumerate and AmlNamespaceBuild and
/// with the scheduler running.
void I2cHidTouchpadInit(const char* cmdline);

} // namespace duetos::drivers::input
