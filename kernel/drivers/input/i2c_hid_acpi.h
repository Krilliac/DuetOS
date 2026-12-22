#pragma once

#include "util/types.h"

/*
 * DuetOS -- find HID-over-I2C devices (PNP0C50) in the ACPI namespace.
 *
 * This is the only source of I2C addresses the touchpad driver may use. It
 * evaluates `_HID`, `_CID`, `_STA`, `_CRS` and `_DSM` of the device and
 * `_ADR`, `_HID`, `_CRS`, `FMCN` and `SSCN` of the controller that `_CRS`
 * names. It reads and writes no I2C or controller register, so a machine
 * whose tables name no such device is left alone.
 *
 * GAP: `_INI` is not run and `_OSI` is not answered, so firmware whose `_CRS`
 * waits for either reports no I2C connection; such a device is skipped with a
 * warning -- revisit with the Roadmap item "ACPI device initialisation".
 * GAP: string ids inside a `_CID` package are not matched (integer ids are)
 * -- revisit when a machine is found that needs it.
 *
 * Context: kernel, process context (it runs AML). No locks of its own.
 */

namespace duetos::drivers::input
{

inline constexpr u32 kMaxI2cHidAcpiDevices = 4;

/// SCL counts from the controller's FMCN (fast) or SSCN (standard) method,
/// measured by the board vendor. `valid` false: the firmware gives none.
struct I2cControllerCounts
{
    bool valid = false;
    u16 hcnt = 0;
    u16 lcnt = 0;
    u32 sda_hold = 0;
};

enum class I2cControllerSite : u8
{
    None = 0,
    Pci = 1,  // function given by the parent root bridge's _BBN and _ADR
    Mmio = 2, // register block given by _CRS, for the known DesignWare ids
};

/// The driver maps a memory-mapped controller as one 4 KiB page. On every listed
/// part the registers start a page, so any other base is a firmware error.
constexpr bool I2cMmioBaseUsable(u32 base)
{
    return (base & 0xFFFu) == 0u;
}

struct I2cControllerRef
{
    char path[64] = {};
    I2cControllerSite site = I2cControllerSite::None;
    u8 pci_bus = 0;
    u8 pci_device = 0;
    u8 pci_function = 0;
    u32 mmio_base = 0;
    u32 mmio_size = 0;
    I2cControllerCounts fast{};
    I2cControllerCounts standard{};
};

struct I2cHidAcpiDevice
{
    char path[64] = {};
    u16 address = 0; // 7-bit; protected and reserved addresses are refused here already
    u32 speed_hz = 0;
    u16 hid_descriptor_register = 0;
    I2cControllerRef controller{};
};

/// Fill `out` with the usable devices, in namespace order; returns how many.
/// `*out_named` (optional) counts every present PNP0C50 device, usable or not.
u32 I2cHidFindAcpiDevices(I2cHidAcpiDevice* out, u32 cap, u32* out_named = nullptr);

} // namespace duetos::drivers::input
