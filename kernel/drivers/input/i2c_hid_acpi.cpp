#include "drivers/input/i2c_hid_acpi.h"

namespace duetos::drivers::input
{

u32 I2cHidFindAcpiDevices(I2cHidAcpiDevice*, u32, u32* named)
{
    if (named != nullptr)
        *named = 0u;
    return 0u;
}

} // namespace duetos::drivers::input
