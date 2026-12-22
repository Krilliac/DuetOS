#include "drivers/input/i2c_hid.h"

namespace duetos::drivers::input
{

const char* I2cHidStartResultName(I2cHidStartResult)
{
    return "?";
}

I2cHidStartResult I2cHidTouchpad::Start(const I2cHidTransport&, u16, u8*, u32)
{
    return I2cHidStartResult::NoAnswer;
}

I2cHidPollResult I2cHidTouchpad::Poll(MousePacket (&)[touchpad::TouchpadPointer::kMaxPackets], u32* count)
{
    *count = 0u;
    return I2cHidPollResult::Lost;
}

bool I2cHidTouchpad::Stop(MousePacket*)
{
    return false;
}

} // namespace duetos::drivers::input
