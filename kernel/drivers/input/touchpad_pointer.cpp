#include "drivers/input/touchpad_pointer.h"

namespace duetos::drivers::input::touchpad
{

bool FindInputModeFeature(const u8*, usize, InputModeFeature*) noexcept
{
    return false;
}

u32 BuildInputModePayload(const InputModeFeature&, u8*, u32) noexcept
{
    return 0u;
}

CompositorGestureConfig DefaultTouchpadGestures() noexcept
{
    return {};
}

u32 TouchpadPointer::Translate(const CompositorGestureAction&, const TouchpadFrame&,
                               MousePacket (&)[kMaxPackets]) noexcept
{
    return 0u;
}

bool TouchpadPointer::Reset(MousePacket*) noexcept
{
    m_held = 0u;
    m_rest_x = 0;
    m_rest_y = 0;
    return false;
}

} // namespace duetos::drivers::input::touchpad
