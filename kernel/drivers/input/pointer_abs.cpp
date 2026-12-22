/*
 * DuetOS - absolute pointer positions: the kernel-side resolver.
 * See pointer_abs.h.
 */

#include "drivers/input/pointer_abs.h"

#include "drivers/input/ps2mouse.h"
#include "drivers/video/cursor.h"
#include "drivers/video/framebuffer.h"

namespace duetos::drivers::input
{

MousePacket ResolvePointerPacket(const MousePacket& p)
{
    if (!p.absolute)
        return p;
    u32 x = 0;
    u32 y = 0;
    video::CursorPosition(&x, &y);
    const auto info = video::FramebufferGet();
    return ResolveAbsolutePacket(p, x, y, info.width, info.height);
}

} // namespace duetos::drivers::input
