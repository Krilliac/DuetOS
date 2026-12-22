/*
 * DuetOS - the answers of overlay_order.h, made from the surface list.
 *
 * See overlay_order.h for the rule and overlay_surfaces.h for the list.
 */
#include "drivers/video/overlay_order.h"

#include "drivers/video/aero_start_menu.h"
#include "drivers/video/alt_tab_hud.h"
#include "drivers/video/calendar.h"
#include "drivers/video/cursor.h"
#include "drivers/video/dialog.h"
#include "drivers/video/dnd.h"
#include "drivers/video/duet_start_menu.h"
#include "drivers/video/menu.h"
#include "drivers/video/modal_input.h"
#include "drivers/video/netpanel.h"
#include "drivers/video/notify.h"
#include "drivers/video/osk.h"
#include "drivers/video/quake_shell.h"
#include "drivers/video/quick_launcher.h"
#include "drivers/video/taskbar.h"
#include "drivers/video/top_strip.h"
#include "drivers/video/tray_flyout.h"
#include "drivers/video/volume_flyout.h"
#include "drivers/video/widget.h"
#include "i18n/live_ui_hooks.h"
#include "security/broker.h"
#include "security/guard.h"
#include "security/login.h"
#include "security/secure_attention.h"

namespace duetos::drivers::video
{

namespace
{

bool Covers(OverlaySurface surface, u32 x, u32 y)
{
    switch (surface)
    {
#define DUETOS_OVERLAY_COVERS(name, painter, covers, has_keys)                                                         \
    case OverlaySurface::name:                                                                                         \
        return covers;
        DUETOS_OVERLAY_SURFACES(DUETOS_OVERLAY_COVERS)
#undef DUETOS_OVERLAY_COVERS
    }
    return false;
}

bool HasKeys(OverlaySurface surface)
{
    switch (surface)
    {
#define DUETOS_OVERLAY_KEYS(name, painter, covers, has_keys)                                                           \
    case OverlaySurface::name:                                                                                         \
        return has_keys;
        DUETOS_OVERLAY_SURFACES(DUETOS_OVERLAY_KEYS)
#undef DUETOS_OVERLAY_KEYS
    }
    return false;
}

} // namespace

OverlaySurface OverlaySurfaceAt(u32 x, u32 y)
{
    for (u32 i = kOverlaySurfaceCount; i-- > 1u;)
    {
        const auto surface = static_cast<OverlaySurface>(i);
        if (Covers(surface, x, y))
        {
            return surface;
        }
    }
    return OverlaySurface::Desktop;
}

OverlaySurface OverlayKeyboardOwner()
{
    for (u32 i = kOverlaySurfaceCount; i-- > 1u;)
    {
        const auto surface = static_cast<OverlaySurface>(i);
        if (HasKeys(surface))
        {
            return surface;
        }
    }
    return OverlaySurface::Desktop;
}

const char* OverlaySurfaceName(OverlaySurface surface)
{
    switch (surface)
    {
#define DUETOS_OVERLAY_NAME(name, painter, covers, has_keys)                                                           \
    case OverlaySurface::name:                                                                                         \
        return #name;
        DUETOS_OVERLAY_SURFACES(DUETOS_OVERLAY_NAME)
#undef DUETOS_OVERLAY_NAME
    }
    return "?";
}

void OverlayCursorFor(OverlaySurface surface, u32* x, u32* y)
{
    CursorPosition(x, y);
    if (OverlaySurfaceAt(*x, *y) > surface)
    {
        *x = ~0u;
        *y = ~0u;
    }
}

} // namespace duetos::drivers::video
