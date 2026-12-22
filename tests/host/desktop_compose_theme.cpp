// The theme guard_prompt_screen.cpp hands to DesktopCompose. In a file of its
// own: desktop_compose_fixture.h has a stand-in of the same name.
#include "drivers/video/theme.h"

namespace duetos::drivers::video
{
const Theme& ThemeCurrent()
{
    static const Theme theme = []
    {
        Theme t{};
        t.desktop_bg = 0x00203040;
        return t;
    }();
    return theme;
}
} // namespace duetos::drivers::video
