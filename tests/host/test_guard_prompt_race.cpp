// tests/host/test_guard_prompt_race.cpp
//
// Thread sanitizer: one CPU composes the desktop and moves the pointer under
// the compositor lock while another gates images, so the shipped PromptUser
// opens and closes its prompt over and over. The damage rectangle and the
// surfaces have no lock of their own: a prompt that paints without the
// compositor lock tears the rectangle, and FramebufferEndCompose then copies
// rows past the end of its buffers.
#include "desktop_compose_fixture.h"

#include "drivers/video/cursor.h"

using namespace fbtest;
using namespace duetos::drivers::video;

namespace
{
std::atomic<bool> g_stop{false};
u32 g_bad_damage = 0;

void Ui()
{
    for (u32 t = 0; !g_stop; ++t)
    {
        CompositorLock();
        CursorMove((t & 64) ? -900 : 900, (t & 64) ? -700 : 700); // the mouse reader
        const DamageRect d = FramebufferReadDamage();
        const auto info = FramebufferGet();
        if (d.valid && (d.x + d.w > info.width || d.y + d.h > info.height))
            ++g_bad_damage;
        if ((t & 255) == 0)
            SetDisplayMode((t & 256) ? DisplayMode::Tty : DisplayMode::Desktop);
        if ((t & 7) == 0)
            DesktopCompose(0x00203040, nullptr);
        CompositorUnlock();
        std::this_thread::yield();
    }
}
} // namespace

int main()
{
    duetos_host_test::SimdHostSetLevel(duetos_host_test::SimdHostLevel::None, 0);
    Surface s(1024, 600, 0, {32, false, true});
    CompositorLock();
    DesktopCompose(0x00203040, nullptr);
    CursorInit(0x00203040);
    CompositorUnlock();
    std::thread ui(Ui);
    for (int i = 0; i < 40; ++i)
    {
        (void)duetos::security::RunPrompt("evil.exe", 50);
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    g_stop = true;
    ui.join();
    EXPECT_EQ(g_bad_damage, 0u);
    return ::duetos_host_test::finish_main("guard_prompt_race");
}
