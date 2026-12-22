// tests/host/test_guard_prompt_race.cpp
//
// Thread sanitizer: one CPU composes the desktop and moves the pointer under
// the compositor lock while another gates images, so the shipped PromptUser
// opens and closes its prompt over and over. The damage rectangle and the
// surfaces have no lock of their own: a prompt that paints without the
// compositor lock tears the rectangle, and FramebufferEndCompose then copies
// rows past the end of its buffers. A third thread is the broker, which asks
// for a password now and then: the two prompts are never up together.
#include "desktop_compose_fixture.h"

#include "drivers/video/cursor.h"

using namespace fbtest;
using namespace duetos::drivers::video;

namespace
{
std::atomic<bool> g_stop{false};
u32 g_bad_damage = 0;
u32 g_passwords = 0;
u32 g_overlaps = 0;
std::atomic<u32> g_shown{0}; // prompts that got on the screen

void Ui()
{
    for (u32 t = 0; !g_stop; ++t)
    {
        CompositorLock();
        // A pointer device: its queue is captured and released with each prompt.
        duetos::drivers::input::MousePacket p{};
        p.buttons = static_cast<u8>((t >> 3) & 1);
        duetos::drivers::input::MouseInjectPacket(p);
        while (duetos::drivers::input::Ps2MouseTryReadPacket(&p))
        {
        }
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
        // The prompt only tries for the lock: leave it free now and then.
        if ((t & 15) == 0)
            std::this_thread::sleep_for(std::chrono::microseconds(100));
    }
}

void Broker()
{
    using namespace duetos::security;
    while (!g_stop)
    {
        if (GuardPromptHoldOffBegin())
        {
            ++g_passwords;
            for (int i = 0; i < 20; ++i)
            {
                g_overlaps += GuardPromptOwnsScreen();
                std::this_thread::yield();
            }
            GuardPromptHoldOffEnd();
        }
        std::this_thread::sleep_for(std::chrono::microseconds(300));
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
    std::thread broker(Broker);
    // Some never get the lock, some find the broker at work: go on until ten were shown.
    for (int i = 0; i < 40 || (g_shown < 10 && i < 20000); ++i)
    {
        static bool shown;
        shown = false;
        g_on_tick = [](u64) { shown = shown || duetos::security::GuardPromptScreenShown(); };
        (void)duetos::security::RunPrompt("evil.exe", 2000);
        g_shown += shown;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    g_stop = true;
    ui.join();
    broker.join();
    std::printf("%u password prompts, %u guard prompts shown\n", g_passwords, g_shown.load());
    EXPECT_TRUE(g_passwords > 0);
    EXPECT_TRUE(g_shown >= 10);
    EXPECT_EQ(g_overlaps, 0u);
    EXPECT_EQ(g_bad_damage, 0u);
    return ::duetos_host_test::finish_main("guard_prompt_race");
}
