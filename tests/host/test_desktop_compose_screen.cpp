// tests/host/test_desktop_compose_screen.cpp
//
// Who owns the screen: the desktop, the text console, the login gate, or the
// image guard's prompt. The shipped DesktopCompose, PromptUser and
// framebuffer.cpp run together over a surface the test can read
// (desktop_compose_fixture.h).
//
//   1. Text mode and the prompt leave nothing behind when the desktop returns.
//   2. While the prompt is up nothing covers it: not a compose that was already
//      running when it opened, not a direct painter, not a mode change.
//   3. While the prompt is up no pointer device reaches the desktop, also not
//      later, whichever task the prompt runs on.
//   4. An image is allowed only if its prompt was on the screen: not while the
//      display is dark, not in the second after it woke up, and not after a
//      driver lost the pixels.
#include "desktop_compose_fixture.h"

#include <chrono>

namespace duetos::security
{
#include "dcf_secure_paint.inc"
} // namespace duetos::security

using namespace fbtest;
using namespace duetos::drivers::video;
using duetos::security::GuardPromptActive;
using duetos::security::PromptChoice;
using duetos::security::RunPrompt;

namespace
{
constexpr u32 kDesktop = 0x00203040;
constexpr Mode kNative{32, false, true};
constexpr u32 kModalW = 600;
constexpr u32 kModalH = 240;

struct Picture
{
    u32 w, h;
    std::vector<u32> px;
};
Picture Shot(const Surface& s)
{
    return Picture{s.w, s.h, s.Pixels()};
}
u32 Differ(const Picture& a, const Picture& b)
{
    u32 n = 0;
    for (size_t i = 0; i < a.px.size(); ++i)
        n += a.px[i] != b.px[i];
    return n;
}
// Pixels of the centred prompt in which the two pictures differ, without the
// line that shows the decision.
u32 DifferInPrompt(const Picture& a, const Picture& b)
{
    const u32 x0 = a.w > kModalW ? (a.w - kModalW) / 2 : 0;
    const u32 y0 = a.h > kModalH ? (a.h - kModalH) / 2 : 0;
    u32 n = 0;
    for (u32 y = y0; y < y0 + kModalH - 24 && y < a.h; ++y)
        for (u32 x = x0; x < x0 + kModalW && x < a.w; ++x)
            n += a.px[static_cast<size_t>(y) * a.w + x] != b.px[static_cast<size_t>(y) * a.w + x];
    return n;
}
void Compose()
{
    CompositorLock();
    DesktopCompose(kDesktop, nullptr);
    CompositorUnlock();
}
void Composes(u32 n)
{
    for (u32 i = 0; i < n; ++i)
        Compose();
}
void ResetInput()
{
    g_ticks = 0;
    g_clock_held = false;
    g_on_tick = nullptr;
    g_on_pass = nullptr;
    g_dark_with_enter = false;
    g_login_active = false;
    g_broker_prompt = false;
    g_dpms = duetos::drivers::gpu::DpmsState::On;
    g_top_window = nullptr;
    g_answer_from = ~0ULL;
    g_answer_sent = 0;
}

const Surface* g_surface = nullptr;
Picture g_up{};
u64 g_shot_at = 0;

// What the prompt looks like with nothing else going on, on this surface.
Picture CleanPrompt(u32 w, u32 h, Mode mode)
{
    ResetInput();
    Surface s(w, h, 0, mode);
    Composes(2);
    g_surface = &s;
    g_shot_at = 20;
    g_on_tick = [](u64 t)
    {
        if (t == g_shot_at)
            g_up = Shot(*g_surface);
    };
    (void)RunPrompt("evil.exe", 60);
    ResetInput();
    return g_up;
}

// What an adapter with a present hook (virtio-gpu, VMware SVGA II) shows: only
// the rectangles it was told about.
Picture g_host{};
Picture g_host_up{};

void TextModeLeavesNothing()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    const Picture want = Shot(s);
    // Ctrl+Alt+T twice (core/boot_tasks.cpp).
    CompositorLock();
    SetDisplayMode(DisplayMode::Tty);
    DesktopCompose(0x00000000, nullptr);
    CompositorUnlock();
    const u32 tty = Differ(want, Shot(s));
    CompositorLock();
    SetDisplayMode(DisplayMode::Desktop);
    CompositorUnlock();
    Composes(100);
    const u32 left = Differ(want, Shot(s));
    std::printf("text mode changed %u px; 100 desktop composes later %u px of it are left\n", tty, left);
    EXPECT_TRUE(tty > 700000);
    EXPECT_EQ(left, 0u);
}

// The elevation prompt's panel is up: a compose paints the panel again and
// nothing else, the direct painters stay out, and the login gate and the image
// guard's prompt still come first.
void ElevationPromptKeepsTheScreen()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    const Picture desktop = Shot(s);
    EXPECT_TRUE(DesktopOwnsScreen());
    g_broker_prompt = true;
    EXPECT_FALSE(DesktopOwnsScreen());
    g_top_window = [] { FramebufferFillRect(0, 0, 1024, 768, 0x00FF0000); };
    Composes(2);
    EXPECT_EQ(Differ(desktop, Shot(s)), 380u * 146u);
    const u32 gates = g_login_paints;
    g_login_active = true;
    Compose();
    EXPECT_EQ(g_login_paints, gates + 1);
    g_login_active = false;
    g_top_window = nullptr;
    g_broker_prompt = false;
    FramebufferDropSnapshot();
    Compose();
    EXPECT_EQ(Differ(desktop, Shot(s)), 0u);
}

void PromptLeavesNothing(u32 w, u32 h, Mode mode, int fail_allocs)
{
    ResetInput();
    Surface s(w, h, 0, mode);
    g_fail_allocs = fail_allocs;
    g_surface = &s;
    g_host = Picture{w, h, std::vector<u32>(static_cast<size_t>(w) * h)};
    FramebufferSetPresentHook(
        [](const DamageRect& d)
        {
            for (u32 y = d.y; d.valid && y < d.y + d.h; ++y)
                for (u32 x = d.x; x < d.x + d.w; ++x)
                    g_host.px[static_cast<size_t>(y) * g_host.w + x] = g_surface->At(x, y);
        });
    Composes(2);
    const Picture want = Shot(s);
    g_shot_at = 300;
    g_on_tick = [](u64 t)
    {
        Compose();
        if (t == g_shot_at)
        {
            g_up = Shot(*g_surface);
            g_host_up = g_host;
        }
    };
    EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::Deny);
    g_on_tick = nullptr;
    const u32 up = Differ(want, g_up);
    Compose();
    const u32 left = Differ(want, Shot(s));
    std::printf("%ux%u bpp %u fail %d: prompt covered %u px, %u px of it are left after it closed\n", w, h, mode.bpp,
                fail_allocs, up, left);
    EXPECT_TRUE(up > 30000);
    EXPECT_EQ(Differ(g_up, g_host_up), 0u);
    EXPECT_EQ(left, 0u);
    EXPECT_EQ(Differ(want, g_host), 0u);
    FramebufferSetPresentHook(nullptr);
    g_fail_allocs = 0;
}

// The other CPU opens the prompt while this one is inside DesktopCompose.
void PromptOverARunningCompose(const Picture& clean)
{
    ResetInput();
    static std::thread gate;
    Surface s(1024, 768, 0, kNative);
    g_mid_compose = []
    {
        g_mid_compose = nullptr;
        g_clock_held = true;
        gate = std::thread([] { (void)RunPrompt("evil.exe", 1000); });
        while (!GuardPromptActive())
            std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    };
    Compose();
    u32 covered = ~0u;
    // Time for the prompt to draw itself, then it waits for a key.
    g_on_tick = [](u64 t)
    {
        if (t == 200)
            g_clock_held = true;
    };
    g_clock_held = false;
    while (!g_clock_held)
        std::this_thread::yield();
    CompositorLock();
    covered = DifferInPrompt(clean, Shot(s));
    CompositorUnlock();
    std::printf("prompt opened during a compose: %u px of it are covered while it waits\n", covered);
    EXPECT_EQ(covered, 0u);
    g_on_tick = nullptr;
    g_clock_held = false;
    gate.join();
}

// A painter that does not go through DesktopCompose, on every tick.
void DirectPaintersDoNotCoverThePrompt(const Picture& clean)
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    g_surface = &s;
    g_shot_at = 200;
    g_on_tick = [](u64 t)
    {
        if (t < 100)
            return;
        CompositorLock();
        static const u32 kRow[32] = {};
        FramebufferFillRect(300, 300, 200, 100, 0x0000FF00);
        FramebufferFillRectGradient(300, 300, 200, 100, 0x0000FF00, 0x00FF0000);
        FramebufferPutPixel(400, 330, 0x00FFFFFF);
        FramebufferBlendPixel(401, 330, 0x80FFFFFF);
        FramebufferBlendFill(420, 330, 10, 10, 0x80FFFFFF);
        FramebufferBlit(440, 330, kRow, 32, 1, 32);
        static const u32 kArgb[4] = {0xFF123456, 0x80123456, 0, 0xFFFFFFFF};
        (void)FramebufferBlendRgba(480, 330, 4, 1, kArgb, 4);
        FramebufferDrawString(300, 340, "allowed", 0x00FFFFFF, 0);
        FramebufferBeginCompose();
        FramebufferClear(0x00445566);
        FramebufferEndCompose();
        FramebufferPresent();
        CompositorUnlock();
        if (t == g_shot_at)
            g_up = Shot(*g_surface);
    };
    (void)RunPrompt("evil.exe", 300);
    g_on_tick = nullptr;
    const u32 covered = DifferInPrompt(clean, g_up);
    std::printf("direct painters: %u px of the prompt are covered\n", covered);
    EXPECT_EQ(covered, 0u);
}

// A window whose pixels equal the prompt lies below it, and its caret blinked
// just before the prompt opened: a block written straight to the live surface,
// known to the compositor only as a queued rectangle (CaretFlipDirect, and
// the pointer sprite in cursor.cpp).
void DirectWriteBeforeThePromptIsPaintedOver(const Picture& clean)
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    static const u32* under;
    under = clean.px.data();
    g_top_window = [] { FramebufferBlit(0, 0, under, 1024, 768, 1024); };
    Composes(2);
    EXPECT_EQ(DifferInPrompt(clean, Shot(s)), 0u);
    CompositorLock();
    FramebufferFillRect(308, 300, 64, 32, 0x00FFFFFF); // on the image's name
    FramebufferInvalidateSnapshot(308, 300, 64, 32);
    CompositorUnlock();
    g_surface = &s;
    g_shot_at = 200;
    g_on_tick = [](u64 t)
    {
        if (t == g_shot_at)
            g_up = Shot(*g_surface);
    };
    g_answer_from = 300;
    EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::AllowOnce);
    const u32 covered = DifferInPrompt(clean, g_up);
    std::printf("caret blink before the prompt: %u px of it are covered\n", covered);
    EXPECT_EQ(covered, 0u);
    ResetInput();
}

// VMware SVGA II comes back from DPMS: the VGA half owned the memory, and the
// ui ticker asks for a full repaint (Svga2Poll, then DesktopCompose).
void LostPixelsArePaintedAgain(const Picture& clean, u64 answer_from, PromptChoice want)
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    g_surface = &s;
    g_shot_at = 150;
    g_on_tick = [](u64 t)
    {
        if (t == 100)
        {
            std::memset(g_surface->mem, 0, g_surface->bytes);
            duetos::drivers::gpu::g_svga.repaint = true;
            duetos::drivers::gpu::g_svga.width = 1024;
            duetos::drivers::gpu::g_svga.height = 768;
            CompositorLock();
            EXPECT_TRUE(duetos::drivers::gpu::Svga2Poll());
            DesktopCompose(kDesktop, nullptr);
            CompositorUnlock();
        }
        if (t == g_shot_at)
            g_up = Shot(*g_surface);
    };
    g_answer_from = answer_from;
    EXPECT_TRUE(RunPrompt("evil.exe", 400) == want);
    const u32 lost = DifferInPrompt(clean, g_up);
    std::printf("the driver lost the pixels: %u px of the prompt are missing\n", lost);
    EXPECT_EQ(lost, 0u);
    ResetInput();
}

// The display is dark (DPMS) while the answer is typed.
void DarkDisplayTakesNoAnswer()
{
    using duetos::drivers::gpu::DpmsState;
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    g_on_tick = [](u64 t)
    {
        if (t == 100)
            g_dpms = DpmsState::Off;
    };
    g_answer_from = 300;
    EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::Deny);

    // It wakes up again: the quiet second starts over, then the answer counts.
    ResetInput();
    g_on_tick = [](u64 t)
    {
        if (t == 100)
            g_dpms = DpmsState::Standby;
        if (t == 200)
            g_dpms = DpmsState::On;
    };
    g_answer_from = 400;
    EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::AllowOnce);
    ResetInput();
}

// Another console switches the display off and on again. The prompt's task sees
// the wake first where it asks whether the prompt is shown.
void WakeRestartsTheQuietSecond(u64 off_at, u64 answer_from, PromptChoice want)
{
    using duetos::drivers::gpu::DpmsState;
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    static u64 off;
    off = off_at;
    g_on_pass = [](u64 t)
    {
        if (t >= off && t < 200)
            SetDpms(DpmsState::Off);
        if (t >= 200)
        {
            g_on_pass = nullptr;
            SetDpms(DpmsState::Off); // with off_at 200 nobody sees it dark
            SetDpms(DpmsState::On);
        }
    };
    g_answer_from = answer_from;
    const PromptChoice got = RunPrompt("evil.exe", 0);
    std::printf("dark from %llu, on at 200, 'y' at %llu: %s\n", static_cast<unsigned long long>(off_at),
                static_cast<unsigned long long>(answer_from), got == PromptChoice::Deny ? "denied" : "allowed");
    EXPECT_TRUE(got == want);
    ResetInput();
}

// The same on VMware SVGA II, whose wake loses the pixels. The ui ticker's poll
// comes up to a second later, or not at all while a Start menu launch holds the
// compositor lock.
void SvgaWakePaintsThePromptAgain(const Picture& clean, u64 poll_at, u64 answer_from, PromptChoice want)
{
    using duetos::drivers::gpu::DpmsState;
    namespace gpu = duetos::drivers::gpu;
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    g_surface = &s;
    gpu::g_svga = {};
    gpu::g_svga.width = 1024;
    gpu::g_svga.height = 768;
    static u64 poll;
    poll = poll_at;
    g_on_pass = [](u64 t)
    {
        if (t >= 100 && t < 200 && g_dpms == DpmsState::On)
        {
            EXPECT_TRUE(gpu::Svga2SetEnabled(false));
            SetDpms(DpmsState::Off);
        }
        if (t >= 200)
        {
            g_on_pass = nullptr;
            std::memset(g_surface->mem, 0, g_surface->bytes);
            EXPECT_TRUE(gpu::Svga2SetEnabled(true));
            SetDpms(DpmsState::On);
        }
    };
    g_shot_at = 280;
    g_on_tick = [](u64 t)
    {
        if (t == g_shot_at)
            g_up = Shot(*g_surface);
        if (t == poll)
        {
            CompositorLock();
            EXPECT_TRUE(gpu::Svga2Poll());
            DesktopCompose(kDesktop, nullptr);
            CompositorUnlock();
        }
    };
    g_answer_from = answer_from;
    EXPECT_TRUE(RunPrompt("evil.exe", 0) == want);
    const u32 lost = DifferInPrompt(clean, g_up);
    std::printf("SVGA II woke up: %u px of the prompt are missing before the poll\n", lost);
    EXPECT_EQ(lost, 0u);
    ResetInput();
}

// The display goes dark between the look at the screen and the Enter key.
void EnterInTheDarkDoesNotCount()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    g_answer_from = 300;
    g_dark_with_enter = true;
    EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::Deny);
    ResetInput();
}

// The driver loses the pixels while another CPU paints the prompt.
void PixelsLostDuringThePaint()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    CompositorLock();
    FramebufferHoldScreen(true);
    FramebufferHoldPaintBegin();
    FramebufferPixelsLost();
    FramebufferHoldPaintEnd();
    EXPECT_FALSE(FramebufferHoldPainted());
    FramebufferHoldPaintBegin();
    FramebufferHoldPaintEnd();
    EXPECT_TRUE(FramebufferHoldPainted());
    FramebufferHoldScreen(false);
    FramebufferDropSnapshot();
    CompositorUnlock();
}

// The task that plans caret blinks and animations asks who owns the screen.
// The frame that closes the prompt wakes it, so the answer has to be the
// desktop by then.
void DesktopOwnsTheScreenAgainWithTheClosingFrame()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    static int during;
    static int closing;
    during = closing = -1;
    g_on_tick = [](u64 t)
    {
        if (t == 150)
            during = DesktopOwnsScreen();
    };
    g_top_window = [] { closing = DesktopOwnsScreen(); };
    EXPECT_TRUE(RunPrompt("evil.exe", 300) == PromptChoice::Deny);
    EXPECT_EQ(during, 0);
    EXPECT_EQ(closing, 1);
    ResetInput();
    EXPECT_TRUE(DesktopOwnsScreen());
}

// The resolution changes under the prompt (a driver restart, a mode switch).
void PromptSurvivesAModeChange()
{
    const Picture clean = CleanPrompt(800, 600, kNative);
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    static u8* small = nullptr;
    small = static_cast<u8*>(std::calloc(1, 800u * 600u * 4u));
    g_on_tick = [](u64 t)
    {
        if (t == 100)
        {
            CompositorLock();
            g_mmio = small;
            g_exact_bytes = 800u * 600u * 4u;
            EXPECT_TRUE(FramebufferRebind(0x2000000, 800, 600, 800 * 4, 32));
            FramebufferDropComposeBuffers();
            CompositorUnlock();
        }
        if (t == 150)
        {
            g_up = Picture{800, 600, std::vector<u32>(800u * 600u)};
            std::memcpy(g_up.px.data(), small, 800u * 600u * 4u);
        }
    };
    (void)RunPrompt("evil.exe", 300);
    g_on_tick = nullptr;
    const u32 lost = DifferInPrompt(clean, g_up);
    std::printf("after a mode change %u px of the prompt are missing\n", lost);
    EXPECT_EQ(lost, 0u);
    FramebufferDropComposeBuffers();
    std::free(small);
}

// What takes the picture away between two looks of the prompt's task.
enum class Change
{
    None,
    Rebind,         // a mode switch (Bochs, VMware SVGA II)
    RebindExternal, // a mode switch (virtio-gpu)
    Restart,        // the display driver starts over
    LoginGate,      // the screen was locked and unlocked
};

// 'y' is read at tick 199 and Enter at 201: enough quiet before the 'y', so
// without a change the image is allowed. At tick 200 another task changes the
// display, and `repaints` under the same lock hold, as the ui ticker does
// (SettingsDisplayRevertTick, then DesktopCompose). The prompt's task then
// finds itself on the screen, but it is another showing.
void AnswerDoesNotOutliveTheShowing(Change change, bool repaints, u64 answer_from, PromptChoice want)
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    static u8* other;
    static Change what;
    static bool again;
    static u32 painted;
    other = static_cast<u8*>(std::calloc(1, 800u * 600u * 4u));
    what = change;
    again = repaints;
    painted = 0;
    g_on_tick = [](u64 t)
    {
        if (t != 200 || what == Change::None)
            return;
        CompositorLock();
        if (what == Change::LoginGate)
        {
            g_login_active = true;
            DesktopCompose(kDesktop, nullptr);
            g_login_active = false;
        }
        else
        {
            FramebufferDropComposeBuffers(); // a teardown keeps them on purpose
            g_mmio = other;
            g_exact_bytes = 800u * 600u * 4u;
            if (what == Change::Restart)
                FramebufferTeardown();
            EXPECT_TRUE(what == Change::RebindExternal
                            ? FramebufferRebindExternal(other, 0x2000000, 800, 600, 800 * 4, 32)
                            : FramebufferRebind(0x2000000, 800, 600, 800 * 4, 32));
        }
        EXPECT_FALSE(duetos::security::GuardPromptScreenShown());
        if (again)
        {
            DesktopCompose(kDesktop, nullptr);
            painted = duetos::security::GuardPromptScreenShown();
        }
        CompositorUnlock();
    };
    g_answer_from = answer_from;
    const PromptChoice got = RunPrompt("evil.exe", 0);
    std::printf("change %d at 200, %s, 'y' at %llu: %s\n", static_cast<int>(change),
                repaints ? "repainted at once" : "not repainted", static_cast<unsigned long long>(answer_from),
                got == PromptChoice::Deny ? "denied" : "allowed");
    EXPECT_TRUE(got == want);
    EXPECT_EQ(painted, repaints ? 1u : 0u);
    ResetInput();
    FramebufferDropComposeBuffers();
    std::free(other);
}

// A program chooses its file name. The name stays inside the prompt.
void LongNameStaysInside()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    const Picture before = Shot(s);
    g_surface = &s;
    g_shot_at = 20;
    g_on_tick = [](u64 t)
    {
        if (t == g_shot_at)
            g_up = Shot(*g_surface);
    };
    const std::string name = "/" + std::string(600, 'W') + "\n\r\x1b" + ".exe";
    (void)RunPrompt(name.c_str(), 60);
    g_on_tick = nullptr;
    u32 outside = 0;
    u32 border = 0;
    for (u32 y = 0; y < 768; ++y)
        for (u32 x = 0; x < 1024; ++x)
        {
            const size_t i = static_cast<size_t>(y) * 1024 + x;
            if (x < 212 || x >= 812 || y < 264 || y >= 504)
                outside += before.px[i] != g_up.px[i];
            else if (x >= 809)
                border += g_up.px[i] != 0x00CC2222;
        }
    std::printf("long name: %u px outside the prompt, %u px of its right border\n", outside, border);
    EXPECT_EQ(outside, 0u);
    EXPECT_EQ(border, 0u);
}

void NameIsBounded()
{
    const auto shown = [](const char* name)
    {
        duetos::security::GuardPromptView v{};
        duetos::security::GuardPromptSetImage(v, name);
        return std::string(v.image);
    };
    EXPECT_TRUE(shown(nullptr) == "<unnamed>");
    EXPECT_TRUE(shown("") == "");
    EXPECT_TRUE(shown(std::string(61, 'a').c_str()) == std::string(61, 'a'));
    const std::string longer = std::string(20, 'h') + "zz" + std::string(38, 't') + "xy";
    EXPECT_TRUE(shown(longer.c_str()) == std::string(20, 'h') + "..." + std::string(36, 't') + "xy");
    EXPECT_TRUE(shown("a\nb\x7f\x1b.exe") == "a?b??.exe");
    // Cut inside multi-byte characters: still no more than one row.
    std::string wide;
    for (int i = 0; i < 100; ++i)
        wide += "\xe2\x82\xac";
    EXPECT_EQ(shown(wide.c_str()).size(), 61u);
    EXPECT_EQ(shown(std::string(5000, 'n').c_str()).size(), 61u);
}

using duetos::drivers::input::InputSource;
using duetos::drivers::input::MousePacket;
constexpr u8 kLeft = duetos::drivers::input::kMouseButtonLeft;
constexpr u8 kRight = duetos::drivers::input::kMouseButtonRight;

void Pointer(u8 buttons, InputSource source = InputSource::Local, int dx = 0, int dz = 0, bool absolute = false)
{
    MousePacket p{};
    p.buttons = buttons;
    p.source = source;
    p.dx = dx;
    p.dz = dz;
    p.absolute = absolute;
    p.abs_x = absolute ? 30000 : 0;
    duetos::drivers::input::MouseInjectPacket(p);
}
// What the mouse reader gets.
std::vector<MousePacket> Read()
{
    std::vector<MousePacket> got;
    MousePacket p{};
    while (duetos::drivers::input::Ps2MouseTryReadPacket(&p))
        got.push_back(p);
    return got;
}
bool IsOnlyARelease(const std::vector<MousePacket>& got, InputSource source)
{
    return got.size() == 1 && got[0].buttons == 0 && got[0].source == source && got[0].dx == 0 && got[0].dy == 0 &&
           got[0].dz == 0 && !got[0].absolute;
}

// A window is dragged when the prompt opens. `reader_runs`: the prompt is on
// another task than the mouse reader. If not (a double click in Files starts
// the program), the packets wait in the queue until the prompt is over.
void PointerDoesNotReachTheDesktop(bool reader_runs)
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    Pointer(kLeft);
    EXPECT_EQ(Read().size(), size_t(1));
    static bool running;
    static size_t seen;
    running = reader_runs;
    seen = 0;
    g_on_tick = [](u64 t)
    {
        switch (t)
        {
        case 50:
            Pointer(kLeft, InputSource::Local, 40); // the drag
            break;
        case 60:
            Pointer(0); // let go
            break;
        case 70:
            Pointer(kLeft, InputSource::Local, 5); // a click
            Pointer(0);
            break;
        case 80:
            Pointer(0, InputSource::Local, 0, 3); // the wheel
            break;
        case 90:
            Pointer(kLeft, InputSource::Local, 0, 0, true); // tablet, touch screen
            Pointer(0, InputSource::Local, 0, 0, true);
            break;
        case 100:
            Pointer(kRight, InputSource::Remote, 5); // a remote desktop client
            Pointer(0, InputSource::Remote);
            break;
        case 110:
            // Another image is refused while this prompt is up. It ends nothing.
            EXPECT_TRUE(RunPrompt("second.exe", 0) == PromptChoice::Deny);
            Pointer(kRight);
            Pointer(0);
            break;
        default:
            break;
        }
        if (running)
            seen += Read().size();
    };
    (void)RunPrompt("evil.exe", 300);
    g_on_tick = nullptr;
    const std::vector<MousePacket> after = Read();
    std::printf("pointer, reader %s: %zu packets reached the desktop during the prompt, %zu after it\n",
                reader_runs ? "on another task" : "runs the prompt", seen, after.size());
    EXPECT_EQ(seen, size_t(0));
    // The desktop learns that the button is up, or the window sticks to the pointer.
    EXPECT_TRUE(IsOnlyARelease(after, InputSource::Local));
    Pointer(kLeft);
    const std::vector<MousePacket> next = Read();
    EXPECT_TRUE(next.size() == 1 && next[0].buttons == kLeft);
    Pointer(0);
    (void)Read();
    ResetInput();
}

void ButtonsHeldAcrossThePrompt()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    // Pressed on the prompt and still down when it closes: not a press on
    // what lies below. The next press is.
    g_on_tick = [](u64 t)
    {
        if (t == 200)
            Pointer(kLeft);
    };
    (void)RunPrompt("evil.exe", 300);
    EXPECT_TRUE(Read().empty());
    Pointer(kLeft, InputSource::Local, 7);
    std::vector<MousePacket> got = Read();
    EXPECT_TRUE(got.size() == 1 && got[0].buttons == 0 && got[0].dx == 7);
    Pointer(static_cast<u8>(kLeft | kRight));
    got = Read();
    EXPECT_TRUE(got.size() == 1 && got[0].buttons == kRight);
    Pointer(0);
    Pointer(kLeft);
    got = Read();
    EXPECT_TRUE(got.size() == 2 && got[0].buttons == 0 && got[1].buttons == kLeft);

    // Held from before to after: the drag goes on.
    ResetInput();
    g_on_tick = [](u64 t)
    {
        if (t == 200)
            Pointer(kLeft, InputSource::Local, 9);
    };
    (void)RunPrompt("evil.exe", 300);
    EXPECT_TRUE(Read().empty());
    Pointer(kLeft, InputSource::Local, 7);
    got = Read();
    EXPECT_TRUE(got.size() == 1 && got[0].buttons == kLeft && got[0].dx == 7);

    // Let go and pressed again on the prompt: that press is the prompt's. The
    // other line has buttons of its own.
    ResetInput();
    Pointer(kRight, InputSource::Remote);
    (void)Read();
    g_on_tick = [](u64 t)
    {
        if (t == 200)
        {
            Pointer(0, InputSource::Remote);
            Pointer(kRight, InputSource::Remote);
        }
    };
    (void)RunPrompt("evil.exe", 300);
    EXPECT_TRUE(IsOnlyARelease(Read(), InputSource::Remote));
    Pointer(kLeft, InputSource::Local, 1);
    Pointer(kRight, InputSource::Remote, 1);
    got = Read();
    EXPECT_TRUE(got.size() == 2 && got[0].buttons == kLeft && got[1].buttons == 0);
    Pointer(0);
    Pointer(0, InputSource::Remote);
    (void)Read();
    ResetInput();
}

void AnswerCountsOnlyWhenShown()
{
    // Shown: 'y', Enter allows.
    {
        ResetInput();
        Surface s(1024, 768, 0, kNative);
        Composes(2);
        g_answer_from = 300;
        EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::AllowOnce);
        EXPECT_FALSE(GuardPromptActive());
    }
    // Launched from the Start menu: the gate runs with the compositor lock held.
    {
        ResetInput();
        Surface s(1024, 768, 0, kNative);
        Composes(2);
        const Picture want = Shot(s);
        CompositorLock();
        g_answer_from = 300;
        EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::AllowOnce);
        EXPECT_TRUE(CompositorHeldByCurrentTask());
        CompositorUnlock();
        EXPECT_EQ(Differ(want, Shot(s)), 0u);
    }
    // The screen is busy the whole time: the prompt cannot be drawn.
    {
        ResetInput();
        Surface s(1024, 768, 0, kNative);
        Composes(2);
        CompositorLock();
        static PromptChoice choice;
        choice = PromptChoice::AllowOnce;
        g_answer_from = 300;
        std::thread gate([] { choice = RunPrompt("evil.exe", 0); });
        gate.join();
        CompositorUnlock();
        EXPECT_TRUE(choice == PromptChoice::Deny);
    }
    // No screen at all.
    {
        ResetInput();
        Surface s(1024, 768, 0, kNative);
        g_available = false;
        g_answer_from = 300;
        EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::Deny);
        g_available = true;
    }
    // It could be drawn only after the user had typed the answer.
    {
        ResetInput();
        Surface s(1024, 768, 0, kNative);
        Composes(2);
        CompositorLock();
        static PromptChoice choice;
        choice = PromptChoice::AllowOnce;
        static std::atomic<bool> reached;
        reached = false;
        g_answer_from = 300;
        g_on_tick = [](u64 t)
        {
            if (t == 301)
            {
                g_clock_held = true;
                reached = true;
            }
        };
        std::thread gate([] { choice = RunPrompt("evil.exe", 0); });
        while (!reached)
            std::this_thread::yield();
        CompositorUnlock();
        g_clock_held = false;
        gate.join();
        EXPECT_TRUE(choice == PromptChoice::Deny);
    }
}

// The screen gets locked while the prompt is up: the gate takes the screen.
void LoginGateEndsThePrompt()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    g_on_tick = [](u64 t)
    {
        if (t == 50)
            g_login_active = true;
    };
    EXPECT_TRUE(RunPrompt("evil.exe", 0) == PromptChoice::Deny);
    const u64 closed_at = g_ticks;
    g_on_tick = nullptr;
    Compose();
    const Picture after = Shot(s);
    u32 other = 0;
    for (const u32 p : after.px)
        other += p != 0x00112233;
    std::printf("login gate: prompt closed at tick %llu, %u px are not the gate's\n",
                static_cast<unsigned long long>(closed_at), other);
    EXPECT_TRUE(closed_at < 200);
    EXPECT_EQ(other, 0u);
    ResetInput();
}
// The compositor is busy when the screen gets locked: the closing prompt
// cannot repaint. The gate's own repaints do not go through DesktopCompose.
void LoginGateRemovesALeftoverPrompt()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    static std::atomic<bool> up;
    static std::atomic<bool> busy;
    up = busy = false;
    g_on_tick = [](u64 t)
    {
        if (t != 50)
            return;
        up = true;
        while (!busy)
            std::this_thread::yield();
        g_login_active = true;
    };
    std::thread gate([] { (void)RunPrompt("evil.exe", 0); });
    while (!up)
        std::this_thread::yield();
    CompositorLock();
    busy = true;
    gate.join(); // it gave up waiting for the lock
    EXPECT_TRUE(FramebufferScreenHeld());
    duetos::core::LoginRepaint();
    CompositorUnlock();
    u32 other = 0;
    for (const u32 p : Shot(s).px)
        other += p != 0x00112233;
    std::printf("login gate after a busy compositor: %u px are not the gate's\n", other);
    EXPECT_EQ(other, 0u);
    EXPECT_FALSE(FramebufferScreenHeld());
    ResetInput();
}

// The same for the secure screen and the elevation prompt's panel, which are
// painted through SecureScreenPaintComposed: neither may take keys unseen.
void SecureScreenRemovesALeftoverPrompt()
{
    ResetInput();
    Surface s(1024, 768, 0, kNative);
    Composes(2);
    const auto paint = [](void*) { FramebufferFillRect(0, 0, 1024, 768, 0x00101820); };
    CompositorLock();
    duetos::security::GuardPromptScreenOpen(duetos::security::GuardPromptView{});
    EXPECT_TRUE(duetos::security::GuardPromptComposeGate());
    // While the guard's prompt is open it stays on top.
    const Picture prompt = Shot(s);
    duetos::security::SecureScreenPaintComposed(paint, nullptr);
    EXPECT_EQ(Differ(prompt, Shot(s)), 0u);
    std::thread close([] { duetos::security::GuardPromptScreenClose(); });
    close.join(); // it gave up waiting for the lock
    EXPECT_TRUE(FramebufferScreenHeld());
    duetos::security::SecureScreenPaintComposed(paint, nullptr);
    CompositorUnlock();
    u32 other = 0;
    for (const u32 p : Shot(s).px)
        other += p != 0x00101820;
    std::printf("secure screen after a busy compositor: %u px are not its own\n", other);
    EXPECT_EQ(other, 0u);
    EXPECT_FALSE(FramebufferScreenHeld());
    Composes(1); // leaves no hold behind for the next case
    ResetInput();
}
} // namespace

int main()
{
    duetos_host_test::SimdHostSetLevel(duetos_host_test::SimdHostLevel::Sse2, ~0ULL);
    TextModeLeavesNothing();
    ElevationPromptKeepsTheScreen();
    PromptLeavesNothing(1024, 768, kNative, 0);
    PromptLeavesNothing(1024, 768, kNative, 2); // no snapshot
    PromptLeavesNothing(1024, 768, kNative, 3); // no compose buffers
    PromptLeavesNothing(1024, 768, Mode{32, true, true}, 0);
    PromptLeavesNothing(800, 600, Mode{24, false, true}, 0);
    PromptLeavesNothing(320, 200, kNative, 0); // smaller than the prompt
    const Picture clean = CleanPrompt(1024, 768, kNative);
    PromptOverARunningCompose(clean);
    DirectPaintersDoNotCoverThePrompt(clean);
    DirectWriteBeforeThePromptIsPaintedOver(clean);
    LostPixelsArePaintedAgain(clean, 300, PromptChoice::AllowOnce);
    LostPixelsArePaintedAgain(clean, 99, PromptChoice::Deny); // 'y' before, Enter after
    DarkDisplayTakesNoAnswer();
    WakeRestartsTheQuietSecond(100, 205, PromptChoice::Deny);
    WakeRestartsTheQuietSecond(100, 320, PromptChoice::AllowOnce);
    WakeRestartsTheQuietSecond(200, 205, PromptChoice::Deny); // off and on between two looks
    SvgaWakePaintsThePromptAgain(clean, 290, 205, PromptChoice::Deny);
    SvgaWakePaintsThePromptAgain(clean, ~0ULL, 320, PromptChoice::AllowOnce);
    EnterInTheDarkDoesNotCount();
    PixelsLostDuringThePaint();
    DesktopOwnsTheScreenAgainWithTheClosingFrame();
    PromptSurvivesAModeChange();
    AnswerDoesNotOutliveTheShowing(Change::None, false, 199, PromptChoice::AllowOnce);
    for (const Change change : {Change::Rebind, Change::RebindExternal, Change::Restart, Change::LoginGate})
    {
        AnswerDoesNotOutliveTheShowing(change, false, 199, PromptChoice::Deny); // Enter after it
        AnswerDoesNotOutliveTheShowing(change, true, 199, PromptChoice::Deny);
        AnswerDoesNotOutliveTheShowing(change, true, 205, PromptChoice::Deny); // 'y' within its quiet second
        AnswerDoesNotOutliveTheShowing(change, true, 320, PromptChoice::AllowOnce);
    }
    LongNameStaysInside();
    NameIsBounded();
    PointerDoesNotReachTheDesktop(true);
    PointerDoesNotReachTheDesktop(false);
    ButtonsHeldAcrossThePrompt();
    AnswerCountsOnlyWhenShown();
    LoginGateEndsThePrompt();
    LoginGateRemovesALeftoverPrompt();
    SecureScreenRemovesALeftoverPrompt();
    return ::duetos_host_test::finish_main("desktop_compose_screen");
}
