// tests/host/test_bochs_vbe_clear.cpp
//
// What a register sequence of the Bochs VBE driver does to the video memory.
// Runs the real VbeSetMode, VbeSetEnabled and VbeQuery (extracted from
// kernel/drivers/gpu/bochs_vbe.cpp) against a model of the controller: it
// clears the visible part of the video memory when the ENABLED bit goes from
// 0 to 1 without NOCLEARMEM, as the Bochs and QEMU devices do.
//
// A mode switch must leave black, because the old picture at the new pitch is
// a screen of sheared stripes until the next compose. Everything else that
// touches the same register (DPMS off and on, the capability query) must
// leave the picture alone. Whoever clears the memory also tells the
// compositor that the frame it presented last is gone.
//
// While the controller is off the adapter falls back to its legacy VGA decode:
// the same memory, one byte a pixel, through the 256-entry palette. That is the
// picture as a screen of stripes, for the moment of a mode switch and for as
// long as DPMS keeps the display off. The model notes every time the
// controller goes off and that decode shows anything but black. BochsApplyMode
// (modeset_bochs.h) runs here over the real VbeSetMode.

#include "host_test_helper.h"

#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/modeset_bochs.h"
#include "drivers/gpu/vga_palette.h"

#include <algorithm>
#include <vector>

using duetos::u16;
using duetos::u32;

namespace
{

constexpr u16 kMaxX = 2560;
constexpr u16 kMaxY = 1600;

struct Controller
{
    u16 index = 0;
    u16 regs[10] = {0xB0C5, 1280, 800, 32, 0x41, 0, 1280, 800, 0, 0};
    std::vector<u32> vram = std::vector<u32>(static_cast<size_t>(kMaxX) * kMaxY, 0x00ABCDEFu);
    u32 clears = 0;
    // The palette as the firmware leaves it: any entry may be a colour.
    std::vector<u16> palette = std::vector<u16>(256u * 3u, 0x2Au);
    u32 palette_at = 0;
    u32 offs = 0;              // ENABLED went from 1 to 0
    u32 offs_with_picture = 0; // ... and the legacy decode showed something
};
Controller g_dev;
u32 g_snapshot_drops = 0;

bool VisibleIsBlack()
{
    const size_t pixels = static_cast<size_t>(g_dev.regs[1]) * g_dev.regs[2];
    return std::all_of(g_dev.vram.begin(), g_dev.vram.begin() + static_cast<std::ptrdiff_t>(pixels),
                       [](u32 px) { return px == 0u; });
}
bool PictureIsIntact()
{
    return std::all_of(g_dev.vram.begin(), g_dev.vram.end(), [](u32 px) { return px == 0x00ABCDEFu; });
}

// What the adapter shows while the controller is off.
bool LegacyDecodeIsBlack()
{
    return VisibleIsBlack() ||
           std::all_of(g_dev.palette.begin(), g_dev.palette.end(), [](u16 level) { return level == 0u; });
}

} // namespace

namespace duetos::arch
{
void Outb(u16 port, duetos::u8 value)
{
    if (port == 0x3C8)
    {
        g_dev.palette_at = value * 3u;
        return;
    }
    EXPECT_EQ(port, 0x3C9);
    g_dev.palette[g_dev.palette_at] = value;
    g_dev.palette_at = (g_dev.palette_at + 1u) % (256u * 3u);
}
void Outw(u16 port, u16 value)
{
    if (port == 0x01CE)
    {
        g_dev.index = value;
        return;
    }
    EXPECT_EQ(port, 0x01CF);
    constexpr u16 kEnable = 4;
    if (g_dev.index == kEnable && (value & 0x01) == 0 && (g_dev.regs[kEnable] & 0x01) != 0)
    {
        ++g_dev.offs;
        g_dev.offs_with_picture += LegacyDecodeIsBlack() ? 0u : 1u;
    }
    if (g_dev.index == kEnable && (value & 0x01) != 0 && (g_dev.regs[kEnable] & 0x01) == 0 && (value & 0x80) == 0)
    {
        const size_t pixels = static_cast<size_t>(g_dev.regs[1]) * g_dev.regs[2];
        std::fill_n(g_dev.vram.begin(), pixels, 0u);
        ++g_dev.clears;
    }
    if (g_dev.index == 1)
        value = std::min(value, kMaxX);
    if (g_dev.index == 2)
        value = std::min(value, kMaxY);
    if (g_dev.index != 0 && g_dev.index < 10)
        g_dev.regs[g_dev.index] = value;
}
u16 Inw(u16)
{
    const bool caps = (g_dev.regs[4] & 0x02) != 0;
    if (caps && g_dev.index == 1)
        return kMaxX;
    if (caps && g_dev.index == 2)
        return kMaxY;
    return g_dev.index < 10 ? g_dev.regs[g_dev.index] : 0;
}
void SerialWrite(const char*) {}
void SerialWriteHex(duetos::u64) {}
} // namespace duetos::arch

namespace duetos::drivers::video
{
void FramebufferDropSnapshot()
{
    ++g_snapshot_drops;
}
// Tells the holder of the screen that its picture is gone.
u32 g_pixels_lost = 0;
void FramebufferPixelsLost()
{
    ++g_pixels_lost;
}
} // namespace duetos::drivers::video

namespace duetos::drivers::gpu
{
namespace
{
#include "bvc_registers.inc"
} // namespace
#include "bvc_query.inc"
#include "bvc_set_mode.inc"
#include "bvc_set_enabled.inc"
} // namespace duetos::drivers::gpu

using namespace duetos::drivers::gpu;

namespace
{
constexpr duetos::u64 kBar0 = 0xFD000000ull;

// The kernel's Bochs backend (modeset.cpp) over the model: the real VbeSetMode
// and VbeQuery, a framebuffer that is the start of the video memory.
struct ModelBackend
{
    BochsFramebuffer fb{kBar0, 1280u, 800u, 1280u * 4u};
    u32 fail_rebind_on = 0; // the Nth call fails
    u32 rebinds = 0;

    static bool ModesetBlocked() { return false; }
    static BochsPciBar FindPci() { return BochsPciBar{BochsPciStatus::kFound, kBar0, 32ull << 20}; }
    static VbeCaps QueryCaps() { return VbeQuery(); }
    BochsFramebuffer Framebuffer() const { return fb; }
    static bool SetMode(u16 w, u16 h) { return VbeSetMode(w, h, 32u); }
    bool Rebind(duetos::u64 phys, u32 w, u32 h, u32 pitch)
    {
        if (++rebinds == fail_rebind_on)
            return false;
        fb = BochsFramebuffer{phys, w, h, pitch};
        return true;
    }
    static void EnableWriteCombining() {}
    static void DropComposeBuffers() {}
    static void Log(const char*) {}
};

void PaintPicture()
{
    std::fill(g_dev.vram.begin(), g_dev.vram.end(), 0x00ABCDEFu);
    g_dev.offs = 0;
    g_dev.offs_with_picture = 0;
}

// r4-1: the controller never goes off over a picture, whatever becomes of the
// switch, and a request that is turned down before the device is touched
// leaves the picture alone.
void TestTheControllerGoesOffOverBlack()
{
    g_dev = Controller{};
    ModelBackend be;
    BochsVbeState st{};
    EXPECT_TRUE(BochsProbe(be, st).available);

    const u16 modes[][2] = {{1280, 720}, {1280, 800}, {800, 600}, {1920, 1080}, {kMaxX, kMaxY}, {1, 1}};
    for (const auto& mode : modes)
    {
        PaintPicture();
        EXPECT_TRUE(BochsApplyMode(be, st, mode[0], mode[1], nullptr) == DisplaySetModeResult::kApplied);
        EXPECT_EQ(g_dev.offs, 1u);
        EXPECT_EQ(g_dev.offs_with_picture, 0u);
        EXPECT_TRUE(VisibleIsBlack());
    }

    // Programmed, then the framebuffer cannot follow: off twice, black twice.
    PaintPicture();
    be.fail_rebind_on = be.rebinds + 1u;
    EXPECT_TRUE(BochsApplyMode(be, st, 1024, 768, nullptr) == DisplaySetModeResult::kRecoveredPrior);
    EXPECT_EQ(g_dev.offs, 2u);
    EXPECT_EQ(g_dev.offs_with_picture, 0u);

    // Already there, or beyond the controller: nothing is painted over.
    (void)BochsApplyMode(be, st, 1280, 800, nullptr);
    PaintPicture();
    EXPECT_TRUE(BochsApplyMode(be, st, 1280, 800, nullptr) == DisplaySetModeResult::kApplied);
    EXPECT_TRUE(BochsApplyMode(be, st, kMaxX + 1u, 800, nullptr) == DisplaySetModeResult::kFailed);
    EXPECT_TRUE(BochsApplyMode(be, st, 0, 0, nullptr) == DisplaySetModeResult::kFailed);
    EXPECT_EQ(g_dev.offs, 0u);
    EXPECT_TRUE(PictureIsIntact());
}

// The same decode shows for as long as DPMS keeps the display off, and in the
// middle of a capability query (every DPMS change asks one first).
void TestADisplayThatIsOffIsBlack()
{
    g_dev = Controller{};
    PaintPicture();
    EXPECT_TRUE(VbeQuery().enabled);
    EXPECT_EQ(g_dev.offs, 0u); // it asks without switching anything off
    EXPECT_TRUE(VbeSetEnabled(false));
    EXPECT_EQ(g_dev.offs, 1u);
    EXPECT_EQ(g_dev.offs_with_picture, 0u);
    EXPECT_TRUE(LegacyDecodeIsBlack());
    // Off already: a query neither wakes it nor claims it is on.
    EXPECT_FALSE(VbeQuery().enabled);
    EXPECT_EQ(g_dev.regs[4] & 0x01, 0);
    const u32 lost_before = duetos::drivers::video::g_pixels_lost;
    EXPECT_TRUE(VbeSetEnabled(true));
    EXPECT_TRUE(duetos::drivers::video::g_pixels_lost > lost_before); // whoever holds the screen paints again
    EXPECT_TRUE(PictureIsIntact());

    // A driver-domain restart or another owner of the DAC loads the palette
    // again: the next time the display goes off it is black all the same.
    g_dev.palette.assign(256u * 3u, 0x3Fu);
    EXPECT_TRUE(VbeSetEnabled(false));
    EXPECT_EQ(g_dev.offs_with_picture, 0u);
    EXPECT_TRUE(VbeSetEnabled(true));
}
} // namespace

int main()
{
    TestTheControllerGoesOffOverBlack();
    TestADisplayThatIsOffIsBlack();
    g_dev = Controller{};

    // A switch, smaller and larger, and back.
    const u16 modes[][2] = {{800, 600}, {1920, 1080}, {1280, 800}, {kMaxX, kMaxY}};
    for (const auto& mode : modes)
    {
        std::fill(g_dev.vram.begin(), g_dev.vram.end(), 0x00ABCDEFu);
        g_snapshot_drops = 0;
        EXPECT_TRUE(VbeSetMode(mode[0], mode[1], 32));
        EXPECT_EQ(g_dev.regs[1], mode[0]);
        EXPECT_EQ(g_dev.regs[2], mode[1]);
        EXPECT_EQ(g_dev.regs[4] & 0x41, 0x41); // on, with the linear framebuffer
        EXPECT_TRUE(VisibleIsBlack());
        EXPECT_TRUE(g_snapshot_drops >= 1u);
    }

    // Blank and wake (DPMS), and the capability query, keep the picture.
    std::fill(g_dev.vram.begin(), g_dev.vram.end(), 0x00ABCDEFu);
    g_dev.clears = 0;
    EXPECT_TRUE(VbeSetEnabled(false));
    EXPECT_TRUE(VbeSetEnabled(true));
    EXPECT_TRUE(PictureIsIntact());
    const VbeCaps caps = VbeQuery();
    EXPECT_TRUE(caps.present && caps.enabled);
    EXPECT_EQ(caps.max_xres, kMaxX);
    EXPECT_EQ(caps.cur_xres, kMaxX);
    EXPECT_TRUE(PictureIsIntact());
    EXPECT_TRUE(VbeSetEnabled(false));
    EXPECT_TRUE(VbeSetEnabled(true));
    EXPECT_TRUE(PictureIsIntact());
    EXPECT_EQ(g_dev.clears, 0u);

    // A mode the controller clips is refused. The memory was cleared by then,
    // so the compositor must know (the rollback programs the old mode again).
    g_snapshot_drops = 0;
    EXPECT_FALSE(VbeSetMode(kMaxX + 1, 600, 32));
    EXPECT_TRUE(g_snapshot_drops >= 1u);

    // Another device behind the ports: nothing is written.
    g_dev.regs[0] = 0xFFFF;
    std::fill(g_dev.vram.begin(), g_dev.vram.end(), 0x00ABCDEFu);
    EXPECT_FALSE(VbeSetMode(800, 600, 32));
    EXPECT_TRUE(PictureIsIntact());

    return duetos_host_test::finish_main("bochs_vbe_clear");
}
