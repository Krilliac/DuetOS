// Hosted regression test for absolute USB pointers (hw-usb-abs-pointer).
//
// A HID pointer whose X/Y Input item is Absolute (QEMU usb-tablet, which most
// VM managers attach by default, USB touch screens, pen tablets) reports a
// position, not a movement. The driver injected that position as a relative
// delta, so a 0..32767 coordinate was added to the cursor on every report and
// the pointer flew into the bottom-right corner.
//
// Real code under test: the usbhid Rust crate (descriptor walk), its
// hid_descriptor.cpp wrapper, HidMouseInjectWithLayout in xhci_input.cpp and
// the coalescer the mouse reader folds packets with. MouseInjectPacket is a
// recording fake; Cursor below applies packets the way the mouse reader does.

#include "host_test_helper.h"

#include "drivers/input/hid_keyboard.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/video/alt_tab_hud_core.h"

#if __has_include("drivers/input/pointer_abs.h")
#include "drivers/input/pointer_abs.h"
#define HAVE_POINTER_ABS 1
#endif

#include <vector>

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::input::MousePacket;
namespace hid = duetos::drivers::usb::hid;
namespace xi = duetos::drivers::usb::xhci::internal;

// ASSERT_* return a value from main(); this one leaves a void case.
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace
{
std::vector<MousePacket> g_packets;
} // namespace

// ---- fakes for what the linked TUs reach outside themselves ----
extern "C" void rust_eh_personality() {}

namespace duetos::drivers::input
{
void MouseInjectPacket(const MousePacket& p)
{
    g_packets.push_back(p);
}
void HidKeyboardDeliverEvent(const KeyEvent&) {}
void HidKeyboardBootReportStep(u8*, const u8*, HeldKeys*) {}
KeyEvent HidKeyboardMakeEvent(u8, u8, bool)
{
    return {};
}
KeyEvent HidKeyboardKeyEvent(HeldKeys*, u8, u8, bool)
{
    return {};
}
} // namespace duetos::drivers::input

namespace duetos::drivers::usb::xhci::internal
{
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
DeviceState* DeviceOpAcquireByToken(u64)
{
    return nullptr;
}
void DeviceOpRelease(DeviceState&) {}
bool XhciSendHidOutputReportByToken(u64, u8, u8, u8, const u8*, u32, u32*)
{
    return false;
}
bool XhciSendHidOutputReportChecked(u8, u32, u8, u8, u8, const u8*, u32)
{
    return false;
}
} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC %s: %s (%llu)\n", subsystem, message, static_cast<unsigned long long>(value));
    std::exit(1);
}
} // namespace duetos::core

namespace
{

// QEMU hw/usb/dev-hid.c qemu_tablet_hid_report_descriptor.
constexpr u8 kQemuTablet[] = {
    0x05, 0x01,       // Usage Page (Generic Desktop)
    0x09, 0x02,       // Usage (Mouse)
    0xA1, 0x01,       // Collection (Application)
    0x09, 0x01,       //   Usage (Pointer)
    0xA1, 0x00,       //   Collection (Physical)
    0x05, 0x09,       //     Usage Page (Button)
    0x19, 0x01,       //     Usage Minimum (1)
    0x29, 0x05,       //     Usage Maximum (5)
    0x15, 0x00,       //     Logical Minimum (0)
    0x25, 0x01,       //     Logical Maximum (1)
    0x95, 0x05,       //     Report Count (5)
    0x75, 0x01,       //     Report Size (1)
    0x81, 0x02,       //     Input (Data, Var, Abs)
    0x95, 0x01,       //     Report Count (1)
    0x75, 0x03,       //     Report Size (3)
    0x81, 0x01,       //     Input (Const)
    0x05, 0x01,       //     Usage Page (Generic Desktop)
    0x09, 0x30,       //     Usage (X)
    0x09, 0x31,       //     Usage (Y)
    0x15, 0x00,       //     Logical Minimum (0)
    0x26, 0xFF, 0x7F, //     Logical Maximum (0x7fff)
    0x35, 0x00,       //     Physical Minimum (0)
    0x46, 0xFF, 0x7F, //     Physical Maximum (0x7fff)
    0x75, 0x10,       //     Report Size (16)
    0x95, 0x02,       //     Report Count (2)
    0x81, 0x02,       //     Input (Data, Var, Abs)
    0x05, 0x01,       //     Usage Page (Generic Desktop)
    0x09, 0x38,       //     Usage (Wheel)
    0x15, 0x81,       //     Logical Minimum (-0x7f)
    0x25, 0x7F,       //     Logical Maximum (0x7f)
    0x35, 0x00,       //     Physical Minimum (same as logical)
    0x45, 0x00,       //     Physical Maximum (same as logical)
    0x75, 0x08,       //     Report Size (8)
    0x95, 0x01,       //     Report Count (1)
    0x81, 0x06,       //     Input (Data, Var, Rel)
    0xC0,             //   End Collection
    0xC0,             // End Collection
};

// 16-bit relative X/Y mouse: 5 buttons, X, Y, wheel.
constexpr u8 kRelative16[] = {
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25,
    0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x03, 0x81, 0x01, 0x05, 0x01,
    0x09, 0x30, 0x09, 0x31, 0x16, 0x01, 0x80, 0x26, 0xFF, 0x7F, 0x75, 0x10, 0x95, 0x02, 0x81,
    0x06, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xC0,
};

struct Cursor
{
    i32 x;
    i32 y;
    i32 w;
    i32 h;

    // The mouse reader: resolve the packet against the cursor, then move.
    MousePacket Apply(const MousePacket& in)
    {
        MousePacket p = in;
#if defined(HAVE_POINTER_ABS)
        p = duetos::drivers::input::ResolveAbsolutePacket(in, static_cast<u32>(x), static_cast<u32>(y),
                                                          static_cast<u32>(w), static_cast<u32>(h));
#endif
        x = Clamp(x + p.dx, w);
        y = Clamp(y + p.dy, h);
        return p;
    }

    static i32 Clamp(i32 v, i32 extent) { return v < 0 ? 0 : (v >= extent ? extent - 1 : v); }
};

hid::HidMouseLayout Extract(const u8* desc, u32 len)
{
    hid::HidMouseLayout layout{};
    EXPECT_TRUE(hid::HidExtractMouseLayout(desc, len, &layout));
    return layout;
}

std::vector<MousePacket> Inject(const hid::HidMouseLayout& layout, const std::vector<u8>& report)
{
    g_packets.clear();
    xi::HidMouseInjectWithLayout(report.data(), static_cast<u32>(report.size()), &layout);
    return g_packets;
}

std::vector<u8> TabletReport(u8 buttons, u16 x, u16 y, u8 wheel = 0)
{
    return {buttons, static_cast<u8>(x), static_cast<u8>(x >> 8), static_cast<u8>(y), static_cast<u8>(y >> 8), wheel};
}

i32 Abs(i32 v)
{
    return v < 0 ? -v : v;
}

void TestTabletSmallMove()
{
    const auto layout = Extract(kQemuTablet, sizeof(kQemuTablet));
    Cursor cur{500, 300, 1024, 768};

    auto first = Inject(layout, TabletReport(0, 16000, 16000));
    REQUIRE(first.size() == 1);
    (void)cur.Apply(first[0]);
    // 16000 / 32767 of 1023 and of 767.
    EXPECT_TRUE(Abs(cur.x - 499) <= 1);
    EXPECT_TRUE(Abs(cur.y - 374) <= 1);

    auto second = Inject(layout, TabletReport(0, 16100, 16000));
    REQUIRE(second.size() == 1);
    const MousePacket moved = cur.Apply(second[0]);
    std::printf("tablet (16000,16000)->(16100,16000): dx=%d dy=%d cursor=(%d,%d)\n", moved.dx, moved.dy, cur.x, cur.y);
    EXPECT_TRUE(moved.dx >= 2 && moved.dx <= 4);
    EXPECT_EQ(moved.dy, 0);
}

void TestTabletReachesEveryPoint()
{
    const auto layout = Extract(kQemuTablet, sizeof(kQemuTablet));
    Cursor cur{10, 10, 1280, 800};
    const i32 points[][2] = {{0, 0}, {1279, 799}, {640, 400}, {17, 783}, {1200, 3}};
    for (const auto& pt : points)
    {
        const u16 rx = static_cast<u16>((pt[0] * 32767 + 639) / 1279);
        const u16 ry = static_cast<u16>((pt[1] * 32767 + 399) / 799);
        for (const MousePacket& p : Inject(layout, TabletReport(1, rx, ry)))
            (void)cur.Apply(p);
        EXPECT_TRUE(Abs(cur.x - pt[0]) <= 1);
        EXPECT_TRUE(Abs(cur.y - pt[1]) <= 1);
    }
}

void TestTabletButtonsAndWheel()
{
    const auto layout = Extract(kQemuTablet, sizeof(kQemuTablet));
    const auto got = Inject(layout, TabletReport(0x03, 100, 100, 0xFF));
    REQUIRE(got.size() == 1);
    EXPECT_EQ(static_cast<int>(got[0].buttons),
              duetos::drivers::input::kMouseButtonLeft | duetos::drivers::input::kMouseButtonRight);
    EXPECT_EQ(got[0].dz, -1);
}

// A device that stops reporting short (fewer bytes than the layout needs) has
// not reported a position; it must not read as (0, 0).
void TestShortReportKeepsPosition()
{
    const auto layout = Extract(kQemuTablet, sizeof(kQemuTablet));
    Cursor cur{500, 300, 1024, 768};
    for (const MousePacket& p : Inject(layout, {0x00, 0x00, 0x00}))
        (void)cur.Apply(p);
    EXPECT_EQ(cur.x, 500);
    EXPECT_EQ(cur.y, 300);
}

// HID 1.11 6.2.2.5: a value outside the logical range is the null state (pen
// out of range); the cursor stays.
void TestNullStateKeepsPosition()
{
    const auto layout = Extract(kQemuTablet, sizeof(kQemuTablet));
    Cursor cur{500, 300, 1024, 768};
    for (const MousePacket& p : Inject(layout, TabletReport(0, 0xFFFF, 0xFFFF)))
        (void)cur.Apply(p);
    EXPECT_EQ(cur.x, 500);
    EXPECT_EQ(cur.y, 300);
}

// Two positions queued before the reader runs: the last one wins. Summing the
// two deltas would overshoot.
void TestCoalescedPositions()
{
    const auto layout = Extract(kQemuTablet, sizeof(kQemuTablet));
    Cursor cur{0, 0, 1024, 768};
    std::vector<MousePacket> queue;
    for (u16 v : {u16{8000}, u16{16000}, u16{24000}})
        for (const MousePacket& p : Inject(layout, TabletReport(0, v, v)))
            queue.push_back(p);
    REQUIRE(queue.size() == 3);
    MousePacket acc = queue[0];
    u32 next = 1;
    bool pending = false;
    MousePacket parked{};
    (void)duetos::drivers::video::CoalesceSameButtonPackets(acc, pending, parked,
                                                            [&](MousePacket* out)
                                                            {
                                                                if (next >= queue.size())
                                                                    return false;
                                                                *out = queue[next++];
                                                                return true;
                                                            });
    (void)cur.Apply(acc);
    EXPECT_TRUE(Abs(cur.x - 749) <= 1); // 24000 / 32767 of 1023
    EXPECT_TRUE(Abs(cur.y - 562) <= 1); // 24000 / 32767 of 767
}

// Relative mice stay exactly as they were: raw deltas, no scaling.
void TestRelativeMouseUnchanged()
{
    const auto layout = Extract(kRelative16, sizeof(kRelative16));
    const auto got = Inject(layout, {0x01, 0x2C, 0x01, 0x18, 0xFC, 0x01}); // +300, -1000, wheel +1
    REQUIRE(got.size() == 1);
    Cursor cur{500, 5000, 10000, 10000};
    const MousePacket p = cur.Apply(got[0]);
    EXPECT_EQ(p.dx, 300);
    EXPECT_EQ(p.dy, -1000);
    EXPECT_EQ(p.dz, 1);
    EXPECT_EQ(cur.x, 800);
    EXPECT_EQ(cur.y, 4000);
}

// A position and, in the same frame, the largest motion a 32-bit relative axis
// can report: the cursor ends at the edge the motion points to.
void TestPositionThenLargestMotion()
{
    constexpr i32 kMax = 0x7FFFFFFF;
    for (const i32 motion : {kMax, -kMax - 1})
    {
        MousePacket acc{};
        acc.absolute = true;
        acc.abs_x = motion > 0 ? 0xFFFF : 0;
        acc.abs_y = acc.abs_x;
        bool sent = false;
        bool pending = false;
        MousePacket parked{};
        (void)duetos::drivers::video::CoalesceSameButtonPackets(acc, pending, parked,
                                                                [&](MousePacket* out)
                                                                {
                                                                    if (sent)
                                                                        return false;
                                                                    sent = true;
                                                                    *out = MousePacket{};
                                                                    out->dx = motion;
                                                                    out->dy = motion;
                                                                    return true;
                                                                });
        EXPECT_FALSE(pending);
        const MousePacket p = duetos::drivers::input::ResolveAbsolutePacket(acc, motion > 0 ? 0u : 1023u,
                                                                            motion > 0 ? 0u : 767u, 1024, 768);
        EXPECT_EQ(p.dx, motion);
        EXPECT_EQ(p.dy, motion);
    }
}

// The speed setting doubles at most; the product must not wrap either.
void TestScaledMotion()
{
    using duetos::drivers::input::ScalePointerMotion;
    constexpr i32 kMax = 0x7FFFFFFF;
    EXPECT_EQ(ScalePointerMotion(kMax, 255), kMax);
    EXPECT_EQ(ScalePointerMotion(-kMax - 1, 255), -kMax - 1);
    EXPECT_EQ(ScalePointerMotion(kMax, 128), kMax);
    EXPECT_EQ(ScalePointerMotion(-10, 64), -5);
    EXPECT_EQ(ScalePointerMotion(-1, 64), 0);
    EXPECT_EQ(ScalePointerMotion(100, 0), 0);
}

} // namespace

int main()
{
    TestTabletSmallMove();
    TestTabletReachesEveryPoint();
    TestTabletButtonsAndWheel();
    TestShortReportKeepsPosition();
    TestNullStateKeepsPosition();
    TestCoalescedPositions();
    TestRelativeMouseUnchanged();
    TestPositionThenLargestMotion();
    TestScaledMotion();
    return ::duetos_host_test::finish_main("test_hid_absolute_pointer");
}
