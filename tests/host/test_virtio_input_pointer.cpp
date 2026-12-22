// Hosted test for the pointer half of the virtio-input event decoder
// (kernel/drivers/virtio/virtio_input.cpp). The device writes any 32-bit value
// into an event, so a frame's sums and the step between two positions must
// saturate: a wrapped one sends the cursor the wrong way.
//
// Real code under test, compiled verbatim: the decoder up to and including
// TranslateRecord. MouseInjectPacket is a recording fake.
#include "host_test_helper.h"

#include "drivers/input/held_keys.h"
#include "drivers/input/hid_keyboard.h"
#include "drivers/input/keymaps.h"
#include "drivers/input/pointer_abs.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/irq_poll_gate.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <initializer_list>

using namespace duetos;

namespace
{
drivers::input::MousePacket g_last{};
u32 g_packets = 0;
} // namespace

namespace duetos::drivers::input
{
void MouseInjectPacket(const MousePacket& p)
{
    g_last = p;
    ++g_packets;
}
void HidKeyboardDeliverEvent(const KeyEvent&) {}
const char* Ps2KeyboardActiveLowerMap()
{
    return kKeymapDefault.lower;
}
const char* Ps2KeyboardActiveUpperMap()
{
    return kKeymapDefault.upper;
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    return kKeymapDefault;
}
} // namespace duetos::drivers::input

namespace duetos::drivers::virtio
{
bool VirtioInputSetLeds(u8)
{
    return true;
}
namespace
{
#include "virtio_input_decoder.inc"

constexpr u16 kSyn = 0;
constexpr u16 kRel = 2;
constexpr u16 kAbs = 3;
constexpr i32 kMax = 0x7FFFFFFF;
constexpr i32 kMin = -kMax - 1;

void Feed(u16 type, u16 code, i32 value)
{
    virtio_input_event e{};
    e.type = type;
    e.code = code;
    e.value = static_cast<u32>(value);
    TranslateRecord(e, g_inputs[0]);
}

void Relative()
{
    for (const i32 far : {kMax, kMin})
    {
        for (const u16 axis : {u16{0}, u16{1}, u16{8}}) // REL_X, REL_Y, REL_WHEEL
        {
            Feed(kRel, axis, far);
            Feed(kRel, axis, far > 0 ? 1 : -1);
        }
        Feed(kSyn, 0, 0);
        EXPECT_EQ(g_last.dx, far);
        EXPECT_EQ(g_last.dy, far);
        EXPECT_EQ(g_last.dz, far);
    }
    Feed(kRel, 0, -3);
    Feed(kRel, 0, 5);
    Feed(kRel, 1, -7);
    Feed(kSyn, 0, 0);
    EXPECT_EQ(g_last.dx, 2);
    EXPECT_EQ(g_last.dy, -7);
    EXPECT_EQ(g_last.dz, 0);
}

void Absolute()
{
    for (const u16 axis : {u16{0}, u16{1}}) // ABS_X, ABS_Y
    {
        Feed(kAbs, axis, kMin); // the first position is only the baseline
    }
    for (const i32 to : {kMax, kMin})
    {
        for (const u16 axis : {u16{0}, u16{1}})
        {
            Feed(kAbs, axis, to);
        }
        Feed(kSyn, 0, 0);
        EXPECT_EQ(g_last.dx, to);
        EXPECT_EQ(g_last.dy, to);
    }
    // Two positions in one frame add up, also with motion already in it.
    Feed(kRel, 0, 1);
    Feed(kAbs, 0, kMin + 10);
    Feed(kAbs, 0, kMin + 30);
    Feed(kSyn, 0, 0);
    EXPECT_EQ(g_last.dx, 31);
    Feed(kRel, 0, kMax);
    Feed(kAbs, 0, 0);
    Feed(kSyn, 0, 0);
    EXPECT_EQ(g_last.dx, kMax);
}

} // namespace
} // namespace duetos::drivers::virtio

int main()
{
    duetos::drivers::virtio::Relative();
    duetos::drivers::virtio::Absolute();
    EXPECT_EQ(g_packets, 7u);
    return ::duetos_host_test::finish_main("test_virtio_input_pointer");
}
