// Input provenance: the drsh desktop channel's key events and mouse packets
// are Remote; every other producer (value-initialised events) is Local, and
// the layouts the input rings copy by value keep their size.
#include "net/drsh/drsh_desktop_wire.h"

#include <cstdio>

using duetos::drivers::input::InputSource;
using duetos::drivers::input::KeyEvent;
using duetos::drivers::input::MousePacket;
namespace dw = duetos::net::drsh::desktop_wire;

static_assert(sizeof(KeyEvent) == 6, "KeyEvent layout changed");
static_assert(sizeof(MousePacket) == 20, "MousePacket layout changed"); // 16 bytes plus the absolute position
static_assert(static_cast<unsigned>(InputSource::Local) == 0, "Local must be the zero value");

static int g_fail = 0;
static void Check(bool ok, const char* what)
{
    if (!ok)
    {
        std::printf("FAIL: %s\n", what);
        ++g_fail;
    }
}

int main()
{
    // Value-initialised events (PS/2 decoder, USB/BT HID, virtio, broker wake) are Local.
    const KeyEvent hid{};
    Check(hid.source == InputSource::Local, "value-initialised KeyEvent is Local");
    const MousePacket mouse{};
    Check(mouse.source == InputSource::Local, "value-initialised MousePacket is Local");

    dw::KeyInput in{};
    in.code = 0x41;
    in.modifiers = 0x02;
    in.pressed = true;
    const KeyEvent press = dw::MakeRemoteKeyEvent(in);
    Check(press.source == InputSource::Remote, "drsh key press is Remote");
    Check(press.code == 0x41 && press.modifiers == 0x02 && !press.is_release, "drsh key fields carried");
    in.pressed = false;
    const KeyEvent release = dw::MakeRemoteKeyEvent(in);
    Check(release.source == InputSource::Remote && release.is_release, "drsh key release is Remote");

    const MousePacket step = dw::MakeRemoteMousePacket(0x01, -7, 12);
    Check(step.source == InputSource::Remote, "drsh mouse packet is Remote");
    Check(step.buttons == 0x01 && step.dx == -7 && step.dy == 12 && step.dz == 0, "drsh mouse fields carried");

    // Secure attention chord (Ctrl+Alt+K): only a Local source may end a session.
    Check(duetos::drivers::input::SecureAttentionChordAllowed(hid.source), "Local chord allowed");
    Check(!duetos::drivers::input::SecureAttentionChordAllowed(press.source), "Remote (drsh) chord refused");

    if (g_fail == 0)
        std::printf("test_drsh_input_source: PASS\n");
    return g_fail == 0 ? 0 : 1;
}
