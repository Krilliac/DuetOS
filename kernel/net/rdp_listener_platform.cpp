#include "net/rdp_listener.h"

#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/video/framebuffer.h"
#include "fs/pkg_vfs_store.h"
#include "shell/shell_pkg_rdp.h"

/*
 * Kernel side of the RDP listener: binds the service to the global RDP session bridge, the
 * framebuffer and the input queues, and hands the shell its `rdp listen` operations.
 * Not linked into host tests (they supply their own ListenerPlatform).
 */

namespace duetos::net::rdp::listener
{

namespace
{

namespace input = duetos::drivers::input;

// rdp_listener.cpp restates these values to stay free of driver headers.
static_assert(input::kKeyModShift == 1u && input::kKeyModCtrl == 2u && input::kKeyModAlt == 4u);
static_assert(input::kKeyArrowUp == 0x100 && input::kKeyDelete == 0x109 && input::kKeyF1 == 0x10A &&
              input::kKeyF12 == 0x115);
static_assert(input::kMouseButtonLeft == 1u && input::kMouseButtonRight == 2u && input::kMouseButtonMiddle == 4u);

void Begin(void*)
{
    fs::pkg::GlobalRdpTransportBegin();
}

RdpServerStatus Process(void*, const u8* in, usize in_len, u8* out, usize out_cap, usize* out_len)
{
    return fs::pkg::GlobalRdpProcessPdu(in, in_len, out, out_cap, out_len);
}

RdpServerStatus Activate(void*)
{
    return fs::pkg::GlobalRdpActivate();
}

RdpServerState State(void*)
{
    return fs::pkg::GlobalRdpState();
}

void SetInputSink(RdpInputSink sink, void* ctx)
{
    fs::pkg::GlobalRdpSetInputSink(sink, ctx);
}

RdpServerStatus ScanTiles(u8* prev_fb, const u8* curr_fb, u16 w, u16 h, u32 stride, RdpTileSink sink, void* sink_ctx)
{
    return fs::pkg::GlobalRdpScanTiles(prev_fb, curr_fb, w, h, stride, sink, sink_ctx);
}

bool Framebuffer(FramebufferView* out)
{
    const drivers::video::FramebufferInfo fb = drivers::video::FramebufferGet();
    if (fb.virt == nullptr || fb.width == 0 || fb.height == 0 || fb.width > 0xFFFFu || fb.height > 0xFFFFu)
        return false;
    out->pixels = static_cast<const u8*>(fb.virt);
    out->width = static_cast<u16>(fb.width);
    out->height = static_cast<u16>(fb.height);
    out->stride_bytes = fb.pitch;
    out->bpp = fb.bpp;
    return true;
}

void InjectKey(u16 code, u8 modifiers, bool release)
{
    input::KeyEvent ev{};
    ev.code = code;
    ev.modifiers = modifiers;
    ev.is_release = release;
    // A network client is never local presence: owner-authority prompts refuse remote-tagged keys.
    ev.source = input::kKeySourceRemote;
    input::KeyboardInjectEvent(ev);
}

void InjectMouse(i32 dx, i32 dy, i32 dz, u8 buttons)
{
    input::MousePacket pk{};
    pk.dx = dx;
    pk.dy = dy;
    pk.dz = dz;
    pk.buttons = buttons;
    // Same provenance as InjectKey: a network client's pointer is never local presence.
    pk.source = input::InputSource::Remote;
    input::MouseInjectPacket(pk);
}

constexpr ListenerPlatform kPlatform = {
    .session = {Begin, Process, Activate, State, nullptr},
    .set_input_sink = SetInputSink,
    .scan_tiles = ScanTiles,
    .framebuffer = Framebuffer,
    .inject_key = InjectKey,
    .inject_mouse = InjectMouse,
};

constexpr core::shell::internal::RdpListenerShellOps kShellOps = {ListenerStatusRead, ListenerStart, ListenerStop};

} // namespace

void ListenerInit()
{
    ListenerSetPlatform(&kPlatform);
    core::shell::internal::SetShellRdpListenerOps(&kShellOps);
}

} // namespace duetos::net::rdp::listener
