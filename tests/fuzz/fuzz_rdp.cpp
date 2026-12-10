// libFuzzer harness for the DuetOS RDP wire protocol codec & authenticated server:
//   - kernel/net/rdp_proto.cpp:
//       DecodeX224ConnectionPdu, DecodeMcsConnectPdu, DecodeMcsChannelPdu,
//       DecodeRdpTile, ApplyRdpTileToFramebuffer, DecodeFastPathInputPdu
//   - kernel/net/rdp_server.cpp:
//       RdpServerSession::ProcessClientPdu (full handshake FSM, lock-screen gate,
//       Fast-Path input replay)
//
// Byte 0 selects the parser / server mode (0..7) so seeds hit every entry point
// immediately on cycle 1 while libFuzzer mutates freely across modes. Inputs
// larger than 8192 bytes are rejected early to bound per-iteration work.

#include "debug/probes.h"
#include "net/rdp_proto.h"
#include "net/rdp_server.h"
#include "security/session_switch.h"

#include <cstddef>
#include <cstdint>

// session_switch.cpp's boot self-test references ProbeFire; the fuzz harness
// never invokes the boot self-test, so provide a no-op stub (same pattern as
// fuzz_ec.cpp).
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
using namespace duetos::net::rdp;
using namespace duetos::security::session;

constexpr usize kMaxFuzzInputBytes = 8192u;
constexpr u16 kFuzzFbDim = 256u;
constexpr u32 kFuzzMaxStride = static_cast<u32>(kFuzzFbDim) * 4u;

u8 g_tile_pixels[static_cast<usize>(kRdpMaxTilePixels) * 4u] = {};
u8 g_fb[static_cast<usize>(kFuzzFbDim) * static_cast<usize>(kFuzzMaxStride)] = {};
u8 g_resp[512] = {};

void NoopInputSink(const RdpInputEvent& ev, void* ctx)
{
    auto* count = static_cast<u64*>(ctx);
    if (count != nullptr)
    {
        *count += static_cast<u64>(ev.scancode) + static_cast<u64>(ev.x) + static_cast<u64>(ev.y) + 1u;
    }
}

void FuzzX224(const u8* buf, usize len)
{
    X224ConnectionPdu pdu{};
    if (DecodeX224ConnectionPdu(buf, len, &pdu))
    {
        usize out_len = 0u;
        (void)EncodeX224ConnectionPdu(pdu, g_resp, sizeof(g_resp), &out_len);
    }
}

void FuzzMcsConnect(const u8* buf, usize len)
{
    McsConnectPdu pdu{};
    if (DecodeMcsConnectPdu(buf, len, &pdu))
    {
        usize out_len = 0u;
        (void)EncodeMcsConnectPdu(pdu, g_resp, sizeof(g_resp), &out_len);
    }
}

void FuzzMcsChannel(const u8* buf, usize len)
{
    McsChannelPdu pdu{};
    if (DecodeMcsChannelPdu(buf, len, &pdu))
    {
        usize out_len = 0u;
        (void)EncodeMcsChannelPdu(pdu, g_resp, sizeof(g_resp), &out_len);
    }
}

void FuzzDecodeTile(const u8* buf, usize len)
{
    RdpTileHeader hdr{};
    usize px_len = 0u;
    if (DecodeRdpTile(buf, len, &hdr, g_tile_pixels, sizeof(g_tile_pixels), &px_len))
    {
        (void)ApplyRdpTileToFramebuffer(hdr, g_tile_pixels, px_len, g_fb, kFuzzFbDim, kFuzzFbDim, kFuzzMaxStride);
    }
    // Also exercise tight-capacity rejection path.
    u8 small_px[64] = {};
    (void)DecodeRdpTile(buf, len, &hdr, small_px, sizeof(small_px), &px_len);
}

void FuzzApplyTileDirect(const u8* buf, usize len)
{
    if (len < 14u)
    {
        return;
    }
    RdpTileHeader hdr{};
    hdr.x = static_cast<u16>(static_cast<u16>(buf[0]) | (static_cast<u16>(buf[1]) << 8u));
    hdr.y = static_cast<u16>(static_cast<u16>(buf[2]) | (static_cast<u16>(buf[3]) << 8u));
    hdr.w = static_cast<u16>(static_cast<u16>(buf[4]) | (static_cast<u16>(buf[5]) << 8u));
    hdr.h = static_cast<u16>(static_cast<u16>(buf[6]) | (static_cast<u16>(buf[7]) << 8u));
    hdr.encoding = static_cast<RdpTileEncoding>(buf[8]);

    // Caller contract: `g_fb` holds `kFuzzFbDim * kFuzzMaxStride` bytes, so keep
    // `fb_w`, `fb_h` in [0..256] and `stride` in [0..1024] while still fuzzing
    // zero dims, undersized strides, OOB tile coordinates, and invalid encodings.
    const u16 fb_w = static_cast<u16>(buf[9]);
    const u16 fb_h = static_cast<u16>(buf[10]);
    const u16 raw_stride = static_cast<u16>(static_cast<u16>(buf[11]) | (static_cast<u16>(buf[12]) << 8u));
    const u32 stride = static_cast<u32>(raw_stride % (kFuzzMaxStride + 1u));
    (void)buf[13];

    const u8* pixels = buf + 14u;
    const usize pixels_len = len - 14u;
    (void)ApplyRdpTileToFramebuffer(hdr, pixels, pixels_len, g_fb, fb_w, fb_h, stride);
}

void FuzzFastPathInput(const u8* buf, usize len)
{
    RdpFastPathInputPdu fp{};
    if (DecodeFastPathInputPdu(buf, len, &fp))
    {
        usize out_len = 0u;
        (void)EncodeFastPathInputPdu(fp, g_resp, sizeof(g_resp), &out_len);
    }
}

void FuzzServerStream(const u8* buf, usize len, bool start_locked)
{
    SessionManager mgr{};
    InitSessionManager(mgr);

    u32 sid = 0u;
    const u64 cap_bits = kCapNet | kCapRemoteDesktop;
    if (CreateSession(mgr, 1000u, 1000u, "fuzz", cap_bits, cap_bits, 1u, &sid) != SessionStatus::Ok)
    {
        return;
    }
    if (start_locked)
    {
        (void)LockActiveSession(mgr);
    }

    RdpServerSession srv{};
    (void)srv.Init(64u, 64u, RdpPixelFormat::Bgra32);
    (void)srv.BindSession(&mgr, sid, !start_locked);

    u64 sink_acc = 0u;
    srv.SetInputSink(&NoopInputSink, &sink_acc);

    // Feed up to 16 length-prefixed PDUs (`u16 le len` + payload bytes).
    usize off = 0u;
    for (u32 step = 0u; step < 16u && off + 2u <= len; ++step)
    {
        const usize pdu_len = static_cast<usize>(static_cast<u32>(buf[off]) | (static_cast<u32>(buf[off + 1u]) << 8u));
        off += 2u;
        if (pdu_len == 0u)
        {
            // Control sentinel: exercise mid-session lock / activate transitions.
            if (srv.State() == RdpServerState::Active)
            {
                (void)LockActiveSession(mgr);
                (void)srv.CheckSessionAccess();
            }
            else if (srv.State() == RdpServerState::ChannelsJoined)
            {
                (void)srv.Activate();
            }
            continue;
        }
        const usize avail = len - off;
        const usize take = (pdu_len <= avail) ? pdu_len : avail;
        usize rsp_len = 0u;
        (void)srv.ProcessClientPdu(buf + off, take, g_resp, sizeof(g_resp), &rsp_len);
        off += take;

        if (srv.State() == RdpServerState::ChannelsJoined)
        {
            (void)srv.Activate();
        }
    }

    srv.Close();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > kMaxFuzzInputBytes)
    {
        return 0;
    }

    const u8 mode = static_cast<u8>(data[0] & 0x07u);
    const u8* buf = data + 1u;
    const usize len = size - 1u;

    switch (mode)
    {
    case 0u:
        FuzzX224(buf, len);
        break;
    case 1u:
        FuzzMcsConnect(buf, len);
        break;
    case 2u:
        FuzzMcsChannel(buf, len);
        break;
    case 3u:
        FuzzDecodeTile(buf, len);
        break;
    case 4u:
        FuzzApplyTileDirect(buf, len);
        break;
    case 5u:
        FuzzFastPathInput(buf, len);
        break;
    case 6u:
        FuzzServerStream(buf, len, /*start_locked=*/false);
        break;
    default:
        FuzzX224(buf, len);
        FuzzMcsConnect(buf, len);
        FuzzMcsChannel(buf, len);
        FuzzDecodeTile(buf, len);
        FuzzFastPathInput(buf, len);
        FuzzServerStream(buf, len, /*start_locked=*/true);
        break;
    }

    return 0;
}
