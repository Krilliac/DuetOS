// tests/host/test_multiuser_pkg_rdp_srv_wave21.cpp
//
// Wave 21 Track 16 host regression test suite covering:
//   1. Authenticated RDP Tile-Delta & Input-Replay Server
//      (`kernel/net/rdp_server.{h,cpp}` over `kernel/net/rdp_proto.{h,cpp}`
//       and `kernel/security/session_switch.{h,cpp}`):
//      - Protocol FSM: Disconnected -> X224Negotiated -> McsConnected ->
//        ChannelsJoined -> Active -> Closed, plus out-of-order / malformed /
//        channel-mismatch rejections.
//      - Lock-screen & capability gate (`BindSession`, `Activate`, live
//        `LockActiveSession`, `LowerCapCeiling`, `LogoutSession` suspension).
//      - Dirty-tile scanner (`ScanAndEncodeDirtyTiles`) with RLE/raw encoding,
//        caller scratch (32x32) and stack-safe sub-tile mode, BGRA32 & RGB565
//        client framebuffer pixel parity, and partial-sink-rejection retry.
//      - Fast-Path keyboard scancode & pointer input replay via `RdpInputSink`.
//   2. Transactional `duet-pkg` Package Manager
//      (`kernel/fs/pkg_manager.{h,cpp}` over `kernel/fs/pkg_index.{h,cpp}`
//       and `kernel/security/session_switch.{h,cpp}`):
//      - Capability check (`kCapPkgInstall`).
//      - `InstallFromPlan` / `UpgradePackage` SHA-256 verification before
//        commit, `PkgStoreOps` stage/commit/rollback atomicity on SHA-256
//        tampering, stage failure, and commit failure (zero half-installed state).
//      - Dependency-safe `RemovePackage`, `HasActiveDependents`, pin protection,
//        and deterministic reverse-topological cascade removal.
//   3. Boot self-test `MultiuserPkgRdpSrvSelfTest()` single-line PASS in
//      `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "crypto_host_shims.h"
#include "fs/pkg_index.h"
#include "fs/pkg_manager.h"
#include "net/rdp_proto.h"
#include "net/rdp_server.h"
#include "security/session_switch.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

using namespace duetos;

bool BytesEq(const u8* a, const u8* b, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
    }
    return true;
}

std::string HexEncode(const u8* data, usize len)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2u);
    for (usize i = 0u; i < len; ++i)
    {
        out.push_back(kHex[(data[i] >> 4u) & 0x0Fu]);
        out.push_back(kHex[data[i] & 0x0Fu]);
    }
    return out;
}

std::string Sha256Hex(const std::string& data)
{
    u8 digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Hash(reinterpret_cast<const u8*>(data.data()), static_cast<u32>(data.size()), digest);
    return HexEncode(digest, sizeof(digest));
}

// Helper that drives a full client handshake up to `ChannelsJoined`.
void DriveHandshakeToChannelsJoined(net::rdp::RdpServerSession& srv, u16 w, u16 h, u16 bpp)
{
    using namespace duetos::net::rdp;

    u8 req[256] = {};
    u8 rsp[256] = {};
    usize req_len = 0u;
    usize rsp_len = 0u;

    // 1. X.224 Connection Request
    X224ConnectionPdu cr{};
    cr.tpdu_type = kX224TpduConnReq;
    cr.src_ref = 0x2222u;
    cr.has_rdp_neg = true;
    cr.neg_type = kRdpNegReqType;
    cr.protocols = kRdpProtoSsl | kRdpProtoHybrid;
    EXPECT_TRUE(EncodeX224ConnectionPdu(cr, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::Ok);
    EXPECT_EQ(srv.State(), RdpServerState::X224Negotiated);
    EXPECT_EQ(srv.SelectedProtocol(), kRdpProtoHybrid);

    X224ConnectionPdu dec_cfm{};
    EXPECT_TRUE(DecodeX224ConnectionPdu(rsp, rsp_len, &dec_cfm));
    EXPECT_EQ(dec_cfm.tpdu_type, kX224TpduConnCfm);
    EXPECT_EQ(dec_cfm.dst_ref, 0x2222u);
    EXPECT_TRUE(dec_cfm.has_rdp_neg);
    EXPECT_EQ(dec_cfm.neg_type, kRdpNegRspType);
    EXPECT_EQ(dec_cfm.protocols, kRdpProtoHybrid);

    // 2. MCS Connect-Initial
    McsConnectPdu mc{};
    mc.is_response = false;
    mc.desktop_width = w;
    mc.desktop_height = h;
    mc.color_depth_bpp = bpp;
    mc.max_channels = 8u;
    mc.max_users = 2u;
    mc.max_pdu_size = 32768u;
    mc.channel_count = 2u;
    mc.channel_ids[0] = 1003u;
    mc.channel_ids[1] = 1004u;
    EXPECT_TRUE(EncodeMcsConnectPdu(mc, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::Ok);
    EXPECT_EQ(srv.State(), RdpServerState::McsConnected);

    McsConnectPdu dec_mc{};
    EXPECT_TRUE(DecodeMcsConnectPdu(rsp, rsp_len, &dec_mc));
    EXPECT_TRUE(dec_mc.is_response);
    EXPECT_EQ(dec_mc.result, 0u);
    EXPECT_EQ(dec_mc.desktop_width, w);
    EXPECT_EQ(dec_mc.desktop_height, h);
    EXPECT_EQ(dec_mc.color_depth_bpp, bpp);
    EXPECT_EQ(dec_mc.channel_count, 2u);
    EXPECT_EQ(dec_mc.channel_ids[0], 1003u);
    EXPECT_EQ(dec_mc.channel_ids[1], 1004u);

    // 3. ChannelJoin before AttachUser MUST fail with InvalidState.
    McsChannelPdu premature_join{};
    premature_join.op = McsChannelOp::ChannelJoinReq;
    premature_join.initiator_id = srv.AssignedUserId();
    premature_join.channel_id = 1003u;
    EXPECT_TRUE(EncodeMcsChannelPdu(premature_join, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::InvalidState);

    // 4. MCS AttachUser Request
    McsChannelPdu au{};
    au.op = McsChannelOp::AttachUserReq;
    EXPECT_TRUE(EncodeMcsChannelPdu(au, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::Ok);

    McsChannelPdu dec_au{};
    EXPECT_TRUE(DecodeMcsChannelPdu(rsp, rsp_len, &dec_au));
    EXPECT_EQ(dec_au.op, McsChannelOp::AttachUserCfm);
    EXPECT_EQ(dec_au.result, 0u);
    const u16 uid = dec_au.initiator_id;
    EXPECT_EQ(uid, srv.AssignedUserId());

    // 5. Wrong initiator or unknown channel MUST fail with ChannelMismatch.
    McsChannelPdu bad_join{};
    bad_join.op = McsChannelOp::ChannelJoinReq;
    bad_join.initiator_id = static_cast<u16>(uid + 1u);
    bad_join.channel_id = 1003u;
    EXPECT_TRUE(EncodeMcsChannelPdu(bad_join, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::ChannelMismatch);

    bad_join.initiator_id = uid;
    bad_join.channel_id = 9999u;
    EXPECT_TRUE(EncodeMcsChannelPdu(bad_join, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::ChannelMismatch);

    // 6. Join negotiated channels 1003 and 1004 -> ChannelsJoined.
    McsChannelPdu cj{};
    cj.op = McsChannelOp::ChannelJoinReq;
    cj.initiator_id = uid;
    cj.channel_id = 1003u;
    EXPECT_TRUE(EncodeMcsChannelPdu(cj, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::Ok);
    EXPECT_EQ(srv.State(), RdpServerState::McsConnected);

    cj.channel_id = 1004u;
    EXPECT_TRUE(EncodeMcsChannelPdu(cj, req, sizeof(req), &req_len));
    EXPECT_EQ(srv.ProcessClientPdu(req, req_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::Ok);
    EXPECT_EQ(srv.State(), RdpServerState::ChannelsJoined);

    McsChannelPdu dec_cj{};
    EXPECT_TRUE(DecodeMcsChannelPdu(rsp, rsp_len, &dec_cj));
    EXPECT_EQ(dec_cj.op, McsChannelOp::ChannelJoinCfm);
    EXPECT_EQ(dec_cj.joined_channel_id, 1004u);
}

struct ClientFbReceiver
{
    std::vector<u8> fb;
    u16 w = 0u;
    u16 h = 0u;
    u32 stride = 0u;
    u32 tiles_received = 0u;
    u32 fail_on_tile = 0u; // 1-based tile index to reject (0 = never)
    std::vector<net::rdp::RdpTileHeader> headers;
};

bool ClientTileSink(const u8* wire_tile, usize wire_len, void* ctx)
{
    using namespace duetos::net::rdp;
    auto* rx = static_cast<ClientFbReceiver*>(ctx);
    if (rx->fail_on_tile != 0u && (rx->tiles_received + 1u) == rx->fail_on_tile)
    {
        return false;
    }

    RdpTileHeader hdr{};
    std::vector<u8> px(static_cast<usize>(kRdpMaxTilePixels) * 4u, u8{0u});
    usize px_len = 0u;
    if (!DecodeRdpTile(wire_tile, wire_len, &hdr, px.data(), px.size(), &px_len))
    {
        return false;
    }
    if (!ApplyRdpTileToFramebuffer(hdr, px.data(), px_len, rx->fb.data(), rx->w, rx->h, rx->stride))
    {
        return false;
    }
    rx->headers.push_back(hdr);
    ++rx->tiles_received;
    return true;
}

struct InputCollector
{
    std::vector<net::rdp::RdpInputEvent> events;
};

void CollectInputSink(const net::rdp::RdpInputEvent& ev, void* ctx)
{
    static_cast<InputCollector*>(ctx)->events.push_back(ev);
}

// ===========================================================================
// 1. Authenticated RDP Server: Handshake, Lock-Screen Gate, Dirty-Tile Parity,
//    and Fast-Path Input Replay
// ===========================================================================
void TestRdpServerHandshakeAuthTilesAndInput()
{
    using namespace duetos::net::rdp;
    using namespace duetos::security::session;

    SessionManager mgr{};
    InitSessionManager(mgr);

    u32 sid_nocap = 0u;
    u32 sid_rdp = 0u;
    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "nocap", kCapNet, kCapNet, 1u, &sid_nocap), SessionStatus::Ok);
    EXPECT_EQ(CreateSession(mgr, 1001u, 1001u, "remote", kCapNet | kCapRemoteDesktop,
                            kCapNet | kCapRemoteDesktop | kCapFsWrite, 2u, &sid_rdp),
              SessionStatus::Ok);

    RdpServerSession srv{};
    EXPECT_EQ(srv.Init(0u, 64u, RdpPixelFormat::Bgra32), RdpServerStatus::InvalidArgs);
    EXPECT_EQ(srv.Init(64u, 64u, RdpPixelFormat::Bgra32), RdpServerStatus::Ok);

    // Out-of-order MCS PDU while Disconnected must fail with MalformedPdu.
    {
        u8 bad_mcs[128] = {};
        u8 rsp[128] = {};
        usize bad_len = 0u;
        usize rsp_len = 0u;
        McsConnectPdu mc{};
        mc.desktop_width = 64u;
        mc.desktop_height = 64u;
        mc.color_depth_bpp = 32u;
        EXPECT_TRUE(EncodeMcsConnectPdu(mc, bad_mcs, sizeof(bad_mcs), &bad_len));
        EXPECT_EQ(srv.ProcessClientPdu(bad_mcs, bad_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::MalformedPdu);
        EXPECT_EQ(srv.State(), RdpServerState::Disconnected);
    }

    DriveHandshakeToChannelsJoined(srv, 64u, 64u, 32u);

    // Auth / Cap gate checks before Activate():
    // 1) Unbound -> AuthRequired
    EXPECT_EQ(srv.Activate(), RdpServerStatus::AuthRequired);
    EXPECT_EQ(srv.State(), RdpServerState::ChannelsJoined);

    // 2) Active session lacking kCapRemoteDesktop -> CapDenied
    EXPECT_EQ(srv.BindSession(&mgr, sid_nocap, true), RdpServerStatus::CapDenied);
    EXPECT_EQ(srv.Activate(), RdpServerStatus::CapDenied);

    // 3) Background (non-active) session with kCapRemoteDesktop -> AuthRequired
    EXPECT_EQ(srv.BindSession(&mgr, sid_rdp, true), RdpServerStatus::AuthRequired);

    // 4) Switch to `remote` (verified), test auth_verified=false -> AuthRequired
    EXPECT_EQ(SwitchToSession(mgr, sid_rdp, true), SessionStatus::Ok);
    EXPECT_EQ(srv.BindSession(&mgr, sid_rdp, false), RdpServerStatus::AuthRequired);
    EXPECT_EQ(srv.Activate(), RdpServerStatus::AuthRequired);

    // 5) Lock `remote` -> BindSession & Activate fail closed with AuthRequired
    EXPECT_EQ(LockActiveSession(mgr), SessionStatus::Ok);
    EXPECT_EQ(srv.BindSession(&mgr, sid_rdp, true), RdpServerStatus::AuthRequired);
    EXPECT_EQ(srv.Activate(), RdpServerStatus::AuthRequired);

    // 6) Unlock `remote` + verified BindSession -> Activate transitions to Active!
    EXPECT_EQ(SwitchToSession(mgr, sid_rdp, true), SessionStatus::Ok);
    EXPECT_EQ(srv.BindSession(&mgr, sid_rdp, true), RdpServerStatus::Ok);
    EXPECT_EQ(srv.Activate(), RdpServerStatus::Ok);
    EXPECT_EQ(srv.State(), RdpServerState::Active);
    EXPECT_FALSE(srv.IsSuspended());

    // Dirty-Tile Scanner (64x64 BGRA32, 32x32 tiles) with caller-provided scratch.
    constexpr u16 kW = 64u;
    constexpr u16 kH = 64u;
    constexpr u32 kStride = kW * 4u;
    std::vector<u8> prev_fb(static_cast<usize>(kH) * kStride, u8{0x10u});
    std::vector<u8> curr_fb = prev_fb;
    ClientFbReceiver rx{};
    rx.fb = prev_fb;
    rx.w = kW;
    rx.h = kH;
    rx.stride = kStride;

    std::vector<u8> tile_scratch(32u * 32u * 4u, u8{0u});
    std::vector<u8> wire_scratch(32u * 32u * 4u + 128u, u8{0u});
    DirtyScanStats stats{};

    // Identical framebuffers -> 4 scanned, 0 dirty, 0 emitted.
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats, tile_scratch.data(), tile_scratch.size(), wire_scratch.data(),
                                          wire_scratch.size()),
              RdpServerStatus::Ok);
    EXPECT_EQ(stats.tiles_scanned, 4u);
    EXPECT_EQ(stats.dirty_tiles, 0u);
    EXPECT_EQ(stats.tiles_emitted, 0u);

    // Mutate two tiles: top-left (0,0)-(31,31) solid fill + bottom-right (32,32)-(63,63) gradient.
    for (u32 y = 0u; y < 32u; ++y)
    {
        for (u32 x = 0u; x < 32u; ++x)
        {
            const usize off = y * kStride + x * 4u;
            curr_fb[off + 0u] = 0xAAu;
            curr_fb[off + 1u] = 0xBBu;
            curr_fb[off + 2u] = 0xCCu;
            curr_fb[off + 3u] = 0xFFu;
        }
    }
    for (u32 y = 32u; y < 64u; ++y)
    {
        for (u32 x = 32u; x < 64u; ++x)
        {
            const usize off = y * kStride + x * 4u;
            curr_fb[off + 0u] = static_cast<u8>(x);
            curr_fb[off + 1u] = static_cast<u8>(y);
            curr_fb[off + 2u] = static_cast<u8>((x ^ y) & 0xFFu);
            curr_fb[off + 3u] = 0xFFu;
        }
    }

    // Reject tile #2 on first attempt to verify partial-failure retry semantics.
    rx.fail_on_tile = 2u;
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats, tile_scratch.data(), tile_scratch.size(), wire_scratch.data(),
                                          wire_scratch.size()),
              RdpServerStatus::SinkRejected);
    EXPECT_EQ(rx.tiles_received, 1u);
    EXPECT_FALSE(BytesEq(prev_fb.data(), curr_fb.data(), curr_fb.size()));

    // Retry with working sink: only tile #2 remains dirty -> full pixel parity!
    rx.fail_on_tile = 0u;
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats, tile_scratch.data(), tile_scratch.size(), wire_scratch.data(),
                                          wire_scratch.size()),
              RdpServerStatus::Ok);
    EXPECT_EQ(stats.dirty_tiles, 1u);
    EXPECT_EQ(stats.tiles_emitted, 1u);
    EXPECT_EQ(rx.tiles_received, 2u);
    EXPECT_EQ(rx.headers[0].w, 32u);
    EXPECT_EQ(rx.headers[0].h, 32u);
    EXPECT_EQ(rx.headers[0].encoding, RdpTileEncoding::RleBgra32);
    EXPECT_TRUE(BytesEq(curr_fb.data(), rx.fb.data(), curr_fb.size()));
    EXPECT_TRUE(BytesEq(prev_fb.data(), curr_fb.data(), curr_fb.size()));

    // Also test internal stack-safe sub-tile mode (no caller scratch passed) on top-right tile!
    for (u32 y = 4u; y < 28u; ++y)
    {
        for (u32 x = 36u; x < 60u; ++x)
        {
            const usize off = y * kStride + x * 4u;
            curr_fb[off + 0u] = 0x55u;
            curr_fb[off + 1u] = 0x77u;
            curr_fb[off + 2u] = 0x99u;
            curr_fb[off + 3u] = 0xFFu;
        }
    }
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::Ok);
    EXPECT_EQ(stats.dirty_tiles, 1u);
    EXPECT_TRUE(stats.tiles_emitted >= 1u);
    EXPECT_TRUE(BytesEq(curr_fb.data(), rx.fb.data(), curr_fb.size()));

    // Fast-Path Input Replay while Active & unlocked.
    InputCollector ic{};
    srv.SetInputSink(&CollectInputSink, &ic);

    RdpFastPathInputPdu fp{};
    fp.event_count = 4u;
    fp.events[0].kind = RdpInputKind::KeyboardScancode;
    fp.events[0].scancode = 0x1Eu;
    fp.events[0].kbd_flags = 0u;
    fp.events[1].kind = RdpInputKind::KeyboardScancode;
    fp.events[1].scancode = 0x4Du;
    fp.events[1].kbd_flags = kRdpKeyRelease | kRdpKeyExtended;
    fp.events[2].kind = RdpInputKind::Pointer;
    fp.events[2].ptr_flags = kRdpPtrLeft | kRdpPtrDown;
    fp.events[2].x = 40u;
    fp.events[2].y = 20u;
    fp.events[3].kind = RdpInputKind::Pointer;
    fp.events[3].ptr_flags = kRdpPtrWheel;
    fp.events[3].x = 40u;
    fp.events[3].y = 20u;
    fp.events[3].wheel_delta = -120;

    u8 fp_wire[128] = {};
    u8 rsp[64] = {};
    usize fp_len = 0u;
    usize rsp_len = 0u;
    EXPECT_TRUE(EncodeFastPathInputPdu(fp, fp_wire, sizeof(fp_wire), &fp_len));
    EXPECT_EQ(srv.ProcessClientPdu(fp_wire, fp_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::Ok);
    EXPECT_EQ(rsp_len, 0u);
    EXPECT_EQ(ic.events.size(), 4u);
    EXPECT_EQ(ic.events[0].scancode, 0x1Eu);
    EXPECT_EQ(ic.events[1].kbd_flags, kRdpKeyRelease | kRdpKeyExtended);
    EXPECT_EQ(ic.events[2].ptr_flags, kRdpPtrLeft | kRdpPtrDown);
    EXPECT_EQ(ic.events[3].wheel_delta, -120);
    EXPECT_EQ(srv.InputEventsForwarded(), 4u);

    // Mid-session LockActiveSession MUST IMMEDIATELY suspend both frame export AND input replay!
    curr_fb[0] = static_cast<u8>(curr_fb[0] ^ 0xFFu);
    const u32 tiles_before_lock = rx.tiles_received;
    const u64 blocked_before = srv.FrameExportsBlocked();
    EXPECT_EQ(LockActiveSession(mgr), SessionStatus::Ok);

    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::AuthRequired);
    EXPECT_TRUE(srv.IsSuspended());
    EXPECT_EQ(rx.tiles_received, tiles_before_lock);
    EXPECT_EQ(srv.FrameExportsBlocked(), blocked_before + 1u);

    EXPECT_EQ(srv.ProcessClientPdu(fp_wire, fp_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::AuthRequired);
    EXPECT_EQ(ic.events.size(), 4u);

    // Even after local unlock, suspended server stays fail-closed until BindSession(..., true)!
    EXPECT_EQ(SwitchToSession(mgr, sid_rdp, true), SessionStatus::Ok);
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::AuthRequired);

    // Re-authenticate via BindSession -> streaming resumes!
    EXPECT_EQ(srv.BindSession(&mgr, sid_rdp, true), RdpServerStatus::Ok);
    EXPECT_FALSE(srv.IsSuspended());
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::Ok);
    EXPECT_TRUE(BytesEq(curr_fb.data(), rx.fb.data(), curr_fb.size()));

    // Regression: LockActiveSession + SwitchToSession unlock with ZERO intermediate
    // RDP calls MUST still detect the `auth_generation` change, latch `suspended_`,
    // and refuse both frame export and Fast-Path input until BindSession(..., true).
    curr_fb[8] = static_cast<u8>(curr_fb[8] ^ 0xFFu);
    const u32 tiles_before_silent_lock = rx.tiles_received;
    const usize events_before_silent_lock = ic.events.size();
    EXPECT_EQ(LockActiveSession(mgr), SessionStatus::Ok);
    EXPECT_EQ(SwitchToSession(mgr, sid_rdp, true), SessionStatus::Ok);
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::AuthRequired);
    EXPECT_TRUE(srv.IsSuspended());
    EXPECT_EQ(rx.tiles_received, tiles_before_silent_lock);
    EXPECT_EQ(srv.ProcessClientPdu(fp_wire, fp_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::AuthRequired);
    EXPECT_EQ(ic.events.size(), events_before_silent_lock);

    // Re-authenticate -> streaming & input resume cleanly.
    EXPECT_EQ(srv.BindSession(&mgr, sid_rdp, true), RdpServerStatus::Ok);
    EXPECT_FALSE(srv.IsSuspended());
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::Ok);
    EXPECT_TRUE(BytesEq(curr_fb.data(), rx.fb.data(), curr_fb.size()));

    // Regression: Switch away to another session and switch back with ZERO
    // intermediate RDP calls MUST also fail closed across the `auth_generation`
    // change until BindSession(..., true).
    curr_fb[12] = static_cast<u8>(curr_fb[12] ^ 0xFFu);
    const u32 tiles_before_switch = rx.tiles_received;
    const usize events_before_switch = ic.events.size();
    EXPECT_EQ(SwitchToSession(mgr, sid_nocap, true), SessionStatus::Ok);
    EXPECT_EQ(SwitchToSession(mgr, sid_rdp, true), SessionStatus::Ok);
    EXPECT_EQ(srv.ProcessClientPdu(fp_wire, fp_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::AuthRequired);
    EXPECT_TRUE(srv.IsSuspended());
    EXPECT_EQ(ic.events.size(), events_before_switch);
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::AuthRequired);
    EXPECT_EQ(rx.tiles_received, tiles_before_switch);

    // Re-authenticate -> streaming resumes cleanly.
    EXPECT_EQ(srv.BindSession(&mgr, sid_rdp, true), RdpServerStatus::Ok);
    EXPECT_FALSE(srv.IsSuspended());
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::Ok);
    EXPECT_TRUE(BytesEq(curr_fb.data(), rx.fb.data(), curr_fb.size()));

    // Mid-session capability revocation (`LowerCapCeiling` removing `kCapRemoteDesktop`) -> CapDenied!
    EXPECT_EQ(LowerCapCeiling(mgr, sid_rdp, kCapNet), SessionStatus::Ok);
    curr_fb[4] = static_cast<u8>(curr_fb[4] ^ 0xFFu);
    EXPECT_EQ(srv.ScanAndEncodeDirtyTiles(prev_fb.data(), curr_fb.data(), kW, kH, kStride, 32u, true, &ClientTileSink,
                                          &rx, &stats),
              RdpServerStatus::CapDenied);

    // Mid-session LogoutSession -> AuthRequired!
    EXPECT_EQ(LogoutSession(mgr, sid_rdp), SessionStatus::Ok);
    EXPECT_EQ(srv.CheckSessionAccess(), RdpServerStatus::AuthRequired);

    // Close -> InvalidState on all subsequent operations.
    srv.Close();
    EXPECT_EQ(srv.State(), RdpServerState::Closed);
    EXPECT_EQ(srv.ProcessClientPdu(fp_wire, fp_len, rsp, sizeof(rsp), &rsp_len), RdpServerStatus::InvalidState);

    // RGB565 48x32 dirty-tile parity check.
    {
        SessionManager mgr565{};
        InitSessionManager(mgr565);
        u32 sid565 = 0u;
        EXPECT_EQ(CreateSession(mgr565, 1002u, 1002u, "u565", kCapRemoteDesktop, kCapRemoteDesktop, 1u, &sid565),
                  SessionStatus::Ok);
        RdpServerSession srv565{};
        EXPECT_EQ(srv565.Init(48u, 32u, RdpPixelFormat::Rgb565), RdpServerStatus::Ok);
        DriveHandshakeToChannelsJoined(srv565, 48u, 32u, 16u);
        EXPECT_EQ(srv565.BindSession(&mgr565, sid565, true), RdpServerStatus::Ok);
        EXPECT_EQ(srv565.Activate(), RdpServerStatus::Ok);

        constexpr u32 kStride565 = 48u * 2u;
        std::vector<u8> p565(32u * kStride565, u8{0u});
        std::vector<u8> c565 = p565;
        ClientFbReceiver rx565{};
        rx565.fb = p565;
        rx565.w = 48u;
        rx565.h = 32u;
        rx565.stride = kStride565;

        for (u32 y = 0u; y < 16u; ++y)
        {
            for (u32 x = 16u; x < 32u; ++x)
            {
                const usize off = y * kStride565 + x * 2u;
                c565[off + 0u] = 0x1Fu;
                c565[off + 1u] = 0xF8u;
            }
        }
        EXPECT_EQ(srv565.ScanAndEncodeDirtyTiles(p565.data(), c565.data(), 48u, 32u, kStride565, 16u, true,
                                                 &ClientTileSink, &rx565, &stats),
                  RdpServerStatus::Ok);
        EXPECT_EQ(stats.tiles_scanned, 6u);
        EXPECT_EQ(stats.dirty_tiles, 1u);
        EXPECT_EQ(rx565.headers.size(), 1u);
        EXPECT_EQ(rx565.headers[0].encoding, RdpTileEncoding::RleRgb565);
        EXPECT_TRUE(BytesEq(c565.data(), rx565.fb.data(), c565.size()));
    }
}

// ===========================================================================
// 2. Transactional `duet-pkg` Package Manager
// ===========================================================================
struct MockPkgRepoAndStore
{
    std::map<std::string, std::string> payloads; // key = "<name>@<maj>.<min>.<pat>"
    std::map<std::string, std::string> staged;
    std::map<std::string, std::string> committed;
    std::vector<std::string> erase_log;
    u32 rollback_calls = 0u;
    u32 commit_calls = 0u;
    u32 fail_stage_at = 0u; // 1-based stage count to fail
    u32 stage_counter = 0u;
    bool fail_commit = false;

    static std::string Key(const fs::pkg::PkgEntry& e)
    {
        return std::string(e.name) + "@" + std::to_string(e.version.major) + "." + std::to_string(e.version.minor) +
               "." + std::to_string(e.version.patch);
    }
};

bool MockPayloadProvider(const fs::pkg::PkgEntry& entry, const u8** out_data, u32* out_len, void* ctx)
{
    auto* m = static_cast<MockPkgRepoAndStore*>(ctx);
    const auto it = m->payloads.find(MockPkgRepoAndStore::Key(entry));
    if (it == m->payloads.end())
    {
        return false;
    }
    *out_data = reinterpret_cast<const u8*>(it->second.data());
    *out_len = static_cast<u32>(it->second.size());
    return true;
}

bool MockStageWrite(const fs::pkg::PkgEntry& entry, const u8* payload, u32 payload_len, void* ctx)
{
    auto* m = static_cast<MockPkgRepoAndStore*>(ctx);
    ++m->stage_counter;
    if (m->fail_stage_at != 0u && m->stage_counter == m->fail_stage_at)
    {
        return false;
    }
    m->staged[entry.name] = std::string(reinterpret_cast<const char*>(payload), payload_len);
    return true;
}

bool MockCommit(void* ctx)
{
    auto* m = static_cast<MockPkgRepoAndStore*>(ctx);
    ++m->commit_calls;
    if (m->fail_commit)
    {
        return false;
    }
    for (const auto& kv : m->staged)
    {
        m->committed[kv.first] = kv.second;
    }
    m->staged.clear();
    return true;
}

void MockRollback(void* ctx)
{
    auto* m = static_cast<MockPkgRepoAndStore*>(ctx);
    ++m->rollback_calls;
    m->staged.clear();
}

bool MockErase(const char* pkg_name, void* ctx)
{
    auto* m = static_cast<MockPkgRepoAndStore*>(ctx);
    m->erase_log.emplace_back(pkg_name);
    m->committed.erase(pkg_name);
    return true;
}

void TestTransactionalPkgManager()
{
    using namespace duetos::fs::pkg;
    using namespace duetos::security::session;

    SessionManager mgr{};
    InitSessionManager(mgr);

    u32 sid_user = 0u;
    u32 sid_admin = 0u;
    EXPECT_EQ(CreateSession(mgr, 1000u, 1000u, "user", kCapNet | kCapFsWrite, kCapNet | kCapFsWrite, 1u, &sid_user),
              SessionStatus::Ok);
    EXPECT_EQ(CreateSession(mgr, 0u, 0u, "root", kCapNet | kCapFsWrite | kCapPkgInstall | kCapAdmin,
                            kCapNet | kCapFsWrite | kCapPkgInstall | kCapAdmin, 2u, &sid_admin),
              SessionStatus::Ok);

    const u8 repo_key[16] = {
        0x31u, 0x41u, 0x59u, 0x26u, 0x53u, 0x58u, 0x97u, 0x93u, 0x23u, 0x84u, 0x62u, 0x64u, 0x33u, 0x83u, 0x27u, 0x95u,
    };

    auto build_signed_index = [&](const std::string& body, PkgIndex* out_idx)
    {
        u8 mac[crypto::kSha256DigestBytes] = {};
        EXPECT_TRUE(ComputePkgIndexHmac(reinterpret_cast<const u8*>(body.data()), static_cast<u32>(body.size()),
                                        repo_key, sizeof(repo_key), mac));
        EXPECT_EQ(ParseSignedPkgIndex(reinterpret_cast<const u8*>(body.data()), static_cast<u32>(body.size()), repo_key,
                                      sizeof(repo_key), mac, out_idx),
                  PkgParseStatus::Ok);
    };

    MockPkgRepoAndStore store{};
    store.payloads["libc@1.2.0"] = "elf-libc-1.2.0-binary-payload";
    store.payloads["libc@1.3.0"] = "elf-libc-1.3.0-upgraded-payload";
    store.payloads["libc@2.0.0"] = "elf-libc-2.0.0-breaking-payload";
    store.payloads["libz@1.0.0"] = "elf-libz-1.0.0-zlib-payload";
    store.payloads["app@1.0.0"] = "elf-app-1.0.0-userland-payload";

    std::string idx_v1_text;
    idx_v1_text += "pkg libc 1.2.0 " + Sha256Hex(store.payloads["libc@1.2.0"]) +
                   " size=" + std::to_string(store.payloads["libc@1.2.0"].size()) + "\n";
    idx_v1_text += "pkg libz 1.0.0 " + Sha256Hex(store.payloads["libz@1.0.0"]) +
                   " size=" + std::to_string(store.payloads["libz@1.0.0"].size()) + " dep=libc:^1.0.0\n";
    idx_v1_text += "pkg app 1.0.0 " + Sha256Hex(store.payloads["app@1.0.0"]) +
                   " size=" + std::to_string(store.payloads["app@1.0.0"].size()) +
                   " dep=libz:^1.0.0 dep=libc:>=1.2.0\n";

    PkgIndex idx_v1{};
    build_signed_index(idx_v1_text, &idx_v1);

    PkgInstallPlan plan{};
    EXPECT_EQ(PkgPlanInstallSingle(idx_v1, "app", &plan), PkgPlanStatus::Ok);
    EXPECT_EQ(plan.count, 3u);

    PkgDatabase db{};
    InitPkgDatabase(db);
    PkgStoreOps ops{&MockStageWrite, &MockCommit, &MockRollback, &MockErase, &store};

    // 1. Capability check: non-admin `user` lacks kCapPkgInstall -> CapDenied.
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan, &MockPayloadProvider, &store, &ops), PkgMgrStatus::CapDenied);
    EXPECT_EQ(CountInstalledPkgs(db), 0u);

    // Switch to `root`, then lock -> locked admin also gets CapDenied!
    EXPECT_EQ(SwitchToSession(mgr, sid_admin, true), SessionStatus::Ok);
    EXPECT_EQ(LockActiveSession(mgr), SessionStatus::Ok);
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan, &MockPayloadProvider, &store, &ops), PkgMgrStatus::CapDenied);
    EXPECT_EQ(SwitchToSession(mgr, sid_admin, true), SessionStatus::Ok);

    // 2. SHA-256 tamper rollback: corrupt 1 byte of `app@1.0.0` (3rd package in plan).
    store.payloads["app@1.0.0"][0] = static_cast<char>(static_cast<u8>(store.payloads["app@1.0.0"][0]) ^ 0x01u);
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan, &MockPayloadProvider, &store, &ops), PkgMgrStatus::DigestMismatch);
    EXPECT_EQ(CountInstalledPkgs(db), 0u);
    EXPECT_TRUE(store.committed.empty());
    EXPECT_TRUE(store.staged.empty());
    EXPECT_EQ(store.rollback_calls, 1u);
    EXPECT_EQ(store.commit_calls, 0u);
    // Restore valid payload.
    store.payloads["app@1.0.0"][0] = static_cast<char>(static_cast<u8>(store.payloads["app@1.0.0"][0]) ^ 0x01u);

    // 3. Store stage failure on package #2 -> rolls back package #1, zero installed state!
    store.stage_counter = 0u;
    store.fail_stage_at = 2u;
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan, &MockPayloadProvider, &store, &ops),
              PkgMgrStatus::StoreStageFailed);
    EXPECT_EQ(CountInstalledPkgs(db), 0u);
    EXPECT_TRUE(store.staged.empty());
    EXPECT_TRUE(store.committed.empty());
    EXPECT_EQ(store.rollback_calls, 2u);
    store.fail_stage_at = 0u;

    // 4. Store commit failure after all 3 staged -> rolls back cleanly, zero installed state!
    store.fail_commit = true;
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan, &MockPayloadProvider, &store, &ops),
              PkgMgrStatus::StoreCommitFailed);
    EXPECT_EQ(CountInstalledPkgs(db), 0u);
    EXPECT_TRUE(store.staged.empty());
    EXPECT_TRUE(store.committed.empty());
    EXPECT_EQ(store.rollback_calls, 3u);
    store.fail_commit = false;

    // 5. Clean transactional install -> all 3 installed with exact refcounts.
    EXPECT_EQ(InstallFromPlan(db, mgr, idx_v1, plan, &MockPayloadProvider, &store, &ops), PkgMgrStatus::Ok);
    EXPECT_EQ(CountInstalledPkgs(db), 3u);
    EXPECT_EQ(store.committed.size(), 3u);
    const InstalledPkg* r_libc = FindInstalledPkg(db, "libc");
    const InstalledPkg* r_libz = FindInstalledPkg(db, "libz");
    const InstalledPkg* r_app = FindInstalledPkg(db, "app");
    EXPECT_TRUE(r_libc != nullptr && r_libz != nullptr && r_app != nullptr);
    if (r_libc == nullptr || r_libz == nullptr || r_app == nullptr)
    {
        return;
    }
    EXPECT_EQ(r_libc->refcount, 2u);
    EXPECT_EQ(r_libz->refcount, 1u);
    EXPECT_EQ(r_app->refcount, 0u);

    // 6. UpgradePackage checks:
    // 6a. Same version -> AlreadyInstalled.
    EXPECT_EQ(UpgradePackage(db, mgr, idx_v1, "libc", &MockPayloadProvider, &store, &ops),
              PkgMgrStatus::AlreadyInstalled);

    // 6b. Breaking major upgrade (`libc 2.0.0`) violates `libz` dep `^1.0.0` -> ConflictInstalled.
    {
        std::string breaking_text = "pkg libc 2.0.0 " + Sha256Hex(store.payloads["libc@2.0.0"]) +
                                    " size=" + std::to_string(store.payloads["libc@2.0.0"].size()) + "\n";
        PkgIndex idx_break{};
        build_signed_index(breaking_text, &idx_break);
        EXPECT_EQ(UpgradePackage(db, mgr, idx_break, "libc", &MockPayloadProvider, &store, &ops),
                  PkgMgrStatus::ConflictInstalled);
        EXPECT_EQ(FindInstalledPkg(db, "libc")->version.major, 1u);
        EXPECT_EQ(FindInstalledPkg(db, "libc")->version.minor, 2u);
    }

    // 6c. Compatible upgrade (`libc 1.3.0`): tampered payload rolls back, valid payload upgrades & preserves pin!
    EXPECT_EQ(SetPkgPinned(db, mgr, "libc", true), PkgMgrStatus::Ok);
    {
        std::string idx_v2_text = "pkg libc 1.3.0 " + Sha256Hex(store.payloads["libc@1.3.0"]) +
                                  " size=" + std::to_string(store.payloads["libc@1.3.0"].size()) + "\n";
        PkgIndex idx_v2{};
        build_signed_index(idx_v2_text, &idx_v2);

        // Tamper `libc@1.3.0` -> DigestMismatch, `libc` remains at 1.2.0!
        store.payloads["libc@1.3.0"][2] = static_cast<char>(static_cast<u8>(store.payloads["libc@1.3.0"][2]) ^ 0xFFu);
        EXPECT_EQ(UpgradePackage(db, mgr, idx_v2, "libc", &MockPayloadProvider, &store, &ops),
                  PkgMgrStatus::DigestMismatch);
        EXPECT_EQ(FindInstalledPkg(db, "libc")->version.minor, 2u);
        store.payloads["libc@1.3.0"][2] = static_cast<char>(static_cast<u8>(store.payloads["libc@1.3.0"][2]) ^ 0xFFu);

        // Valid upgrade -> `libc` becomes 1.3.0, pinned preserved, refcount still 2!
        EXPECT_EQ(UpgradePackage(db, mgr, idx_v2, "libc", &MockPayloadProvider, &store, &ops), PkgMgrStatus::Ok);
        const InstalledPkg* upgraded = FindInstalledPkg(db, "libc");
        EXPECT_TRUE(upgraded != nullptr);
        if (upgraded == nullptr)
        {
            return;
        }
        EXPECT_EQ(upgraded->version.major, 1u);
        EXPECT_EQ(upgraded->version.minor, 3u);
        EXPECT_TRUE(upgraded->pinned);
        EXPECT_EQ(upgraded->refcount, 2u);
        EXPECT_EQ(store.committed["libc"], store.payloads["libc@1.3.0"]);

        // Downgrade attempt back to `libc 1.2.0` -> DowngradeRejected!
        EXPECT_EQ(UpgradePackage(db, mgr, idx_v1, "libc", &MockPayloadProvider, &store, &ops),
                  PkgMgrStatus::DowngradeRejected);
    }

    // 7. Dependency-safe removal & reverse-topological cascade.
    u32 dep_cnt = 0u;
    EXPECT_TRUE(HasActiveDependents(db, "libc", &dep_cnt));
    EXPECT_EQ(dep_cnt, 2u);
    EXPECT_TRUE(HasActiveDependents(db, "libz", &dep_cnt));
    EXPECT_EQ(dep_cnt, 1u);
    EXPECT_FALSE(HasActiveDependents(db, "app", &dep_cnt));
    EXPECT_EQ(dep_cnt, 0u);

    // Pinned `libc` cannot be removed even with cascade.
    EXPECT_EQ(RemovePackage(db, mgr, "libc", false, &ops), PkgMgrStatus::Pinned);
    EXPECT_EQ(RemovePackage(db, mgr, "libc", true, &ops), PkgMgrStatus::Pinned);
    EXPECT_EQ(SetPkgPinned(db, mgr, "libc", false), PkgMgrStatus::Ok);

    // Non-cascading remove of `libc` or `libz` refused with HasDependents.
    EXPECT_EQ(RemovePackage(db, mgr, "libc", false, &ops), PkgMgrStatus::HasDependents);
    EXPECT_EQ(RemovePackage(db, mgr, "libz", false, &ops), PkgMgrStatus::HasDependents);
    EXPECT_EQ(CountInstalledPkgs(db), 3u);

    // Pin `app` -> cascade removal of `libc` MUST fail with Pinned (zero partial removals!).
    EXPECT_EQ(SetPkgPinned(db, mgr, "app", true), PkgMgrStatus::Ok);
    EXPECT_EQ(RemovePackage(db, mgr, "libc", true, &ops), PkgMgrStatus::Pinned);
    EXPECT_EQ(CountInstalledPkgs(db), 3u);
    EXPECT_TRUE(store.erase_log.empty());
    EXPECT_EQ(SetPkgPinned(db, mgr, "app", false), PkgMgrStatus::Ok);

    // Cascade removal of `libc` removes all 3 in exact reverse topological order:
    //   app -> libz -> libc.
    u32 removed_count = 0u;
    EXPECT_EQ(RemovePackage(db, mgr, "libc", true, &ops, &removed_count), PkgMgrStatus::Ok);
    EXPECT_EQ(removed_count, 3u);
    EXPECT_EQ(CountInstalledPkgs(db), 0u);
    EXPECT_TRUE(store.committed.empty());
    EXPECT_EQ(store.erase_log.size(), 3u);
    if (store.erase_log.size() != 3u)
    {
        return;
    }
    EXPECT_STREQ(store.erase_log[0].c_str(), "app");
    EXPECT_STREQ(store.erase_log[1].c_str(), "libz");
    EXPECT_STREQ(store.erase_log[2].c_str(), "libc");
}

// ===========================================================================
// 3. Boot Self-Test Verification in `g_crypto_serial`
// ===========================================================================
void TestBootSelfTestOutput()
{
    g_crypto_serial.clear();
    duetos::fs::pkg::MultiuserPkgRdpSrvSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[multiuser-pkg-rdp-srv-selftest] PASS (") == 0u);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    EXPECT_FALSE(g_crypto_serial.empty());
    EXPECT_EQ(g_crypto_serial.back(), '\n');

    // Confirm single-line output (exactly one '\n').
    usize newlines = 0u;
    for (char c : g_crypto_serial)
    {
        if (c == '\n')
        {
            ++newlines;
        }
    }
    EXPECT_EQ(newlines, 1u);
}

} // namespace

int main()
{
    TestRdpServerHandshakeAuthTilesAndInput();
    TestTransactionalPkgManager();
    TestBootSelfTestOutput();
    return ::duetos_host_test::finish_main("multiuser_pkg_rdp_srv_wave21");
}
