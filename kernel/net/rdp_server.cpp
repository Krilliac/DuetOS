#include "net/rdp_server.h"

namespace duetos::net::rdp
{

namespace
{

inline constexpr usize kLocalPixelScratchBytes = 512u;
// Worst-case RLE overhead for 512 B of pixels (<= 256 pixels of RGB565):
// 16 B header + 512 B pixels + 2 control bytes = 530 B; 560 B gives headroom
// while keeping total stack buffers at 1072 B (< 2048 B kernel budget).
inline constexpr usize kLocalWireScratchBytes = 560u;

inline void CopyMem(u8* dst, const u8* src, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

bool RectIsDirty(const u8* prev_fb, const u8* curr_fb, u32 fb_stride_bytes, u32 bpp, u16 rx, u16 ry, u16 rw, u16 rh)
{
    const usize row_bytes = static_cast<usize>(rw) * static_cast<usize>(bpp);
    for (u16 row = 0u; row < rh; ++row)
    {
        const usize off = static_cast<usize>(static_cast<u32>(ry) + static_cast<u32>(row)) * fb_stride_bytes +
                          static_cast<usize>(rx) * static_cast<usize>(bpp);
        const u8* p = prev_fb + off;
        const u8* c = curr_fb + off;
        for (usize i = 0u; i < row_bytes; ++i)
        {
            if (p[i] != c[i])
            {
                return true;
            }
        }
    }
    return false;
}

void CopyRectToContiguous(const u8* fb, u32 fb_stride_bytes, u32 bpp, u16 rx, u16 ry, u16 rw, u16 rh, u8* out)
{
    const usize row_bytes = static_cast<usize>(rw) * static_cast<usize>(bpp);
    for (u16 row = 0u; row < rh; ++row)
    {
        const usize src_off = static_cast<usize>(static_cast<u32>(ry) + static_cast<u32>(row)) * fb_stride_bytes +
                              static_cast<usize>(rx) * static_cast<usize>(bpp);
        CopyMem(out + static_cast<usize>(row) * row_bytes, fb + src_off, row_bytes);
    }
}

void SyncRectToPrev(u8* prev_fb, const u8* curr_fb, u32 fb_stride_bytes, u32 bpp, u16 rx, u16 ry, u16 rw, u16 rh)
{
    const usize row_bytes = static_cast<usize>(rw) * static_cast<usize>(bpp);
    for (u16 row = 0u; row < rh; ++row)
    {
        const usize off = static_cast<usize>(static_cast<u32>(ry) + static_cast<u32>(row)) * fb_stride_bytes +
                          static_cast<usize>(rx) * static_cast<usize>(bpp);
        CopyMem(prev_fb + off, curr_fb + off, row_bytes);
    }
}

RdpServerStatus EmitEncodedRect(u8* prev_fb, const u8* curr_fb, u32 fb_stride_bytes, RdpPixelFormat fmt, u32 bpp,
                                u16 rx, u16 ry, u16 rw, u16 rh, bool use_rle, u8* px_buf, usize px_cap, u8* wire_buf,
                                usize wire_cap, RdpTileSink sink, void* sink_ctx, DirtyScanStats* stats,
                                u64* session_tiles_sent)
{
    const usize raw_bytes = static_cast<usize>(rw) * static_cast<usize>(rh) * static_cast<usize>(bpp);
    if (px_cap < raw_bytes || wire_cap < kRdpTileHeaderWireBytes + raw_bytes)
    {
        return RdpServerStatus::BufferTooSmall;
    }

    CopyRectToContiguous(curr_fb, fb_stride_bytes, bpp, rx, ry, rw, rh, px_buf);

    usize wire_len = 0u;
    bool encoded = EncodeRdpTile(rx, ry, rw, rh, fmt, use_rle, px_buf, raw_bytes, wire_buf, wire_cap, &wire_len);
    if (!encoded && use_rle)
    {
        // Fall back to raw encoding if incompressible literal overhead exceeds tight wire_cap.
        encoded = EncodeRdpTile(rx, ry, rw, rh, fmt, false, px_buf, raw_bytes, wire_buf, wire_cap, &wire_len);
    }
    if (!encoded)
    {
        return RdpServerStatus::BufferTooSmall;
    }

    if (!sink(wire_buf, wire_len, sink_ctx))
    {
        return RdpServerStatus::SinkRejected;
    }

    SyncRectToPrev(prev_fb, curr_fb, fb_stride_bytes, bpp, rx, ry, rw, rh);
    ++(*session_tiles_sent);
    if (stats != nullptr)
    {
        ++stats->tiles_emitted;
        stats->wire_bytes_emitted += static_cast<u64>(wire_len);
    }
    return RdpServerStatus::Ok;
}

} // namespace

RdpServerStatus RdpServerSession::Init(u16 desktop_width, u16 desktop_height, RdpPixelFormat pixel_format)
{
    if (desktop_width == 0u || desktop_height == 0u || desktop_width > kRdpMaxFbDim || desktop_height > kRdpMaxFbDim ||
        RdpBytesPerPixel(pixel_format) == 0u)
    {
        return RdpServerStatus::InvalidArgs;
    }

    state_ = RdpServerState::Disconnected;
    pixel_format_ = pixel_format;
    channel_count_ = 0u;
    user_attached_ = false;
    user_channel_joined_ = false;
    auth_verified_ = false;
    suspended_ = false;

    desktop_width_ = desktop_width;
    desktop_height_ = desktop_height;
    server_ref_ = kRdpDefaultServerRef;
    client_ref_ = 0u;
    assigned_user_id_ = kRdpDefaultUserId;
    for (u8 i = 0u; i < kRdpMaxChannels; ++i)
    {
        channels_[i] = 0u;
    }

    joined_mask_ = 0u;
    selected_protocol_ = kRdpProtoRdp;
    bound_sid_ = security::session::kInvalidSessionId;
    bound_auth_gen_ = 0u;

    session_mgr_ = nullptr;
    input_sink_ = nullptr;
    input_sink_ctx_ = nullptr;

    pdus_processed_ = 0u;
    tiles_sent_ = 0u;
    input_events_forwarded_ = 0u;
    frame_exports_blocked_ = 0u;
    return RdpServerStatus::Ok;
}

RdpServerStatus RdpServerSession::EvaluateBoundSession(bool allow_clear_suspend)
{
    using namespace duetos::security::session;

    if (session_mgr_ == nullptr || bound_sid_ == kInvalidSessionId || !auth_verified_)
    {
        suspended_ = true;
        return RdpServerStatus::AuthRequired;
    }

    UserSession view{};
    if (!GetSessionView(*session_mgr_, bound_sid_, &view))
    {
        suspended_ = true;
        return RdpServerStatus::AuthRequired;
    }

    if (view.state != SessionState::Active || ActiveSessionId(*session_mgr_) != bound_sid_)
    {
        suspended_ = true;
        return RdpServerStatus::AuthRequired;
    }

    if (allow_clear_suspend)
    {
        // Authentication and active unlocked session state succeeded; refresh
        // `bound_auth_gen_` and clear prior auth/lock suspension before checking
        // capability authorization so BindSession + Activate on an active
        // session lacking `kCapRemoteDesktop` consistently report `CapDenied`.
        bound_auth_gen_ = view.auth_generation;
        suspended_ = false;
    }

    const u64 effective_mask = view.cap_mask & view.priv_ceiling;
    if ((effective_mask & kCapRemoteDesktop) != kCapRemoteDesktop)
    {
        return RdpServerStatus::CapDenied;
    }

    if (!allow_clear_suspend && (suspended_ || view.auth_generation != bound_auth_gen_))
    {
        // Fail closed if already suspended OR if `auth_generation` advanced
        // (e.g. LockActiveSession + SwitchToSession unlock, or switch-away +
        // switch-back without an intermediate RDP poll) until explicitly
        // re-authenticated via BindSession(..., true).
        suspended_ = true;
        return RdpServerStatus::AuthRequired;
    }

    return RdpServerStatus::Ok;
}

RdpServerStatus RdpServerSession::BindSession(const security::session::SessionManager* mgr, u32 sid, bool auth_verified)
{
    if (state_ == RdpServerState::Closed)
    {
        return RdpServerStatus::InvalidState;
    }

    session_mgr_ = mgr;
    bound_sid_ = sid;
    auth_verified_ = auth_verified;
    return EvaluateBoundSession(/*allow_clear_suspend=*/true);
}

void RdpServerSession::SetInputSink(RdpInputSink sink, void* ctx)
{
    input_sink_ = sink;
    input_sink_ctx_ = ctx;
}

RdpServerStatus RdpServerSession::CheckSessionAccess()
{
    return EvaluateBoundSession(/*allow_clear_suspend=*/false);
}

RdpServerStatus RdpServerSession::Activate()
{
    if (state_ != RdpServerState::ChannelsJoined)
    {
        return RdpServerStatus::InvalidState;
    }

    const RdpServerStatus auth_st = EvaluateBoundSession(/*allow_clear_suspend=*/false);
    if (auth_st != RdpServerStatus::Ok)
    {
        ++frame_exports_blocked_;
        return auth_st;
    }

    state_ = RdpServerState::Active;
    return RdpServerStatus::Ok;
}

void RdpServerSession::Close()
{
    state_ = RdpServerState::Closed;
    auth_verified_ = false;
    suspended_ = true;
    session_mgr_ = nullptr;
    bound_sid_ = security::session::kInvalidSessionId;
    bound_auth_gen_ = 0u;
}

void RdpServerSession::ResetTransport()
{
    if (state_ == RdpServerState::Closed)
    {
        return;
    }
    state_ = RdpServerState::Disconnected;
    channel_count_ = 0u;
    user_attached_ = false;
    user_channel_joined_ = false;
    joined_mask_ = 0u;
    client_ref_ = 0u;
    selected_protocol_ = kRdpProtoRdp;
    for (u32 i = 0u; i < kRdpMaxChannels; ++i)
    {
        channels_[i] = 0u;
    }
}

// GAP: without SetPlainTransportOnly this still selects SSL/HYBRID with no TLS/CredSSP upgrade behind it (kept for the codec-level callers) -- revisit when server-side tls_socket handshake + cert provisioning land
RdpServerStatus RdpServerSession::HandleX224ConnReq(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap,
                                                    usize* out_len)
{
    if (out_resp == nullptr || out_len == nullptr)
    {
        return RdpServerStatus::InvalidArgs;
    }

    X224ConnectionPdu req{};
    if (!DecodeX224ConnectionPdu(in_pdu, in_len, &req) || req.tpdu_type != kX224TpduConnReq)
    {
        return RdpServerStatus::MalformedPdu;
    }

    X224ConnectionPdu rsp{};
    rsp.tpdu_type = kX224TpduConnCfm;
    rsp.dst_ref = req.src_ref;
    rsp.src_ref = server_ref_;
    rsp.class_opt = 0u;

    bool neg_ok = true;
    u32 chosen_proto = kRdpProtoRdp;
    if (req.has_rdp_neg)
    {
        rsp.has_rdp_neg = true;
        rsp.neg_flags = 0u;
        if (plain_transport_only_ && (req.protocols & (kRdpProtoSsl | kRdpProtoHybrid)) != 0u)
        {
            // This transport cannot upgrade to TLS: say so instead of selecting it.
            neg_ok = false;
            rsp.neg_type = kRdpNegFailType;
            rsp.protocols = 0x00000002u; // SSL_NOT_ALLOWED_BY_SERVER
        }
        else if ((req.protocols & kRdpProtoHybrid) != 0u)
        {
            chosen_proto = kRdpProtoHybrid;
            rsp.neg_type = kRdpNegRspType;
            rsp.protocols = chosen_proto;
        }
        else if ((req.protocols & kRdpProtoSsl) != 0u)
        {
            chosen_proto = kRdpProtoSsl;
            rsp.neg_type = kRdpNegRspType;
            rsp.protocols = chosen_proto;
        }
        else if (req.protocols == kRdpProtoRdp)
        {
            chosen_proto = kRdpProtoRdp;
            rsp.neg_type = kRdpNegRspType;
            rsp.protocols = chosen_proto;
        }
        else
        {
            // Unknown/unsupported security protocol bitmask: emit RDP_NEG_FAILURE.
            neg_ok = false;
            rsp.neg_type = kRdpNegFailType;
            rsp.protocols = 0x00000001u; // SSL_REQUIRED_BY_SERVER
        }
    }

    if (!EncodeX224ConnectionPdu(rsp, out_resp, out_cap, out_len))
    {
        return RdpServerStatus::BufferTooSmall;
    }

    ++pdus_processed_;
    if (!neg_ok)
    {
        return RdpServerStatus::MalformedPdu;
    }

    client_ref_ = req.src_ref;
    selected_protocol_ = chosen_proto;
    state_ = RdpServerState::X224Negotiated;
    return RdpServerStatus::Ok;
}

RdpServerStatus RdpServerSession::HandleMcsConnectInitial(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap,
                                                          usize* out_len)
{
    if (out_resp == nullptr || out_len == nullptr)
    {
        return RdpServerStatus::InvalidArgs;
    }

    McsConnectPdu req{};
    if (!DecodeMcsConnectPdu(in_pdu, in_len, &req) || req.is_response)
    {
        return RdpServerStatus::MalformedPdu;
    }

    // Validate requested channel list: non-zero and unique.
    u8 ch_count = req.channel_count;
    u16 ch_list[kRdpMaxChannels] = {};
    if (ch_count == 0u)
    {
        ch_count = 1u;
        ch_list[0] = kRdpDefaultIoChannelId;
    }
    else
    {
        for (u8 i = 0u; i < ch_count; ++i)
        {
            if (req.channel_ids[i] == 0u)
            {
                return RdpServerStatus::MalformedPdu;
            }
            for (u8 j = 0u; j < i; ++j)
            {
                if (ch_list[j] == req.channel_ids[i])
                {
                    return RdpServerStatus::MalformedPdu;
                }
            }
            ch_list[i] = req.channel_ids[i];
        }
    }

    McsConnectPdu rsp{};
    rsp.is_response = true;
    rsp.result = 0u; // rt-successful
    rsp.desktop_width = desktop_width_;
    rsp.desktop_height = desktop_height_;
    rsp.color_depth_bpp = (pixel_format_ == RdpPixelFormat::Rgb565) ? 16u : 32u;
    rsp.max_channels = kRdpMaxChannels;
    rsp.max_users = 1u;
    rsp.max_pdu_size = (req.max_pdu_size > 0u && req.max_pdu_size < 65535u) ? req.max_pdu_size : 65535u;
    rsp.channel_count = ch_count;
    for (u8 i = 0u; i < ch_count; ++i)
    {
        rsp.channel_ids[i] = ch_list[i];
    }

    if (!EncodeMcsConnectPdu(rsp, out_resp, out_cap, out_len))
    {
        return RdpServerStatus::BufferTooSmall;
    }

    channel_count_ = ch_count;
    for (u8 i = 0u; i < kRdpMaxChannels; ++i)
    {
        channels_[i] = (i < ch_count) ? ch_list[i] : 0u;
    }
    user_attached_ = false;
    user_channel_joined_ = false;
    joined_mask_ = 0u;
    state_ = RdpServerState::McsConnected;
    ++pdus_processed_;
    return RdpServerStatus::Ok;
}

RdpServerStatus RdpServerSession::HandleMcsChannelPdu(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap,
                                                      usize* out_len)
{
    if (out_resp == nullptr || out_len == nullptr)
    {
        return RdpServerStatus::InvalidArgs;
    }

    McsChannelPdu req{};
    if (!DecodeMcsChannelPdu(in_pdu, in_len, &req))
    {
        return RdpServerStatus::MalformedPdu;
    }

    if (req.op == McsChannelOp::AttachUserReq)
    {
        if (state_ != RdpServerState::McsConnected || user_attached_)
        {
            return RdpServerStatus::InvalidState;
        }
        McsChannelPdu rsp{};
        rsp.op = McsChannelOp::AttachUserCfm;
        rsp.result = 0u;
        rsp.initiator_id = assigned_user_id_;
        if (!EncodeMcsChannelPdu(rsp, out_resp, out_cap, out_len))
        {
            return RdpServerStatus::BufferTooSmall;
        }
        user_attached_ = true;
        ++pdus_processed_;
        return RdpServerStatus::Ok;
    }

    if (req.op == McsChannelOp::ChannelJoinReq)
    {
        if (!user_attached_)
        {
            return RdpServerStatus::InvalidState;
        }
        if (req.initiator_id != assigned_user_id_)
        {
            return RdpServerStatus::ChannelMismatch;
        }

        bool recognized = false;
        u32 next_joined_mask = joined_mask_;
        bool next_user_joined = user_channel_joined_;
        if (req.channel_id == assigned_user_id_)
        {
            recognized = true;
            next_user_joined = true;
        }
        else
        {
            for (u8 i = 0u; i < channel_count_; ++i)
            {
                if (channels_[i] == req.channel_id)
                {
                    recognized = true;
                    next_joined_mask |= (1u << i);
                    break;
                }
            }
        }
        if (!recognized)
        {
            return RdpServerStatus::ChannelMismatch;
        }

        McsChannelPdu rsp{};
        rsp.op = McsChannelOp::ChannelJoinCfm;
        rsp.result = 0u;
        rsp.initiator_id = assigned_user_id_;
        rsp.channel_id = req.channel_id;
        rsp.joined_channel_id = req.channel_id;
        if (!EncodeMcsChannelPdu(rsp, out_resp, out_cap, out_len))
        {
            return RdpServerStatus::BufferTooSmall;
        }

        joined_mask_ = next_joined_mask;
        user_channel_joined_ = next_user_joined;
        const u32 required_mask = (1u << channel_count_) - 1u;
        if (state_ == RdpServerState::McsConnected && (joined_mask_ & required_mask) == required_mask)
        {
            state_ = RdpServerState::ChannelsJoined;
        }
        ++pdus_processed_;
        return RdpServerStatus::Ok;
    }

    return RdpServerStatus::MalformedPdu;
}

RdpServerStatus RdpServerSession::HandleFastPathInput(const u8* in_pdu, usize in_len)
{
    const RdpServerStatus auth_st = EvaluateBoundSession(/*allow_clear_suspend=*/false);
    if (auth_st != RdpServerStatus::Ok)
    {
        ++frame_exports_blocked_;
        return auth_st;
    }

    RdpFastPathInputPdu fp{};
    if (!DecodeFastPathInputPdu(in_pdu, in_len, &fp))
    {
        return RdpServerStatus::MalformedPdu;
    }

    for (u8 i = 0u; i < fp.event_count; ++i)
    {
        if (input_sink_ != nullptr)
        {
            input_sink_(fp.events[i], input_sink_ctx_);
        }
    }
    input_events_forwarded_ += static_cast<u64>(fp.event_count);
    ++pdus_processed_;
    return RdpServerStatus::Ok;
}

RdpServerStatus RdpServerSession::ProcessClientPdu(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap,
                                                   usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (in_pdu == nullptr || in_len == 0u)
    {
        return RdpServerStatus::InvalidArgs;
    }

    switch (state_)
    {
    case RdpServerState::Disconnected:
        return HandleX224ConnReq(in_pdu, in_len, out_resp, out_cap, out_len);
    case RdpServerState::X224Negotiated:
        return HandleMcsConnectInitial(in_pdu, in_len, out_resp, out_cap, out_len);
    case RdpServerState::McsConnected:
    case RdpServerState::ChannelsJoined:
        return HandleMcsChannelPdu(in_pdu, in_len, out_resp, out_cap, out_len);
    case RdpServerState::Active:
        return HandleFastPathInput(in_pdu, in_len);
    case RdpServerState::Closed:
    default:
        return RdpServerStatus::InvalidState;
    }
}

RdpServerStatus RdpServerSession::ScanAndEncodeDirtyTiles(u8* prev_fb, const u8* curr_fb, u16 fb_w, u16 fb_h,
                                                          u32 fb_stride_bytes, u16 tile_dim, bool use_rle,
                                                          RdpTileSink sink, void* sink_ctx, DirtyScanStats* out_stats,
                                                          u8* tile_scratch, usize tile_scratch_cap, u8* wire_scratch,
                                                          usize wire_scratch_cap)
{
    if (out_stats != nullptr)
    {
        *out_stats = {};
    }

    if (state_ != RdpServerState::Active)
    {
        return RdpServerStatus::InvalidState;
    }

    const RdpServerStatus auth_st = EvaluateBoundSession(/*allow_clear_suspend=*/false);
    if (auth_st != RdpServerStatus::Ok)
    {
        ++frame_exports_blocked_;
        return auth_st;
    }

    const u32 bpp = RdpBytesPerPixel(pixel_format_);
    if (prev_fb == nullptr || curr_fb == nullptr || sink == nullptr || bpp == 0u || fb_w == 0u || fb_h == 0u ||
        fb_w != desktop_width_ || fb_h != desktop_height_ || tile_dim == 0u || tile_dim > kRdpMaxTileDim)
    {
        return RdpServerStatus::InvalidArgs;
    }

    const u32 min_stride = static_cast<u32>(fb_w) * bpp;
    if (fb_stride_bytes < min_stride)
    {
        return RdpServerStatus::InvalidArgs;
    }

    // Stack-safe fallback scratch (1072 bytes total, well under 2048 B stack budget).
    u8 local_px[kLocalPixelScratchBytes] = {};
    u8 local_wire[kLocalWireScratchBytes] = {};

    for (u32 ty = 0u; ty < static_cast<u32>(fb_h); ty += static_cast<u32>(tile_dim))
    {
        const u16 th =
            static_cast<u16>((static_cast<u32>(fb_h) - ty < static_cast<u32>(tile_dim)) ? (static_cast<u32>(fb_h) - ty)
                                                                                        : static_cast<u32>(tile_dim));
        for (u32 tx = 0u; tx < static_cast<u32>(fb_w); tx += static_cast<u32>(tile_dim))
        {
            const u16 tw = static_cast<u16>((static_cast<u32>(fb_w) - tx < static_cast<u32>(tile_dim))
                                                ? (static_cast<u32>(fb_w) - tx)
                                                : static_cast<u32>(tile_dim));
            if (out_stats != nullptr)
            {
                ++out_stats->tiles_scanned;
            }

            if (!RectIsDirty(prev_fb, curr_fb, fb_stride_bytes, bpp, static_cast<u16>(tx), static_cast<u16>(ty), tw,
                             th))
            {
                continue;
            }

            if (out_stats != nullptr)
            {
                ++out_stats->dirty_tiles;
            }

            const usize full_raw = static_cast<usize>(tw) * static_cast<usize>(th) * static_cast<usize>(bpp);
            const bool caller_scratch_fits =
                (tile_scratch != nullptr && wire_scratch != nullptr && tile_scratch_cap >= full_raw &&
                 wire_scratch_cap >= kRdpTileHeaderWireBytes + full_raw);
            if (caller_scratch_fits)
            {
                const RdpServerStatus st =
                    EmitEncodedRect(prev_fb, curr_fb, fb_stride_bytes, pixel_format_, bpp, static_cast<u16>(tx),
                                    static_cast<u16>(ty), tw, th, use_rle, tile_scratch, tile_scratch_cap, wire_scratch,
                                    wire_scratch_cap, sink, sink_ctx, out_stats, &tiles_sent_);
                if (st != RdpServerStatus::Ok)
                {
                    return st;
                }
                continue;
            }

            // Stack-safe sub-tile subdivision fitting within `kLocalPixelScratchBytes`.
            const u32 max_sub_w = static_cast<u32>(kLocalPixelScratchBytes) / bpp;
            for (u32 dx = 0u; dx < static_cast<u32>(tw); dx += max_sub_w)
            {
                const u16 sw =
                    static_cast<u16>((static_cast<u32>(tw) - dx < max_sub_w) ? (static_cast<u32>(tw) - dx) : max_sub_w);
                const u32 row_bytes = static_cast<u32>(sw) * bpp;
                const u32 max_sub_h = (row_bytes > 0u) ? (static_cast<u32>(kLocalPixelScratchBytes) / row_bytes) : 1u;
                const u32 step_h = (max_sub_h > 0u) ? max_sub_h : 1u;

                for (u32 dy = 0u; dy < static_cast<u32>(th); dy += step_h)
                {
                    const u16 sh =
                        static_cast<u16>((static_cast<u32>(th) - dy < step_h) ? (static_cast<u32>(th) - dy) : step_h);
                    const u16 sx = static_cast<u16>(tx + dx);
                    const u16 sy = static_cast<u16>(ty + dy);
                    if (!RectIsDirty(prev_fb, curr_fb, fb_stride_bytes, bpp, sx, sy, sw, sh))
                    {
                        continue;
                    }
                    const RdpServerStatus st = EmitEncodedRect(
                        prev_fb, curr_fb, fb_stride_bytes, pixel_format_, bpp, sx, sy, sw, sh, use_rle, local_px,
                        sizeof(local_px), local_wire, sizeof(local_wire), sink, sink_ctx, out_stats, &tiles_sent_);
                    if (st != RdpServerStatus::Ok)
                    {
                        return st;
                    }
                }
            }
        }
    }

    return RdpServerStatus::Ok;
}

} // namespace duetos::net::rdp
