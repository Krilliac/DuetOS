#include "drivers/usb/uvc.h"

namespace duetos::drivers::usb::uvc
{

namespace
{

void ZeroBytes(void* dst, usize count)
{
    auto* bytes = static_cast<u8*>(dst);
    for (usize i = 0u; i < count; ++i)
    {
        bytes[i] = 0u;
    }
}

void CopyBytes(void* dst, const void* src, usize count)
{
    auto* out = static_cast<u8*>(dst);
    const auto* in = static_cast<const u8*>(src);
    for (usize i = 0u; i < count; ++i)
    {
        out[i] = in[i];
    }
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadLe64(const u8* p)
{
    return static_cast<u64>(ReadLe32(p)) | (static_cast<u64>(ReadLe32(p + 4u)) << 32u);
}

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    WriteLe32(p, static_cast<u32>(v & 0xFFFFFFFFu));
    WriteLe32(p + 4u, static_cast<u32>((v >> 32u) & 0xFFFFFFFFu));
}

u32 ReadLeBitmap(const u8* p, u8 size)
{
    u32 mask = 0u;
    const u8 clamped = (size > 4u) ? 4u : size;
    for (u8 i = 0u; i < clamped; ++i)
    {
        mask |= static_cast<u32>(p[i]) << (static_cast<u32>(i) * 8u);
    }
    return mask;
}

bool IsValidProbeCommitSize(usize len)
{
    return len == kProbeCommitSizeUvc10 || len == kProbeCommitSizeUvc11 || len == kProbeCommitSizeUvc15;
}

bool ParseVcDescriptor(const u8* d, u32 b_len, UvcDescriptorInfo* out)
{
    const u8 subtype = d[2];
    switch (subtype)
    {
    case kVcHeader:
    {
        if (b_len < 12u)
        {
            return false;
        }
        const u8 in_col = d[11];
        if (b_len < 12u + static_cast<u32>(in_col))
        {
            return false;
        }
        out->vc_header.present = true;
        out->vc_header.bcd_uvc = ReadLe16(d + 3u);
        out->vc_header.total_length = ReadLe16(d + 5u);
        out->vc_header.clock_frequency_hz = ReadLe32(d + 7u);
        out->vc_header.in_collection = in_col;
        const u32 copy_cnt =
            (static_cast<u32>(in_col) < kMaxVsInterfaces) ? static_cast<u32>(in_col) : kMaxVsInterfaces;
        for (u32 i = 0u; i < copy_cnt; ++i)
        {
            out->vc_header.vs_interface_nrs[i] = d[12u + i];
        }
        return true;
    }
    case kVcInputTerminal:
    {
        if (b_len < 8u)
        {
            return false;
        }
        const u16 term_type = ReadLe16(d + 4u);
        if (term_type == kTermCamera)
        {
            if (b_len < 15u)
            {
                return false;
            }
            const u8 ctrl_size = d[14];
            if (b_len < 15u + static_cast<u32>(ctrl_size))
            {
                return false;
            }
            out->camera_terminal.present = true;
            out->camera_terminal.terminal_id = d[3];
            out->camera_terminal.terminal_type = term_type;
            out->camera_terminal.assoc_terminal = d[6];
            out->camera_terminal.focal_length_min = ReadLe16(d + 8u);
            out->camera_terminal.focal_length_max = ReadLe16(d + 10u);
            out->camera_terminal.ocular_focal_length = ReadLe16(d + 12u);
            out->camera_terminal.control_size = ctrl_size;
            out->camera_terminal.bm_controls = ReadLeBitmap(d + 15u, ctrl_size);
        }
        return true;
    }
    case kVcOutputTerminal:
    {
        if (b_len < 9u)
        {
            return false;
        }
        out->output_terminal.present = true;
        out->output_terminal.terminal_id = d[3];
        out->output_terminal.terminal_type = ReadLe16(d + 4u);
        out->output_terminal.assoc_terminal = d[6];
        out->output_terminal.source_id = d[7];
        return true;
    }
    case kVcSelectorUnit:
    {
        if (b_len < 6u)
        {
            return false;
        }
        const u8 nr_pins = d[4];
        return b_len >= 6u + static_cast<u32>(nr_pins);
    }
    case kVcProcessingUnit:
    {
        if (b_len < 9u)
        {
            return false;
        }
        const u8 ctrl_size = d[7];
        if (b_len < 9u + static_cast<u32>(ctrl_size))
        {
            return false;
        }
        out->processing_unit.present = true;
        out->processing_unit.unit_id = d[3];
        out->processing_unit.source_id = d[4];
        out->processing_unit.max_multiplier = ReadLe16(d + 5u);
        out->processing_unit.control_size = ctrl_size;
        out->processing_unit.bm_controls = ReadLeBitmap(d + 8u, ctrl_size);
        out->processing_unit.video_standards =
            (b_len >= 10u + static_cast<u32>(ctrl_size)) ? d[9u + static_cast<u32>(ctrl_size)] : 0u;
        return true;
    }
    case kVcExtensionUnit:
    {
        if (b_len < 24u)
        {
            return false;
        }
        const u8 nr_pins = d[21];
        const u32 ctrl_size_off = 22u + static_cast<u32>(nr_pins);
        if (ctrl_size_off >= b_len)
        {
            return false;
        }
        const u8 ctrl_size = d[ctrl_size_off];
        return b_len >= ctrl_size_off + 2u + static_cast<u32>(ctrl_size);
    }
    case kVcEncodingUnit:
    {
        return b_len >= 13u;
    }
    default:
        return true;
    }
}

bool ParseVsFrameDescriptor(const u8* d, u32 b_len, UvcFormatKind kind, u8 current_fmt_idx, UvcDescriptorInfo* out)
{
    if (b_len < 26u || current_fmt_idx == 0u)
    {
        return false;
    }
    const u8 frame_idx = d[3];
    const u16 width = ReadLe16(d + 5u);
    const u16 height = ReadLe16(d + 7u);
    const u8 interval_type = d[25];
    if (frame_idx == 0u || width == 0u || height == 0u)
    {
        return false;
    }
    if (interval_type == 0u)
    {
        if (b_len < 38u)
        {
            return false;
        }
    }
    else
    {
        const u32 required = 26u + 4u * static_cast<u32>(interval_type);
        if (b_len < required)
        {
            return false;
        }
    }

    if (out->frame_count >= kMaxFrames)
    {
        return true;
    }

    UvcFrameDesc& f = out->frames[out->frame_count++];
    f.kind = kind;
    f.format_index = current_fmt_idx;
    f.frame_index = frame_idx;
    f.capabilities = d[4];
    f.width = width;
    f.height = height;
    f.min_bit_rate = ReadLe32(d + 9u);
    f.max_bit_rate = ReadLe32(d + 13u);
    f.max_video_frame_size = ReadLe32(d + 17u);
    f.default_frame_interval = ReadLe32(d + 21u);
    f.interval_type = interval_type;
    if (interval_type == 0u)
    {
        f.min_interval = ReadLe32(d + 26u);
        f.max_interval = ReadLe32(d + 30u);
        f.interval_step = ReadLe32(d + 34u);
    }
    else
    {
        const u32 copy_cnt = (static_cast<u32>(interval_type) < kMaxDiscreteIntervals) ? static_cast<u32>(interval_type)
                                                                                       : kMaxDiscreteIntervals;
        f.discrete_interval_count = static_cast<u8>(copy_cnt);
        for (u32 i = 0u; i < copy_cnt; ++i)
        {
            f.discrete_intervals[i] = ReadLe32(d + 26u + 4u * i);
        }
    }
    return true;
}

bool ParseVsDescriptor(const u8* d, u32 b_len, u8& current_fmt_idx, UvcFormatKind& current_fmt_kind,
                       UvcDescriptorInfo* out)
{
    const u8 subtype = d[2];
    switch (subtype)
    {
    case kVsInputHeader:
    {
        if (b_len < 13u)
        {
            return false;
        }
        const u8 num_fmts = d[3];
        const u8 ctrl_size = d[12];
        const u32 required = 13u + static_cast<u32>(num_fmts) * static_cast<u32>(ctrl_size);
        if (b_len < required)
        {
            return false;
        }
        out->vs_input_header.present = true;
        out->vs_input_header.num_formats = num_fmts;
        out->vs_input_header.total_length = ReadLe16(d + 4u);
        out->vs_input_header.endpoint_address = d[6];
        out->vs_input_header.bm_info = d[7];
        out->vs_input_header.terminal_link = d[8];
        out->vs_input_header.still_capture_method = d[9];
        out->vs_input_header.trigger_support = d[10];
        out->vs_input_header.trigger_usage = d[11];
        out->vs_input_header.control_size = ctrl_size;
        const u32 copy_cnt = (static_cast<u32>(num_fmts) < kMaxFormats) ? static_cast<u32>(num_fmts) : kMaxFormats;
        for (u32 i = 0u; i < copy_cnt; ++i)
        {
            out->vs_input_header.bma_controls[i] = ReadLeBitmap(d + 13u + i * static_cast<u32>(ctrl_size), ctrl_size);
        }
        return true;
    }
    case kVsFormatUncompressed:
    {
        if (b_len < 27u || d[3] == 0u)
        {
            return false;
        }
        current_fmt_idx = d[3];
        current_fmt_kind = UvcFormatKind::Uncompressed;
        out->vs_input_header.bm_formats |= kFormatFlagUncompressed;
        if (out->format_count < kMaxFormats)
        {
            UvcFormatDesc& fmt = out->formats[out->format_count++];
            fmt.kind = UvcFormatKind::Uncompressed;
            fmt.format_index = d[3];
            fmt.num_frame_descriptors = d[4];
            CopyBytes(fmt.guid_format, d + 5u, 16u);
            fmt.bits_per_pixel = d[21];
            fmt.default_frame_index = d[22];
            fmt.aspect_ratio_x = d[23];
            fmt.aspect_ratio_y = d[24];
            fmt.interlace_flags = d[25];
            fmt.copy_protect = d[26];
        }
        return true;
    }
    case kVsFormatMjpeg:
    {
        if (b_len < 11u || d[3] == 0u)
        {
            return false;
        }
        current_fmt_idx = d[3];
        current_fmt_kind = UvcFormatKind::Mjpeg;
        out->vs_input_header.bm_formats |= kFormatFlagMjpeg;
        if (out->format_count < kMaxFormats)
        {
            UvcFormatDesc& fmt = out->formats[out->format_count++];
            fmt.kind = UvcFormatKind::Mjpeg;
            fmt.format_index = d[3];
            fmt.num_frame_descriptors = d[4];
            fmt.flags = d[5];
            fmt.default_frame_index = d[6];
            fmt.aspect_ratio_x = d[7];
            fmt.aspect_ratio_y = d[8];
            fmt.interlace_flags = d[9];
            fmt.copy_protect = d[10];
        }
        return true;
    }
    case kVsFrameUncompressed:
    {
        if (current_fmt_kind != UvcFormatKind::Uncompressed)
        {
            return false;
        }
        return ParseVsFrameDescriptor(d, b_len, UvcFormatKind::Uncompressed, current_fmt_idx, out);
    }
    case kVsFrameMjpeg:
    {
        if (current_fmt_kind != UvcFormatKind::Mjpeg)
        {
            return false;
        }
        return ParseVsFrameDescriptor(d, b_len, UvcFormatKind::Mjpeg, current_fmt_idx, out);
    }
    case kVsColorFormat:
    {
        return b_len >= 6u;
    }
    default:
        return true;
    }
}

} // namespace

bool ParseConfigDescriptor(const u8* buf, usize len, UvcDescriptorInfo* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroBytes(out, sizeof(*out));
    if (buf == nullptr || len < 9u)
    {
        return false;
    }
    const u8 cfg_len = buf[0];
    if (cfg_len < 9u || buf[1] != kDescTypeConfig)
    {
        return false;
    }
    const u16 w_total = ReadLe16(buf + 2u);
    if (static_cast<usize>(w_total) < static_cast<usize>(cfg_len) || static_cast<usize>(w_total) > len)
    {
        return false;
    }

    out->config_value = buf[5];
    u8 active_sub = 0u;
    bool seen_vc = false;
    bool seen_vs = false;
    u8 current_vs_alt = 0u;
    u8 current_fmt_idx = 0u;
    UvcFormatKind current_fmt_kind = UvcFormatKind::Unknown;

    usize off = static_cast<usize>(cfg_len);
    const usize total = static_cast<usize>(w_total);
    while (off < total)
    {
        if (off + 2u > total)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u8 b_len = buf[off];
        const u8 b_type = buf[off + 1u];
        if (b_len < 2u || off + static_cast<usize>(b_len) > total)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u8* d = buf + off;
        const u32 desc_len = static_cast<u32>(b_len);

        if (b_type == kDescTypeIad)
        {
            if (desc_len < 8u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
        }
        else if (b_type == kDescTypeInterface)
        {
            if (desc_len < 9u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
            const u8 iface_num = d[2];
            const u8 alt_setting = d[3];
            const u8 cls = d[5];
            const u8 sub = d[6];
            const u8 proto = d[7];
            if (cls == kClassVideo && sub == kSubClassVideoControl)
            {
                active_sub = kSubClassVideoControl;
                if (!seen_vc)
                {
                    seen_vc = true;
                    out->vc_interface_num = iface_num;
                    out->vc_protocol = proto;
                }
            }
            else if (cls == kClassVideo && sub == kSubClassVideoStreaming)
            {
                active_sub = kSubClassVideoStreaming;
                current_vs_alt = alt_setting;
                if (!seen_vs)
                {
                    seen_vs = true;
                    out->vs_interface_num = iface_num;
                }
            }
            else
            {
                active_sub = 0u;
            }
        }
        else if (b_type == kDescTypeEndpoint)
        {
            if (desc_len < 7u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
            const u8 ep_addr = d[2];
            const u8 ep_attr = d[3];
            const u16 ep_mps = ReadLe16(d + 4u);
            const u8 xfer = ep_attr & 0x03u;
            const bool is_in = (ep_addr & 0x80u) != 0u;
            if (active_sub == kSubClassVideoControl)
            {
                if (xfer == 0x03u && is_in && out->vc_interrupt_ep == 0u)
                {
                    out->vc_interrupt_ep = ep_addr;
                }
            }
            else if (active_sub == kSubClassVideoStreaming)
            {
                if ((xfer == 0x01u || xfer == 0x02u) && is_in)
                {
                    if (out->vs_stream_ep == 0u || ep_mps > out->vs_stream_max_packet)
                    {
                        out->vs_stream_ep = ep_addr;
                        out->vs_stream_max_packet = ep_mps;
                        out->vs_active_alt_setting = current_vs_alt;
                        out->vs_stream_is_bulk = (xfer == 0x02u);
                    }
                }
            }
        }
        else if (b_type == kDescTypeCsInterface)
        {
            if (desc_len < 3u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
            if (active_sub == kSubClassVideoControl)
            {
                if (!ParseVcDescriptor(d, desc_len, out))
                {
                    ZeroBytes(out, sizeof(*out));
                    return false;
                }
            }
            else if (active_sub == kSubClassVideoStreaming)
            {
                if (!ParseVsDescriptor(d, desc_len, current_fmt_idx, current_fmt_kind, out))
                {
                    ZeroBytes(out, sizeof(*out));
                    return false;
                }
            }
        }
        else if (b_type == kDescTypeCsEndpoint)
        {
            if (desc_len < 5u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
        }

        off += static_cast<usize>(b_len);
    }

    if (!out->vc_header.present || !out->vs_input_header.present)
    {
        ZeroBytes(out, sizeof(*out));
        return false;
    }

    out->valid = true;
    return true;
}

bool EncodeProbeCommit(const UvcProbeCommitControl& ctrl, usize wire_len, u8* out, usize out_cap, usize* out_written)
{
    if (out_written != nullptr)
    {
        *out_written = 0u;
    }
    if (out == nullptr || !IsValidProbeCommitSize(wire_len) || out_cap < wire_len)
    {
        return false;
    }

    ZeroBytes(out, wire_len);
    WriteLe16(out + 0u, ctrl.bm_hint);
    out[2] = ctrl.format_index;
    out[3] = ctrl.frame_index;
    WriteLe32(out + 4u, ctrl.frame_interval);
    WriteLe16(out + 8u, ctrl.key_frame_rate);
    WriteLe16(out + 10u, ctrl.p_frame_rate);
    WriteLe16(out + 12u, ctrl.comp_quality);
    WriteLe16(out + 14u, ctrl.comp_window_size);
    WriteLe16(out + 16u, ctrl.delay);
    WriteLe32(out + 18u, ctrl.max_video_frame_size);
    WriteLe32(out + 22u, ctrl.max_payload_transfer_size);

    if (wire_len >= kProbeCommitSizeUvc11)
    {
        WriteLe32(out + 26u, ctrl.clock_frequency);
        out[30] = ctrl.framing_info;
        out[31] = ctrl.preferred_version;
        out[32] = ctrl.min_version;
        out[33] = ctrl.max_version;
    }
    if (wire_len >= kProbeCommitSizeUvc15)
    {
        out[34] = ctrl.usage;
        out[35] = ctrl.bit_depth_luma;
        out[36] = ctrl.bm_settings;
        out[37] = ctrl.max_ref_frames_plus1;
        WriteLe16(out + 38u, ctrl.bm_rate_control_modes);
        WriteLe64(out + 40u, ctrl.bm_layout_per_stream);
    }

    if (out_written != nullptr)
    {
        *out_written = wire_len;
    }
    return true;
}

bool DecodeProbeCommit(const u8* buf, usize len, UvcProbeCommitControl* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroBytes(out, sizeof(*out));
    if (buf == nullptr || !IsValidProbeCommitSize(len))
    {
        return false;
    }

    out->wire_size = static_cast<u8>(len);
    out->bm_hint = ReadLe16(buf + 0u);
    out->format_index = buf[2];
    out->frame_index = buf[3];
    out->frame_interval = ReadLe32(buf + 4u);
    out->key_frame_rate = ReadLe16(buf + 8u);
    out->p_frame_rate = ReadLe16(buf + 10u);
    out->comp_quality = ReadLe16(buf + 12u);
    out->comp_window_size = ReadLe16(buf + 14u);
    out->delay = ReadLe16(buf + 16u);
    out->max_video_frame_size = ReadLe32(buf + 18u);
    out->max_payload_transfer_size = ReadLe32(buf + 22u);

    if (len >= kProbeCommitSizeUvc11)
    {
        out->clock_frequency = ReadLe32(buf + 26u);
        out->framing_info = buf[30];
        out->preferred_version = buf[31];
        out->min_version = buf[32];
        out->max_version = buf[33];
    }
    if (len >= kProbeCommitSizeUvc15)
    {
        out->usage = buf[34];
        out->bit_depth_luma = buf[35];
        out->bm_settings = buf[36];
        out->max_ref_frames_plus1 = buf[37];
        out->bm_rate_control_modes = ReadLe16(buf + 38u);
        out->bm_layout_per_stream = ReadLe64(buf + 40u);
    }
    return true;
}

bool ParsePayloadHeader(const u8* pkt, usize pkt_len, UvcPayloadHeader* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroBytes(out, sizeof(*out));
    if (pkt == nullptr || pkt_len < 2u)
    {
        return false;
    }

    const u8 hdr_len = pkt[0];
    const u8 info = pkt[1];
    if (hdr_len < 2u || static_cast<usize>(hdr_len) > pkt_len)
    {
        return false;
    }

    const bool has_pts = (info & kPayloadHdrPts) != 0u;
    const bool has_scr = (info & kPayloadHdrScr) != 0u;
    const u8 min_len = static_cast<u8>(2u + (has_pts ? 4u : 0u) + (has_scr ? 6u : 0u));
    if (hdr_len < min_len)
    {
        return false;
    }

    out->header_length = hdr_len;
    out->bm_header_info = info;
    out->fid = (info & kPayloadHdrFid) != 0u;
    out->eof = (info & kPayloadHdrEof) != 0u;
    out->has_pts = has_pts;
    out->has_scr = has_scr;
    out->still_image = (info & kPayloadHdrSti) != 0u;
    out->error = (info & kPayloadHdrErr) != 0u;
    out->end_of_header = (info & kPayloadHdrEoh) != 0u;

    usize cursor = 2u;
    if (has_pts)
    {
        out->pts = ReadLe32(pkt + cursor);
        cursor += 4u;
    }
    if (has_scr)
    {
        out->scr_stc = ReadLe32(pkt + cursor);
        out->scr_sof = static_cast<u16>(ReadLe16(pkt + cursor + 4u) & 0x07FFu);
    }

    out->payload_offset = static_cast<usize>(hdr_len);
    out->payload_length = pkt_len - static_cast<usize>(hdr_len);
    return true;
}

void FrameTrackerReset(UvcFrameTracker* tracker)
{
    if (tracker == nullptr)
    {
        return;
    }
    ZeroBytes(tracker, sizeof(*tracker));
}

bool FrameTrackerIngest(UvcFrameTracker* tracker, const UvcPayloadHeader& hdr)
{
    if (tracker == nullptr)
    {
        return false;
    }

    if (!tracker->initialized)
    {
        tracker->initialized = true;
        tracker->current_fid = hdr.fid;
    }
    else if (hdr.fid != tracker->current_fid)
    {
        // FID flipped: finalize any in-flight frame before starting the new one.
        if (tracker->current_frame_bytes > 0u || tracker->current_frame_errored)
        {
            if (tracker->current_frame_errored)
            {
                ++tracker->frames_dropped_error;
            }
            else
            {
                tracker->last_completed_bytes = tracker->current_frame_bytes;
                ++tracker->frames_completed;
            }
        }
        tracker->current_fid = hdr.fid;
        tracker->current_frame_bytes = 0u;
        tracker->current_frame_errored = false;
        ++tracker->fid_toggles;
    }

    if (hdr.error)
    {
        tracker->current_frame_errored = true;
        if (hdr.eof)
        {
            ++tracker->frames_dropped_error;
            tracker->current_frame_bytes = 0u;
            tracker->current_frame_errored = false;
        }
        return false;
    }

    if (!tracker->current_frame_errored)
    {
        const u32 add = (hdr.payload_length > 0xFFFFFFFFu) ? 0xFFFFFFFFu : static_cast<u32>(hdr.payload_length);
        if (tracker->current_frame_bytes <= 0xFFFFFFFFu - add)
        {
            tracker->current_frame_bytes += add;
        }
        else
        {
            tracker->current_frame_bytes = 0xFFFFFFFFu;
        }
    }

    if (hdr.eof)
    {
        if (tracker->current_frame_errored)
        {
            ++tracker->frames_dropped_error;
        }
        else
        {
            tracker->last_completed_bytes = tracker->current_frame_bytes;
            ++tracker->frames_completed;
        }
        tracker->current_frame_bytes = 0u;
        tracker->current_frame_errored = false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Wave 23: UVC Isochronous Microframe Payload Reassembler
// ---------------------------------------------------------------------------

namespace
{

void ResetIsoStaging(UvcIsoReassembler* r)
{
    r->staging_active = false;
    r->staging_errored = false;
    r->staging_oversized = false;
    ZeroBytes(&r->staging_meta, sizeof(r->staging_meta));
}

bool FinalizeIsoStaging(UvcIsoReassembler* r, bool* out_errored, bool* out_overflow)
{
    if (out_errored != nullptr)
    {
        *out_errored = false;
    }
    if (out_overflow != nullptr)
    {
        *out_overflow = false;
    }
    if (!r->staging_active)
    {
        return false;
    }

    bool committed = false;
    if (r->staging_errored)
    {
        ++r->frames_dropped_err;
        if (out_errored != nullptr)
        {
            *out_errored = true;
        }
    }
    else if (r->staging_oversized)
    {
        ++r->frames_dropped_overflow;
        if (out_overflow != nullptr)
        {
            *out_overflow = true;
        }
    }
    else if (r->staging_meta.byte_length > 0u)
    {
        r->staging_meta.frame_seq = r->next_frame_seq++;
        ++r->frames_committed;
        if (r->commit_fn != nullptr)
        {
            r->commit_fn(r->commit_ctx, r->staging_buf, r->staging_meta.byte_length, r->staging_meta);
        }
        committed = true;
    }

    ResetIsoStaging(r);
    return committed;
}

} // namespace

void IsoReassemblerInit(UvcIsoReassembler* r, u8* staging_buf, usize staging_cap, UvcFrameCommitFn commit_fn,
                        void* commit_ctx)
{
    if (r == nullptr)
    {
        return;
    }
    ZeroBytes(r, sizeof(*r));
    r->staging_buf = staging_buf;
    r->staging_cap = (staging_buf != nullptr) ? staging_cap : 0u;
    r->commit_fn = commit_fn;
    r->commit_ctx = commit_ctx;
    FrameTrackerReset(&r->tracker);
}

void IsoReassemblerReset(UvcIsoReassembler* r)
{
    if (r == nullptr)
    {
        return;
    }
    u8* saved_buf = r->staging_buf;
    const usize saved_cap = r->staging_cap;
    UvcFrameCommitFn saved_cb = r->commit_fn;
    void* saved_ctx = r->commit_ctx;
    const UvcIsoTransportOps saved_ops = r->transport_ops;
    const u8 saved_ep = r->iso_ep_addr;

    ZeroBytes(r, sizeof(*r));
    r->staging_buf = saved_buf;
    r->staging_cap = saved_cap;
    r->commit_fn = saved_cb;
    r->commit_ctx = saved_ctx;
    r->transport_ops = saved_ops;
    r->iso_ep_addr = saved_ep;
    FrameTrackerReset(&r->tracker);
}

void IsoReassemblerSetTransport(UvcIsoReassembler* r, u8 iso_ep_addr, const UvcIsoTransportOps& ops)
{
    if (r == nullptr)
    {
        return;
    }
    r->iso_ep_addr = iso_ep_addr;
    r->transport_ops = ops;
}

UvcIsoIngestResult IsoReassemblerIngestMicroframe(UvcIsoReassembler* r, const u8* pkt, usize pkt_len)
{
    if (r == nullptr)
    {
        return UvcIsoIngestResult::Malformed;
    }
    if (pkt_len == 0u)
    {
        ++r->zero_length_microframes;
        return UvcIsoIngestResult::ZeroLength;
    }
    if (pkt == nullptr)
    {
        ++r->microframes_malformed;
        return UvcIsoIngestResult::Malformed;
    }

    UvcPayloadHeader hdr{};
    if (!ParsePayloadHeader(pkt, pkt_len, &hdr))
    {
        ++r->microframes_malformed;
        return UvcIsoIngestResult::Malformed;
    }

    ++r->microframes_ingested;
    const bool had_tracker_init = r->tracker.initialized;
    const bool prev_fid = r->tracker.current_fid;
    (void)FrameTrackerIngest(&r->tracker, hdr);

    bool committed_on_fid = false;
    if (had_tracker_init && hdr.fid != prev_fid && r->staging_active)
    {
        committed_on_fid = FinalizeIsoStaging(r, nullptr, nullptr);
    }

    if (!r->staging_active)
    {
        r->staging_active = true;
        r->staging_errored = false;
        r->staging_oversized = false;
        ZeroBytes(&r->staging_meta, sizeof(r->staging_meta));
        r->staging_meta.fid = hdr.fid;
        r->staging_meta.has_pts = hdr.has_pts;
        r->staging_meta.has_scr = hdr.has_scr;
        r->staging_meta.still_image = hdr.still_image;
        r->staging_meta.pts = hdr.pts;
        r->staging_meta.scr_stc = hdr.scr_stc;
        r->staging_meta.scr_sof = hdr.scr_sof;
    }
    else
    {
        if (!r->staging_meta.has_pts && hdr.has_pts)
        {
            r->staging_meta.has_pts = true;
            r->staging_meta.pts = hdr.pts;
        }
        if (!r->staging_meta.has_scr && hdr.has_scr)
        {
            r->staging_meta.has_scr = true;
            r->staging_meta.scr_stc = hdr.scr_stc;
            r->staging_meta.scr_sof = hdr.scr_sof;
        }
        if (hdr.still_image)
        {
            r->staging_meta.still_image = true;
        }
    }

    if (hdr.error)
    {
        r->staging_errored = true;
        if (hdr.eof)
        {
            (void)FinalizeIsoStaging(r, nullptr, nullptr);
        }
        return UvcIsoIngestResult::ErrorDropped;
    }

    if (!r->staging_errored && !r->staging_oversized && hdr.payload_length > 0u)
    {
        const usize cur_len = static_cast<usize>(r->staging_meta.byte_length);
        if (r->staging_buf == nullptr || hdr.payload_length > r->staging_cap ||
            cur_len > (r->staging_cap - hdr.payload_length))
        {
            r->staging_oversized = true;
            if (hdr.eof)
            {
                (void)FinalizeIsoStaging(r, nullptr, nullptr);
            }
            return UvcIsoIngestResult::OverflowDropped;
        }
        CopyBytes(r->staging_buf + cur_len, pkt + hdr.payload_offset, hdr.payload_length);
        r->staging_meta.byte_length = static_cast<u32>(cur_len + hdr.payload_length);
    }

    if (hdr.eof)
    {
        bool was_err = false;
        bool was_ovf = false;
        const bool committed_eof = FinalizeIsoStaging(r, &was_err, &was_ovf);
        if (was_err)
        {
            return UvcIsoIngestResult::ErrorDropped;
        }
        if (was_ovf)
        {
            return UvcIsoIngestResult::OverflowDropped;
        }
        if (committed_eof || committed_on_fid)
        {
            return UvcIsoIngestResult::FrameCommitted;
        }
        return UvcIsoIngestResult::Ok;
    }

    return committed_on_fid ? UvcIsoIngestResult::FrameCommitted : UvcIsoIngestResult::Ok;
}

u32 IsoReassemblerPollTransport(UvcIsoReassembler* r, u8* scratch_pkt, usize scratch_cap, u32 max_microframes)
{
    if (r == nullptr || r->transport_ops.poll_microframe == nullptr || scratch_pkt == nullptr || scratch_cap == 0u ||
        max_microframes == 0u)
    {
        return 0u;
    }
    u32 pulled = 0u;
    for (u32 i = 0u; i < max_microframes; ++i)
    {
        usize got_len = 0u;
        if (!r->transport_ops.poll_microframe(r->transport_ops.ctx, r->iso_ep_addr, scratch_pkt, scratch_cap, &got_len))
        {
            break;
        }
        if (got_len > scratch_cap)
        {
            ++r->microframes_malformed;
            break;
        }
        (void)IsoReassemblerIngestMicroframe(r, scratch_pkt, got_len);
        ++pulled;
    }
    return pulled;
}

} // namespace duetos::drivers::usb::uvc
