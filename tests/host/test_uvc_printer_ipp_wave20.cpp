// Hosted unit tests for Wave 20 Track 10:
//   1. UVC 1.1 / 1.5 VideoControl & VideoStreaming descriptor walker,
//      26/34/48-byte VS_PROBE_CONTROL / VS_COMMIT_CONTROL wire codec,
//      and payload header parser (FID/EOF/PTS/SCR/ERR) + frame tracker.
//   2. USB Printer Class (0x07): config descriptor parsing, IEEE 1284 Device ID
//      string parser, GET_PORT_STATUS decoder, bidirectional bulk status
//      tracker, and bounded print-job chunk queue.
//   3. RFC 8010 / RFC 8011 IPP v1.1 / v2.0 binary encoder/decoder, attribute
//      group/value validation, document payload framing, and malformed input
//      rejection.
//   4. Integrated `UvcPrinterIppSelfTest()` serial log verification.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/usb/usb_printer.h"
#include "drivers/usb/uvc.h"
#include "net/ipp.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
namespace uvc = duetos::drivers::usb::uvc;
namespace printer = duetos::drivers::usb::printer;
namespace ipp = duetos::net::ipp;

void AppendLe16(std::vector<u8>& v, u16 val)
{
    v.push_back(static_cast<u8>(val & 0xFFu));
    v.push_back(static_cast<u8>((val >> 8u) & 0xFFu));
}

void AppendLe32(std::vector<u8>& v, u32 val)
{
    v.push_back(static_cast<u8>(val & 0xFFu));
    v.push_back(static_cast<u8>((val >> 8u) & 0xFFu));
    v.push_back(static_cast<u8>((val >> 16u) & 0xFFu));
    v.push_back(static_cast<u8>((val >> 24u) & 0xFFu));
}

void FinalizeUsbConfigTotalLength(std::vector<u8>& cfg)
{
    const u16 total = static_cast<u16>(cfg.size());
    cfg[2] = static_cast<u8>(total & 0xFFu);
    cfg[3] = static_cast<u8>((total >> 8u) & 0xFFu);
}

std::vector<u8> BuildFullUvc11Config()
{
    std::vector<u8> c;
    // Standard Configuration Descriptor (9 B)
    c.insert(c.end(), {0x09, 0x02, 0x00, 0x00, 0x02, 0x01, 0x00, 0x80, 0xFA});
    // IAD (8 B) associating interfaces 0..1 as UVC
    c.insert(c.end(), {0x08, 0x0B, 0x00, 0x02, 0x0E, 0x03, 0x00, 0x00});
    // VC Interface 0 alt 0 (9 B)
    c.insert(c.end(), {0x09, 0x04, 0x00, 0x00, 0x01, 0x0E, 0x01, 0x00, 0x00});
    // VC_HEADER (13 B): bcdUVC=0x0110, wTotalLength=52, dwClock=48000000, bInCollection=1, baInterfaceNr={1}
    c.insert(c.end(), {0x0D, 0x24, 0x01, 0x10, 0x01, 0x34, 0x00});
    AppendLe32(c, 48000000u);
    c.insert(c.end(), {0x01, 0x01});
    // Camera Terminal (18 B): id=1, type=0x0201, focal 10..50, ocular 20, bControlSize=3, bmControls=0x00001A
    c.insert(c.end(), {0x12, 0x24, 0x02, 0x01, 0x01, 0x02, 0x00, 0x00});
    AppendLe16(c, 10u);
    AppendLe16(c, 50u);
    AppendLe16(c, 20u);
    c.insert(c.end(), {0x03, 0x1A, 0x00, 0x00});
    // Processing Unit (12 B): id=2, src=1, maxMult=100, bControlSize=2, bmControls=0x0503, iProc=0, stds=0x02
    c.insert(c.end(), {0x0C, 0x24, 0x05, 0x02, 0x01, 0x64, 0x00, 0x02, 0x03, 0x05, 0x00, 0x02});
    // Output Terminal (9 B): id=3, type=0x0101, assoc=0, src=2, iTerm=0
    c.insert(c.end(), {0x09, 0x24, 0x03, 0x03, 0x01, 0x01, 0x00, 0x02, 0x00});
    // VC Interrupt IN EP 0x83 (7 B)
    c.insert(c.end(), {0x07, 0x05, 0x83, 0x03, 0x10, 0x00, 0x08});

    // VS Interface 1 alt 0 (9 B)
    c.insert(c.end(), {0x09, 0x04, 0x01, 0x00, 0x00, 0x0E, 0x02, 0x00, 0x00});
    // VS_INPUT_HEADER (15 B): bNumFormats=2, wTotalLength=125, bEndpointAddress=0x81, bmInfo=0x01,
    // bTerminalLink=3, bControlSize=1, bmaControls={0x01, 0x03}
    c.insert(c.end(), {0x0F, 0x24, 0x01, 0x02, 0x7D, 0x00, 0x81, 0x01, 0x03, 0x01, 0x00, 0x00, 0x01, 0x01, 0x03});
    // VS_FORMAT_UNCOMPRESSED (27 B): idx=1, numFrames=1, YUY2 GUID, bpp=16
    c.insert(c.end(), {0x1B, 0x24, 0x04, 0x01, 0x01, 0x59, 0x55, 0x59, 0x32, 0x00, 0x00, 0x10, 0x00, 0x80,
                       0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71, 0x10, 0x01, 0x04, 0x03, 0x00, 0x00});
    // VS_FRAME_UNCOMPRESSED (38 B, continuous intervals): idx=1, 640x480, maxFrame=614400, defInt=333333
    c.insert(c.end(), {0x26, 0x24, 0x05, 0x01, 0x00});
    AppendLe16(c, 640u);
    AppendLe16(c, 480u);
    AppendLe32(c, 147456000u);
    AppendLe32(c, 147456000u);
    AppendLe32(c, 614400u);
    AppendLe32(c, 333333u);
    c.push_back(0x00); // continuous
    AppendLe32(c, 166666u);
    AppendLe32(c, 1000000u);
    AppendLe32(c, 33333u);

    // VS_FORMAT_MJPEG (11 B): idx=2, numFrames=1
    c.insert(c.end(), {0x0B, 0x24, 0x06, 0x02, 0x01, 0x01, 0x01, 0x10, 0x09, 0x00, 0x00});
    // VS_FRAME_MJPEG (34 B, 2 discrete intervals): idx=1, 1280x720, maxFrame=1843200, defInt=333333
    c.insert(c.end(), {0x22, 0x24, 0x07, 0x01, 0x01});
    AppendLe16(c, 1280u);
    AppendLe16(c, 720u);
    AppendLe32(c, 20000000u);
    AppendLe32(c, 80000000u);
    AppendLe32(c, 1843200u);
    AppendLe32(c, 333333u);
    c.push_back(0x02); // 2 discrete intervals
    AppendLe32(c, 333333u);
    AppendLe32(c, 166666u);

    // VS Interface 1 alt 1 (Iso IN 0x81 MPS 512)
    c.insert(c.end(), {0x09, 0x04, 0x01, 0x01, 0x01, 0x0E, 0x02, 0x00, 0x00});
    c.insert(c.end(), {0x07, 0x05, 0x81, 0x05, 0x00, 0x02, 0x01});
    // VS Interface 1 alt 2 (Iso IN 0x81 MPS 1024 — higher bandwidth alt setting)
    c.insert(c.end(), {0x09, 0x04, 0x01, 0x02, 0x01, 0x0E, 0x02, 0x00, 0x00});
    c.insert(c.end(), {0x07, 0x05, 0x81, 0x05, 0x00, 0x04, 0x01});

    FinalizeUsbConfigTotalLength(c);
    return c;
}

// ===========================================================================
// 1. UVC 1.1 / 1.5 VC + VS Descriptor Walker Tests
// ===========================================================================
void TestUvcDescriptorParsing()
{
    const std::vector<u8> cfg = BuildFullUvc11Config();
    uvc::UvcDescriptorInfo info{};
    EXPECT_TRUE(uvc::ParseConfigDescriptor(cfg.data(), cfg.size(), &info));
    EXPECT_TRUE(info.valid);
    EXPECT_EQ(info.config_value, 1u);
    EXPECT_EQ(info.vc_interface_num, 0u);
    EXPECT_EQ(info.vc_interrupt_ep, 0x83u);
    EXPECT_EQ(info.vs_interface_num, 1u);
    EXPECT_EQ(info.vs_active_alt_setting, 2u);
    EXPECT_EQ(info.vs_stream_ep, 0x81u);
    EXPECT_EQ(info.vs_stream_max_packet, 1024u);
    EXPECT_FALSE(info.vs_stream_is_bulk);

    // VC Header
    EXPECT_TRUE(info.vc_header.present);
    EXPECT_EQ(info.vc_header.bcd_uvc, uvc::kBcdUvc11);
    EXPECT_EQ(info.vc_header.clock_frequency_hz, 48000000u);
    EXPECT_EQ(info.vc_header.in_collection, 1u);
    EXPECT_EQ(info.vc_header.vs_interface_nrs[0], 1u);

    // Camera Terminal / Processing Unit / Output Terminal
    EXPECT_TRUE(info.camera_terminal.present);
    EXPECT_EQ(info.camera_terminal.terminal_id, 1u);
    EXPECT_EQ(info.camera_terminal.terminal_type, uvc::kTermCamera);
    EXPECT_EQ(info.camera_terminal.focal_length_min, 10u);
    EXPECT_EQ(info.camera_terminal.focal_length_max, 50u);
    EXPECT_EQ(info.camera_terminal.ocular_focal_length, 20u);
    EXPECT_EQ(info.camera_terminal.bm_controls, 0x0000001Au);

    EXPECT_TRUE(info.processing_unit.present);
    EXPECT_EQ(info.processing_unit.unit_id, 2u);
    EXPECT_EQ(info.processing_unit.source_id, 1u);
    EXPECT_EQ(info.processing_unit.max_multiplier, 100u);
    EXPECT_EQ(info.processing_unit.bm_controls, 0x0503u);
    EXPECT_EQ(info.processing_unit.video_standards, 0x02u);

    EXPECT_TRUE(info.output_terminal.present);
    EXPECT_EQ(info.output_terminal.terminal_id, 3u);
    EXPECT_EQ(info.output_terminal.terminal_type, uvc::kTermUsbStreaming);
    EXPECT_EQ(info.output_terminal.source_id, 2u);

    // VS Input Header + Formats + Frames
    EXPECT_TRUE(info.vs_input_header.present);
    EXPECT_EQ(info.vs_input_header.num_formats, 2u);
    EXPECT_EQ(info.vs_input_header.endpoint_address, 0x81u);
    EXPECT_EQ(info.vs_input_header.terminal_link, 3u);
    EXPECT_EQ(info.vs_input_header.bm_formats, uvc::kFormatFlagUncompressed | uvc::kFormatFlagMjpeg);
    EXPECT_EQ(info.vs_input_header.bma_controls[0], 0x01u);
    EXPECT_EQ(info.vs_input_header.bma_controls[1], 0x03u);

    EXPECT_EQ(info.format_count, 2u);
    EXPECT_EQ(info.formats[0].kind, uvc::UvcFormatKind::Uncompressed);
    EXPECT_EQ(info.formats[0].bits_per_pixel, 16u);
    EXPECT_EQ(info.formats[0].guid_format[0], static_cast<u8>('Y'));
    EXPECT_EQ(info.formats[1].kind, uvc::UvcFormatKind::Mjpeg);
    EXPECT_EQ(info.formats[1].format_index, 2u);

    EXPECT_EQ(info.frame_count, 2u);
    EXPECT_EQ(info.frames[0].kind, uvc::UvcFormatKind::Uncompressed);
    EXPECT_EQ(info.frames[0].width, 640u);
    EXPECT_EQ(info.frames[0].height, 480u);
    EXPECT_EQ(info.frames[0].max_video_frame_size, 614400u);
    EXPECT_EQ(info.frames[0].default_frame_interval, 333333u);
    EXPECT_EQ(info.frames[0].interval_type, 0u);
    EXPECT_EQ(info.frames[0].min_interval, 166666u);
    EXPECT_EQ(info.frames[0].max_interval, 1000000u);

    EXPECT_EQ(info.frames[1].kind, uvc::UvcFormatKind::Mjpeg);
    EXPECT_EQ(info.frames[1].width, 1280u);
    EXPECT_EQ(info.frames[1].height, 720u);
    EXPECT_EQ(info.frames[1].max_video_frame_size, 1843200u);
    EXPECT_EQ(info.frames[1].default_frame_interval, 333333u);
    EXPECT_EQ(info.frames[1].discrete_interval_count, 2u);
    EXPECT_EQ(info.frames[1].discrete_intervals[0], 333333u);
    EXPECT_EQ(info.frames[1].discrete_intervals[1], 166666u);

    // UVC 1.5 with Bulk IN streaming endpoint and 2 VS interfaces in collection.
    {
        std::vector<u8> c15;
        c15.insert(c15.end(), {0x09, 0x02, 0x00, 0x00, 0x02, 0x01, 0x00, 0x80, 0xFA});
        c15.insert(c15.end(), {0x09, 0x04, 0x00, 0x00, 0x00, 0x0E, 0x01, 0x01, 0x00}); // UVC 1.5 proto=1
        c15.insert(c15.end(), {0x0E, 0x24, 0x01, 0x50, 0x01, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x02});
        c15.insert(c15.end(), {0x09, 0x04, 0x01, 0x00, 0x01, 0x0E, 0x02, 0x01, 0x00});
        c15.insert(c15.end(), {0x0E, 0x24, 0x01, 0x01, 0x19, 0x00, 0x82, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00});
        c15.insert(c15.end(), {0x0B, 0x24, 0x06, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00});
        c15.insert(c15.end(), {0x07, 0x05, 0x82, 0x02, 0x00, 0x02, 0x00}); // Bulk IN 0x82 MPS 512
        FinalizeUsbConfigTotalLength(c15);

        uvc::UvcDescriptorInfo info15{};
        EXPECT_TRUE(uvc::ParseConfigDescriptor(c15.data(), c15.size(), &info15));
        EXPECT_EQ(info15.vc_header.bcd_uvc, uvc::kBcdUvc15);
        EXPECT_EQ(info15.vc_protocol, uvc::kProtocolUvc15);
        EXPECT_EQ(info15.vc_header.in_collection, 2u);
        EXPECT_EQ(info15.vc_header.vs_interface_nrs[0], 1u);
        EXPECT_EQ(info15.vc_header.vs_interface_nrs[1], 2u);
        EXPECT_EQ(info15.vs_stream_ep, 0x82u);
        EXPECT_TRUE(info15.vs_stream_is_bulk);
    }

    // Strict length & bounds rejection suite.
    {
        uvc::UvcDescriptorInfo bad{};
        EXPECT_FALSE(uvc::ParseConfigDescriptor(nullptr, 16u, &bad));
        EXPECT_FALSE(uvc::ParseConfigDescriptor(cfg.data(), 8u, &bad));
        EXPECT_FALSE(uvc::ParseConfigDescriptor(cfg.data(), cfg.size() - 1u, &bad));

        // Truncated VC_HEADER (bInCollection=2 but bLength=12 -> needs 14).
        std::vector<u8> bad_vc = {
            0x09, 0x02, 0x1E, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, // Config (30 B)
            0x09, 0x04, 0x00, 0x00, 0x00, 0x0E, 0x01, 0x00, 0x00, // VC iface
            0x0C, 0x24, 0x01, 0x10, 0x01, 0x0C, 0x00, 0x00, 0x6C, 0xDC, 0x02, 0x02,
        };
        EXPECT_FALSE(uvc::ParseConfigDescriptor(bad_vc.data(), bad_vc.size(), &bad));

        // Truncated Camera Terminal (bControlSize=3 but bLength=16 -> needs 18).
        std::vector<u8> bad_cam;
        bad_cam.insert(bad_cam.end(), {0x09, 0x02, 0x00, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32});
        bad_cam.insert(bad_cam.end(), {0x09, 0x04, 0x00, 0x00, 0x00, 0x0E, 0x01, 0x00, 0x00});
        bad_cam.insert(bad_cam.end(), {0x0C, 0x24, 0x01, 0x10, 0x01, 0x1C, 0x00, 0x00, 0x6C, 0xDC, 0x02, 0x00});
        bad_cam.insert(bad_cam.end(), {0x10, 0x24, 0x02, 0x01, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x00, 0x03, 0x01});
        FinalizeUsbConfigTotalLength(bad_cam);
        EXPECT_FALSE(uvc::ParseConfigDescriptor(bad_cam.data(), bad_cam.size(), &bad));

        // Truncated VS_FRAME_MJPEG (bFrameIntervalType=2 needs 34 B, given 30 B).
        std::vector<u8> bad_frame;
        bad_frame.insert(bad_frame.end(), {0x09, 0x02, 0x00, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32});
        bad_frame.insert(bad_frame.end(), {0x09, 0x04, 0x00, 0x00, 0x00, 0x0E, 0x01, 0x00, 0x00});
        bad_frame.insert(bad_frame.end(),
                         {0x0D, 0x24, 0x01, 0x10, 0x01, 0x0D, 0x00, 0x00, 0x6C, 0xDC, 0x02, 0x01, 0x01});
        bad_frame.insert(bad_frame.end(), {0x09, 0x04, 0x01, 0x00, 0x00, 0x0E, 0x02, 0x00, 0x00});
        bad_frame.insert(bad_frame.end(),
                         {0x0E, 0x24, 0x01, 0x01, 0x37, 0x00, 0x81, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00});
        bad_frame.insert(bad_frame.end(), {0x0B, 0x24, 0x06, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00});
        bad_frame.insert(bad_frame.end(),
                         {0x1E, 0x24, 0x07, 0x01, 0x00, 0x80, 0x02, 0xE0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                          0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x15, 0x16, 0x05, 0x00, 0x02, 0x15, 0x16, 0x05, 0x00});
        FinalizeUsbConfigTotalLength(bad_frame);
        EXPECT_FALSE(uvc::ParseConfigDescriptor(bad_frame.data(), bad_frame.size(), &bad));

        // Descriptor with bLength=1 (< 2) rejected.
        std::vector<u8> bad_blen = {
            0x09, 0x02, 0x0B, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x01, 0x04,
        };
        EXPECT_FALSE(uvc::ParseConfigDescriptor(bad_blen.data(), bad_blen.size(), &bad));
    }
}

// ===========================================================================
// 2. UVC Probe/Commit 26/34/48-byte Codec + Payload Header Tests
// ===========================================================================
void TestUvcProbeCommitAndPayloadHeader()
{
    uvc::UvcProbeCommitControl in{};
    in.bm_hint = 0x0003u;
    in.format_index = 2u;
    in.frame_index = 1u;
    in.frame_interval = 333333u;
    in.key_frame_rate = 30u;
    in.p_frame_rate = 29u;
    in.comp_quality = 8500u;
    in.comp_window_size = 16u;
    in.delay = 12u;
    in.max_video_frame_size = 1843200u;
    in.max_payload_transfer_size = 3072u;
    in.clock_frequency = 48000000u;
    in.framing_info = 0x03u;
    in.preferred_version = 1u;
    in.min_version = 1u;
    in.max_version = 2u;
    in.usage = 0x01u;
    in.bit_depth_luma = 10u;
    in.bm_settings = 0x05u;
    in.max_ref_frames_plus1 = 4u;
    in.bm_rate_control_modes = 0x0002u;
    in.bm_layout_per_stream = 0x0102030405060708ULL;

    const usize sizes[3] = {uvc::kProbeCommitSizeUvc10, uvc::kProbeCommitSizeUvc11, uvc::kProbeCommitSizeUvc15};
    for (usize s : sizes)
    {
        u8 wire[48] = {};
        usize written = 0u;
        EXPECT_TRUE(uvc::EncodeProbeCommit(in, s, wire, sizeof(wire), &written));
        EXPECT_EQ(written, s);

        uvc::UvcProbeCommitControl out{};
        EXPECT_TRUE(uvc::DecodeProbeCommit(wire, written, &out));
        EXPECT_EQ(out.wire_size, static_cast<u8>(s));
        EXPECT_EQ(out.bm_hint, in.bm_hint);
        EXPECT_EQ(out.format_index, in.format_index);
        EXPECT_EQ(out.frame_index, in.frame_index);
        EXPECT_EQ(out.frame_interval, in.frame_interval);
        EXPECT_EQ(out.max_video_frame_size, in.max_video_frame_size);
        EXPECT_EQ(out.max_payload_transfer_size, in.max_payload_transfer_size);
        if (s >= uvc::kProbeCommitSizeUvc11)
        {
            EXPECT_EQ(out.clock_frequency, in.clock_frequency);
            EXPECT_EQ(out.framing_info, in.framing_info);
            EXPECT_EQ(out.max_version, in.max_version);
        }
        else
        {
            EXPECT_EQ(out.clock_frequency, 0u);
        }
        if (s >= uvc::kProbeCommitSizeUvc15)
        {
            EXPECT_EQ(out.bit_depth_luma, in.bit_depth_luma);
            EXPECT_EQ(out.bm_rate_control_modes, in.bm_rate_control_modes);
            EXPECT_EQ(out.bm_layout_per_stream, in.bm_layout_per_stream);
        }
        else
        {
            EXPECT_EQ(out.bm_layout_per_stream, 0ULL);
        }
    }

    // Invalid wire lengths rejected.
    u8 wire[64] = {};
    usize written = 0u;
    uvc::UvcProbeCommitControl out{};
    EXPECT_FALSE(uvc::EncodeProbeCommit(in, 25u, wire, sizeof(wire), &written));
    EXPECT_FALSE(uvc::EncodeProbeCommit(in, 36u, wire, sizeof(wire), &written));
    EXPECT_FALSE(uvc::EncodeProbeCommit(in, 48u, wire, 47u, &written));
    EXPECT_FALSE(uvc::DecodeProbeCommit(wire, 25u, &out));
    EXPECT_FALSE(uvc::DecodeProbeCommit(wire, 35u, &out));
    EXPECT_FALSE(uvc::DecodeProbeCommit(nullptr, 34u, &out));

    // Payload header parsing: FID, EOF, PTS, SCR, ERR, and malformed lengths.
    {
        const u8 pkt_pts_scr[20] = {
            0x0C,
            static_cast<u8>(uvc::kPayloadHdrFid | uvc::kPayloadHdrEof | uvc::kPayloadHdrPts | uvc::kPayloadHdrScr |
                            uvc::kPayloadHdrEoh),
            0x01,
            0x02,
            0x03,
            0x04, // PTS = 0x04030201
            0x10,
            0x20,
            0x30,
            0x40,
            0xFF,
            0xF7, // STC = 0x40302010, SOF = 0xF7FF & 0x07FF = 0x07FF
            0xDE,
            0xAD,
            0xBE,
            0xEF,
            0x11,
            0x22,
            0x33,
            0x44,
        };
        uvc::UvcPayloadHeader hdr{};
        EXPECT_TRUE(uvc::ParsePayloadHeader(pkt_pts_scr, sizeof(pkt_pts_scr), &hdr));
        EXPECT_TRUE(hdr.fid);
        EXPECT_TRUE(hdr.eof);
        EXPECT_TRUE(hdr.has_pts);
        EXPECT_TRUE(hdr.has_scr);
        EXPECT_FALSE(hdr.error);
        EXPECT_TRUE(hdr.end_of_header);
        EXPECT_EQ(hdr.pts, 0x04030201u);
        EXPECT_EQ(hdr.scr_stc, 0x40302010u);
        EXPECT_EQ(hdr.scr_sof, 0x07FFu);
        EXPECT_EQ(hdr.payload_offset, 12u);
        EXPECT_EQ(hdr.payload_length, 8u);

        // Error bit packet.
        const u8 pkt_err[4] = {0x02, static_cast<u8>(uvc::kPayloadHdrErr | uvc::kPayloadHdrEoh), 0xAA, 0xBB};
        EXPECT_TRUE(uvc::ParsePayloadHeader(pkt_err, sizeof(pkt_err), &hdr));
        EXPECT_TRUE(hdr.error);
        EXPECT_EQ(hdr.payload_length, 2u);

        // Malformed payload headers rejected.
        const u8 pkt_short_pts[6] = {0x04, uvc::kPayloadHdrPts, 0x00, 0x00, 0x00, 0x00};
        const u8 pkt_short_scr[8] = {0x06, uvc::kPayloadHdrScr, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        const u8 pkt_oob_hdr[4] = {0x08, 0x80, 0x00, 0x00};
        const u8 pkt_len1[4] = {0x01, 0x80, 0x00, 0x00};
        EXPECT_FALSE(uvc::ParsePayloadHeader(pkt_short_pts, sizeof(pkt_short_pts), &hdr));
        EXPECT_FALSE(uvc::ParsePayloadHeader(pkt_short_scr, sizeof(pkt_short_scr), &hdr));
        EXPECT_FALSE(uvc::ParsePayloadHeader(pkt_oob_hdr, sizeof(pkt_oob_hdr), &hdr));
        EXPECT_FALSE(uvc::ParsePayloadHeader(pkt_len1, sizeof(pkt_len1), &hdr));
        EXPECT_FALSE(uvc::ParsePayloadHeader(pkt_err, 1u, &hdr));

        // FrameTracker: frame 0 completes via EOF, frame 1 drops on ERR, frame 2 completes via FID toggle.
        uvc::UvcFrameTracker tr{};
        uvc::FrameTrackerReset(&tr);
        const u8 f0_p0[10] = {0x02, 0x80, 1, 2, 3, 4, 5, 6, 7, 8}; // FID=0, 8 B
        const u8 f0_p1[6] = {0x02, 0x82, 9, 10, 11, 12};           // FID=0, EOF, 4 B -> 12 B
        const u8 f1_err[4] = {0x02, 0xC3, 0xAA, 0xBB};             // FID=1, EOF, ERR
        const u8 f2_p0[8] = {0x02, 0x80, 1, 2, 3, 4, 5, 6};        // FID=0, 6 B
        const u8 f3_p0[4] = {0x02, 0x81, 7, 8};                    // FID=1 (completes f2!)

        EXPECT_TRUE(uvc::ParsePayloadHeader(f0_p0, sizeof(f0_p0), &hdr));
        EXPECT_TRUE(uvc::FrameTrackerIngest(&tr, hdr));
        EXPECT_TRUE(uvc::ParsePayloadHeader(f0_p1, sizeof(f0_p1), &hdr));
        EXPECT_TRUE(uvc::FrameTrackerIngest(&tr, hdr));
        EXPECT_EQ(tr.frames_completed, 1u);
        EXPECT_EQ(tr.last_completed_bytes, 12u);

        EXPECT_TRUE(uvc::ParsePayloadHeader(f1_err, sizeof(f1_err), &hdr));
        EXPECT_FALSE(uvc::FrameTrackerIngest(&tr, hdr));
        EXPECT_EQ(tr.frames_dropped_error, 1u);
        EXPECT_EQ(tr.frames_completed, 1u);

        EXPECT_TRUE(uvc::ParsePayloadHeader(f2_p0, sizeof(f2_p0), &hdr));
        EXPECT_TRUE(uvc::FrameTrackerIngest(&tr, hdr));
        EXPECT_TRUE(uvc::ParsePayloadHeader(f3_p0, sizeof(f3_p0), &hdr));
        EXPECT_TRUE(uvc::FrameTrackerIngest(&tr, hdr));
        EXPECT_EQ(tr.frames_completed, 2u);
        EXPECT_EQ(tr.last_completed_bytes, 6u);
        EXPECT_EQ(tr.fid_toggles, 3u);
    }
}

// ===========================================================================
// 3. USB Printer Class (0x07): Config + IEEE 1284 + Port Status + Queue
// ===========================================================================
void TestUsbPrinterClass()
{
    // Config descriptor with alt 0 (unidirectional) and alt 1 (bidirectional): parser prefers bidirectional.
    std::vector<u8> pcfg;
    pcfg.insert(pcfg.end(), {0x09, 0x02, 0x00, 0x00, 0x01, 0x01, 0x00, 0xC0, 0x01});
    pcfg.insert(pcfg.end(), {0x09, 0x04, 0x00, 0x00, 0x01, 0x07, 0x01, 0x01, 0x00}); // Uni
    pcfg.insert(pcfg.end(), {0x07, 0x05, 0x01, 0x02, 0x40, 0x00, 0x00});             // Bulk OUT 0x01
    pcfg.insert(pcfg.end(), {0x09, 0x04, 0x00, 0x01, 0x02, 0x07, 0x01, 0x02, 0x00}); // Bidi
    pcfg.insert(pcfg.end(), {0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00});             // Bulk OUT 0x02 MPS 512
    pcfg.insert(pcfg.end(), {0x07, 0x05, 0x82, 0x02, 0x00, 0x02, 0x00});             // Bulk IN  0x82 MPS 512
    FinalizeUsbConfigTotalLength(pcfg);

    printer::UsbPrinterDescriptorInfo pinfo{};
    EXPECT_TRUE(printer::ParseConfigDescriptor(pcfg.data(), pcfg.size(), &pinfo));
    EXPECT_TRUE(pinfo.valid);
    EXPECT_TRUE(pinfo.IsBidirectional());
    EXPECT_EQ(pinfo.alt_setting, 1u);
    EXPECT_EQ(pinfo.protocol, printer::kProtoBidirectional);
    EXPECT_EQ(pinfo.ep_bulk_out, 0x02u);
    EXPECT_EQ(pinfo.ep_bulk_out_mps, 512u);
    EXPECT_EQ(pinfo.ep_bulk_in, 0x82u);

    // IEEE 1284 Device ID parser (standard + long aliases + whitespace + truncation + malformed).
    {
        const std::string body =
            "MANUFACTURER:Brother ; MODEL:HL-L2350DW;COMMAND SET:PJL,HBP,URF;CLS:PRINTER;DES:Monochrome Laser";
        std::vector<u8> wire(2u + body.size());
        const u16 len16 = static_cast<u16>(wire.size());
        wire[0] = static_cast<u8>((len16 >> 8u) & 0xFFu);
        wire[1] = static_cast<u8>(len16 & 0xFFu);
        std::memcpy(wire.data() + 2u, body.data(), body.size());

        printer::Ieee1284DeviceId id{};
        EXPECT_TRUE(printer::ParseIeee1284DeviceId(wire.data(), wire.size(), &id));
        EXPECT_TRUE(id.valid);
        EXPECT_FALSE(id.truncated_field);
        EXPECT_EQ(id.declared_length, len16);
        EXPECT_EQ(id.pair_count, 5u);
        EXPECT_STREQ(id.mfg, "Brother");
        EXPECT_STREQ(id.mdl, "HL-L2350DW");
        EXPECT_STREQ(id.cmd, "PJL,HBP,URF");
        EXPECT_STREQ(id.cls, "PRINTER");
        EXPECT_STREQ(id.des, "Monochrome Laser");

        // Oversized field value safely truncated & NUL-terminated.
        std::string long_body = "MFG:Acme;MDL:";
        long_body.append(100u, 'X');
        long_body += ";";
        std::vector<u8> long_wire(2u + long_body.size());
        const u16 long_len = static_cast<u16>(long_wire.size());
        long_wire[0] = static_cast<u8>((long_len >> 8u) & 0xFFu);
        long_wire[1] = static_cast<u8>(long_len & 0xFFu);
        std::memcpy(long_wire.data() + 2u, long_body.data(), long_body.size());
        EXPECT_TRUE(printer::ParseIeee1284DeviceId(long_wire.data(), long_wire.size(), &id));
        EXPECT_TRUE(id.truncated_field);
        EXPECT_EQ(std::strlen(id.mdl), printer::kDeviceIdFieldMax - 1u);

        // Malformed lengths rejected cleanly.
        const u8 empty_len[2] = {0x00, 0x02};
        const u8 zero_len[4] = {0x00, 0x00, 'A', 'B'};
        const u8 oversized_len[8] = {0x00, 0x20, 'M', 'F', 'G', ':', 'X', ';'};
        const u8 no_pairs[8] = {0x00, 0x08, 'N', 'O', 'C', 'O', 'L', 'N'};
        EXPECT_FALSE(printer::ParseIeee1284DeviceId(nullptr, 10u, &id));
        EXPECT_FALSE(printer::ParseIeee1284DeviceId(empty_len, 1u, &id));
        EXPECT_FALSE(printer::ParseIeee1284DeviceId(empty_len, sizeof(empty_len), &id));
        EXPECT_FALSE(printer::ParseIeee1284DeviceId(zero_len, sizeof(zero_len), &id));
        EXPECT_FALSE(printer::ParseIeee1284DeviceId(oversized_len, sizeof(oversized_len), &id));
        EXPECT_FALSE(printer::ParseIeee1284DeviceId(no_pairs, sizeof(no_pairs), &id));
    }

    // GET_PORT_STATUS decoder & encoder round-trip.
    {
        const printer::UsbPrinterPortStatus ok =
            printer::DecodePortStatus(static_cast<u8>(printer::kPortStatusSelected | printer::kPortStatusNotError));
        EXPECT_FALSE(ok.paper_empty);
        EXPECT_TRUE(ok.selected);
        EXPECT_TRUE(ok.not_error);
        EXPECT_TRUE(ok.IsReady());
        EXPECT_EQ(printer::EncodePortStatus(ok), 0x18u);

        const printer::UsbPrinterPortStatus pe = printer::DecodePortStatus(static_cast<u8>(
            printer::kPortStatusPaperEmpty | printer::kPortStatusSelected | printer::kPortStatusNotError));
        EXPECT_TRUE(pe.paper_empty);
        EXPECT_FALSE(pe.IsReady());
        EXPECT_EQ(printer::EncodePortStatus(pe), 0x38u);

        const printer::UsbPrinterPortStatus err = printer::DecodePortStatus(printer::kPortStatusSelected);
        EXPECT_FALSE(err.not_error);
        EXPECT_FALSE(err.IsReady());
    }

    // Bidirectional session: enqueue, backpressure, port status pause, backchannel, cancel, soft reset.
    {
        printer::UsbPrinterSession sess{};
        EXPECT_TRUE(printer::SessionAttach(&sess, 3u, pinfo));

        u8 job1[150];
        for (usize i = 0u; i < sizeof(job1); ++i)
        {
            job1[i] = static_cast<u8>(i & 0xFFu);
        }
        u32 chunks = 0u;
        EXPECT_TRUE(printer::SessionEnqueueJobData(&sess, 101u, job1, sizeof(job1), true, &chunks));
        EXPECT_EQ(chunks, 3u); // 64 + 64 + 22
        EXPECT_EQ(sess.queue_count, 3u);

        const u8 job2[32] = {'H', 'E', 'L', 'L', 'O'};
        EXPECT_TRUE(printer::SessionEnqueueJobData(&sess, 202u, job2, sizeof(job2), true, &chunks));
        EXPECT_EQ(chunks, 1u);
        EXPECT_EQ(sess.queue_count, 4u);

        // Overflow atomic rejection (needs 5 chunks, only 4 free slots).
        u8 too_big[300] = {};
        EXPECT_FALSE(printer::SessionEnqueueJobData(&sess, 303u, too_big, sizeof(too_big), true, &chunks));
        EXPECT_EQ(sess.queue_count, 4u);

        // Backchannel ingestion on bidirectional device.
        const char* status_msg = "@PJL INFO STATUS\r\nCODE=10001\r\n";
        EXPECT_TRUE(
            printer::SessionIngestBackchannel(&sess, reinterpret_cast<const u8*>(status_msg), std::strlen(status_msg)));
        EXPECT_EQ(sess.backchannel_messages, 1u);
        EXPECT_EQ(sess.backchannel_bytes_rx, static_cast<u32>(std::strlen(status_msg)));

        // Cancel job 101 preserves job 202 intact.
        EXPECT_EQ(printer::SessionCancelJob(&sess, 101u), 3u);
        EXPECT_EQ(sess.queue_count, 1u);
        EXPECT_EQ(sess.jobs_cancelled, 1u);

        // Paper empty blocks dequeue.
        EXPECT_TRUE(printer::SessionUpdatePortStatus(
            &sess, static_cast<u8>(printer::kPortStatusPaperEmpty | printer::kPortStatusSelected)));
        EXPECT_EQ(sess.paper_empty_events, 1u);
        EXPECT_EQ(sess.error_events, 1u);
        printer::UsbPrintChunk ch{};
        EXPECT_EQ(printer::SessionDequeueChunk(&sess, &ch), printer::PrintDequeueResult::PrinterNotReady);

        // Restore ready status and dequeue job 202.
        EXPECT_TRUE(printer::SessionUpdatePortStatus(
            &sess, static_cast<u8>(printer::kPortStatusSelected | printer::kPortStatusNotError)));
        EXPECT_EQ(printer::SessionDequeueChunk(&sess, &ch), printer::PrintDequeueResult::Ok);
        EXPECT_EQ(ch.job_id, 202u);
        EXPECT_EQ(ch.length, 32u);
        EXPECT_TRUE(ch.final_chunk);
        EXPECT_EQ(ch.data[0], static_cast<u8>('H'));
        EXPECT_EQ(printer::SessionDequeueChunk(&sess, &ch), printer::PrintDequeueResult::Empty);

        // Soft reset clears queued chunks & error status.
        EXPECT_TRUE(printer::SessionEnqueueJobData(&sess, 404u, job2, sizeof(job2), true, &chunks));
        printer::SessionUpdatePortStatus(&sess, 0x00u);
        printer::SessionSoftReset(&sess);
        EXPECT_EQ(sess.queue_count, 0u);
        EXPECT_TRUE(sess.port_status.IsReady());
    }
}

// ===========================================================================
// 4. RFC 8010 / RFC 8011 IPP v1.1 / v2.0 Codec & Framing Tests
// ===========================================================================
void TestIppCodec()
{
    // Print-Job (IPP/2.0) with document payload.
    {
        ipp::IppMessage req{};
        EXPECT_TRUE(ipp::BuildPrintJob(&req, ipp::kVersionMajor2, ipp::kVersionMinor0, 1001u,
                                       "ipp://192.168.1.50:631/ipp/print", "report.pdf", "application/pdf", 3));
        EXPECT_TRUE(ipp::AddStringAttr(&req, ipp::kTagJobAttributes, ipp::kTagKeyword, "sides", "two-sided-long-edge"));

        const char* doc = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n";
        const usize doc_len = std::strlen(doc);
        u8 wire[512] = {};
        usize written = 0u;
        EXPECT_TRUE(ipp::Encode(req, reinterpret_cast<const u8*>(doc), doc_len, wire, sizeof(wire), &written));
        EXPECT_TRUE(written > doc_len + ipp::kHeaderSize);

        ipp::IppMessage dec{};
        EXPECT_TRUE(ipp::Decode(wire, written, &dec));
        EXPECT_EQ(dec.version_major, 2u);
        EXPECT_EQ(dec.version_minor, 0u);
        EXPECT_EQ(dec.code, ipp::kOpPrintJob);
        EXPECT_EQ(dec.request_id, 1001u);
        EXPECT_EQ(dec.document_length, doc_len);
        EXPECT_EQ(std::memcmp(wire + dec.document_offset, doc, doc_len), 0);

        char str_buf[80] = {};
        const ipp::IppAttribute* uri = ipp::FindAttr(dec, ipp::kTagOperationAttributes, "printer-uri");
        EXPECT_TRUE(uri != nullptr);
        if (uri != nullptr)
        {
            EXPECT_EQ(uri->value_tag, ipp::kTagUri);
            EXPECT_TRUE(ipp::AttrAsString(*uri, str_buf, sizeof(str_buf)));
            EXPECT_STREQ(str_buf, "ipp://192.168.1.50:631/ipp/print");
        }

        const ipp::IppAttribute* copies = ipp::FindAttr(dec, ipp::kTagJobAttributes, "copies");
        EXPECT_TRUE(copies != nullptr);
        if (copies != nullptr)
        {
            i32 copies_val = 0;
            EXPECT_TRUE(ipp::AttrAsInt(*copies, &copies_val));
            EXPECT_EQ(copies_val, 3);
        }

        const ipp::IppAttribute* sides = ipp::FindAttr(dec, ipp::kTagJobAttributes, "sides");
        EXPECT_TRUE(sides != nullptr);
        if (sides != nullptr)
        {
            EXPECT_TRUE(ipp::AttrAsString(*sides, str_buf, sizeof(str_buf)));
            EXPECT_STREQ(str_buf, "two-sided-long-edge");
        }
    }

    // Get-Printer-Attributes (IPP/1.1) with multi-valued attribute + Response with printer-attributes-tag.
    {
        ipp::IppMessage req{};
        EXPECT_TRUE(ipp::BuildGetPrinterAttributes(&req, ipp::kVersionMajor1, ipp::kVersionMinor1, 77u,
                                                   "ipp://localhost:631/printers/laser"));
        EXPECT_TRUE(ipp::AddStringAttr(&req, ipp::kTagOperationAttributes, ipp::kTagKeyword, "requested-attributes",
                                       "printer-state"));
        EXPECT_TRUE(ipp::AddStringAttr(&req, ipp::kTagOperationAttributes, ipp::kTagKeyword, nullptr,
                                       "printer-is-accepting-jobs", true));

        u8 wire[512] = {};
        usize written = 0u;
        EXPECT_TRUE(ipp::Encode(req, nullptr, 0u, wire, sizeof(wire), &written));

        ipp::IppMessage dec{};
        EXPECT_TRUE(ipp::Decode(wire, written, &dec));
        EXPECT_EQ(dec.version_major, 1u);
        EXPECT_EQ(dec.version_minor, 1u);
        EXPECT_EQ(dec.code, ipp::kOpGetPrinterAttributes);
        EXPECT_EQ(dec.request_id, 77u);
        EXPECT_EQ(dec.attr_count, 5u);
        EXPECT_TRUE(dec.attrs[4].is_additional_value);
        EXPECT_STREQ(dec.attrs[4].name, "requested-attributes");

        // Build and round-trip a printer-attributes response with enum, boolean, and textWithoutLanguage.
        ipp::IppMessage resp{};
        ipp::MessageInit(&resp, ipp::kVersionMajor1, ipp::kVersionMinor1, ipp::kStatusSuccessfulOk, 77u);
        EXPECT_TRUE(
            ipp::AddStringAttr(&resp, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8"));
        EXPECT_TRUE(ipp::AddStringAttr(&resp, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage,
                                       "attributes-natural-language", "en"));
        EXPECT_TRUE(ipp::AddIntAttr(&resp, ipp::kTagPrinterAttributes, ipp::kTagEnum, "printer-state", 3)); // idle
        EXPECT_TRUE(ipp::AddBoolAttr(&resp, ipp::kTagPrinterAttributes, "printer-is-accepting-jobs", true));
        EXPECT_TRUE(ipp::AddStringAttr(&resp, ipp::kTagPrinterAttributes, ipp::kTagTextWithoutLanguage,
                                       "printer-state-message", "Ready to print"));

        EXPECT_TRUE(ipp::Encode(resp, nullptr, 0u, wire, sizeof(wire), &written));
        EXPECT_TRUE(ipp::Decode(wire, written, &dec));
        EXPECT_EQ(dec.code, ipp::kStatusSuccessfulOk);

        const ipp::IppAttribute* state = ipp::FindAttr(dec, ipp::kTagPrinterAttributes, "printer-state");
        EXPECT_TRUE(state != nullptr);
        if (state != nullptr)
        {
            i32 state_val = 0;
            EXPECT_TRUE(ipp::AttrAsInt(*state, &state_val));
            EXPECT_EQ(state_val, 3);
        }

        const ipp::IppAttribute* acc = ipp::FindAttr(dec, ipp::kTagPrinterAttributes, "printer-is-accepting-jobs");
        EXPECT_TRUE(acc != nullptr);
        if (acc != nullptr)
        {
            bool acc_val = false;
            EXPECT_TRUE(ipp::AttrAsBool(*acc, &acc_val));
            EXPECT_TRUE(acc_val);
        }

        char msg_buf[64] = {};
        const ipp::IppAttribute* msg_attr = ipp::FindAttr(dec, ipp::kTagPrinterAttributes, "printer-state-message");
        EXPECT_TRUE(msg_attr != nullptr);
        if (msg_attr != nullptr)
        {
            EXPECT_TRUE(ipp::AttrAsString(*msg_attr, msg_buf, sizeof(msg_buf)));
            EXPECT_STREQ(msg_buf, "Ready to print");
        }
    }

    // Get-Job-Attributes & Cancel-Job round-trips.
    {
        ipp::IppMessage req{};
        ipp::IppMessage dec{};
        u8 wire[256] = {};
        usize written = 0u;
        EXPECT_TRUE(ipp::BuildGetJobAttributes(&req, 1u, 1u, 88u, "ipp://p/ipp", 55));
        EXPECT_TRUE(ipp::Encode(req, nullptr, 0u, wire, sizeof(wire), &written));
        EXPECT_TRUE(ipp::Decode(wire, written, &dec));
        EXPECT_EQ(dec.code, ipp::kOpGetJobAttributes);

        EXPECT_TRUE(ipp::BuildCancelJob(&req, 2u, 0u, 89u, "ipp://p/ipp", 55));
        EXPECT_TRUE(ipp::Encode(req, nullptr, 0u, wire, sizeof(wire), &written));
        EXPECT_TRUE(ipp::Decode(wire, written, &dec));
        EXPECT_EQ(dec.code, ipp::kOpCancelJob);
    }

    // Malformed IPP rejection tests.
    {
        ipp::IppMessage bad{};
        // Too short (< 9 B).
        const u8 short_msg[8] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01};
        EXPECT_FALSE(ipp::Decode(short_msg, sizeof(short_msg), &bad));

        // Zero request_id rejected.
        const u8 zero_req[9] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x03};
        EXPECT_FALSE(ipp::Decode(zero_req, sizeof(zero_req), &bad));

        // Negative signed request_id rejected.
        const u8 neg_req[9] = {0x01, 0x01, 0x00, 0x0B, 0x80, 0x00, 0x00, 0x01, 0x03};
        EXPECT_FALSE(ipp::Decode(neg_req, sizeof(neg_req), &bad));

        // Unsupported version 3.0 rejected.
        const u8 bad_ver[9] = {0x03, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x03};
        EXPECT_FALSE(ipp::Decode(bad_ver, sizeof(bad_ver), &bad));

        // Missing end-of-attributes tag rejected.
        const u8 no_end[9] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01};
        EXPECT_FALSE(ipp::Decode(no_end, sizeof(no_end), &bad));

        // Invalid delimiter tag 0x06 rejected.
        const u8 bad_delim[10] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x06, 0x03};
        EXPECT_FALSE(ipp::Decode(bad_delim, sizeof(bad_delim), &bad));

        // Attribute before any group tag rejected.
        const u8 no_group[] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01,
                               0x22, 0x00, 0x01, 'a',  0x00, 0x01, 0x01, 0x03};
        EXPECT_FALSE(ipp::Decode(no_group, sizeof(no_group), &bad));

        // Oversized name-length (0x00FF > kMaxNameLen) rejected.
        const u8 big_name[] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01, 0x44, 0x00, 0xFF, 0x03};
        EXPECT_FALSE(ipp::Decode(big_name, sizeof(big_name), &bad));

        // Truncated value-length (claims 10 bytes, only 2 remain) rejected.
        const u8 trunc_val[] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01,
                                0x44, 0x00, 0x01, 'k',  0x00, 0x0A, 'x',  0x03};
        EXPECT_FALSE(ipp::Decode(trunc_val, sizeof(trunc_val), &bad));

        // Integer with wrong length (2 instead of 4) rejected.
        const u8 bad_int[] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01,
                              0x21, 0x00, 0x01, 'i',  0x00, 0x02, 0x00, 0x01, 0x03};
        EXPECT_FALSE(ipp::Decode(bad_int, sizeof(bad_int), &bad));

        // Boolean with invalid byte value 0x02 rejected.
        const u8 bad_bool[] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01,
                               0x22, 0x00, 0x01, 'b',  0x00, 0x01, 0x02, 0x03};
        EXPECT_FALSE(ipp::Decode(bad_bool, sizeof(bad_bool), &bad));

        // Additional value (name-length=0) as first attribute in group rejected.
        const u8 orphan_add[] = {0x01, 0x01, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01,
                                 0x01, 0x44, 0x00, 0x00, 0x00, 0x01, 'v',  0x03};
        EXPECT_FALSE(ipp::Decode(orphan_add, sizeof(orphan_add), &bad));
    }
}

// ===========================================================================
// 5. Boot Self-Test `UvcPrinterIppSelfTest()` Verification
// ===========================================================================
void TestUvcPrinterIppSelfTest()
{
    g_crypto_serial.clear();
    ipp::UvcPrinterIppSelfTest();
    EXPECT_TRUE(g_crypto_serial.find("[uvc-printer-ipp-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestUvcDescriptorParsing();
    TestUvcProbeCommitAndPayloadHeader();
    TestUsbPrinterClass();
    TestIppCodec();
    TestUvcPrinterIppSelfTest();
    return duetos_host_test::finish_main("test_uvc_printer_ipp_wave20");
}
