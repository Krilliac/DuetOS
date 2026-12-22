/*
 * DuetOS — I2C-HID v1.0 Precision Touchpad Bridge implementation.
 *
 * Pure freestanding C++23 with integer arithmetic only (no STL, no heap,
 * no float/double, zero direct hardware I2C/MMIO writes).
 */

#include "drivers/input/touchpad_ptp.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::drivers::input::touchpad
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define TOUCHPAD_PTP_NOINLINE __declspec(noinline)
#else
#define TOUCHPAD_PTP_NOINLINE __attribute__((noinline))
#endif

u16 ReadU16LE(const u8* p) noexcept
{
    return static_cast<u16>(static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u));
}

u32 ReadU32LE(const u8* p) noexcept
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

void WriteU16LE(u8* p, u16 v) noexcept
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteU32LE(u8* p, u32 v) noexcept
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void EmitSelftestPass(const char* detail)
{
    arch::SerialWrite("[touchpad-ptp-selftest] PASS (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
}

void EmitSelftestFail(const char* detail)
{
    arch::SerialWrite("[touchpad-ptp-selftest] FAIL (");
    arch::SerialWrite(detail);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2302u);
}

TOUCHPAD_PTP_NOINLINE bool SelfTestI2cHidDescriptorAndInput() noexcept
{
    I2cHidDescriptor src{};
    src.hid_desc_length = static_cast<u16>(kI2cHidDescBytes);
    src.bcd_version = kI2cHidBcdVersion10;
    src.report_desc_length = 256u;
    src.report_desc_register = 0x0002u;
    src.input_register = 0x0003u;
    src.max_input_length = 64u;
    src.output_register = 0x0004u;
    src.max_output_length = 16u;
    src.command_register = 0x0005u;
    src.data_register = 0x0006u;
    src.vendor_id = 0x04F3u; // ELAN
    src.product_id = 0x3140u;
    src.version_id = 0x0001u;
    src.reserved = 0u;

    u8 raw_desc[kI2cHidDescBytes]{};
    if (!EncodeI2cHidDescriptor(src, raw_desc, sizeof(raw_desc)))
    {
        return false;
    }

    I2cHidDescriptor parsed{};
    if (ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed) != I2cHidStatus::Ok)
    {
        return false;
    }
    if (parsed.vendor_id != 0x04F3u || parsed.max_input_length != 64u || parsed.input_register != 0x0003u)
    {
        return false;
    }

    // Reject truncated, wrong version, and non-zero reserved bytes.
    if (ParseI2cHidDescriptor(raw_desc, kI2cHidDescBytes - 1u, &parsed) != I2cHidStatus::Truncated)
    {
        return false;
    }
    raw_desc[3] = 0x02u; // bcdVersion = 0x0200
    if (ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed) != I2cHidStatus::UnsupportedVersion)
    {
        return false;
    }
    raw_desc[3] = 0x01u;
    raw_desc[29] = 0x01u; // non-zero reserved
    if (ParseI2cHidDescriptor(raw_desc, sizeof(raw_desc), &parsed) != I2cHidStatus::NonZeroReserved)
    {
        return false;
    }

    // Reset sentinel (0x0000) and malformed length (0x0001) handling.
    const u8 reset_pkt[2] = {0x00u, 0x00u};
    I2cHidInputSlice slice{};
    if (ExtractI2cHidInputReport(src, reset_pkt, sizeof(reset_pkt), &slice) != I2cHidStatus::ResetSentinel)
    {
        return false;
    }
    const u8 bad_len_pkt[2] = {0x01u, 0x00u};
    if (ExtractI2cHidInputReport(src, bad_len_pkt, sizeof(bad_len_pkt), &slice) != I2cHidStatus::MalformedInputLength)
    {
        return false;
    }

    // Command framing: RESET, SET_POWER(ON), GET_REPORT with extended Report ID (0x12).
    u8 cmd[4]{};
    usize cmd_len = 0u;
    if (!EncodeI2cHidCommand(kI2cHidOpReset, 0u, 0u, cmd, sizeof(cmd), &cmd_len) || cmd_len != 2u || cmd[0] != 0x00u ||
        cmd[1] != kI2cHidOpReset)
    {
        return false;
    }
    if (!EncodeI2cHidCommand(kI2cHidOpGetReport, kI2cHidReportTypeFeature, 0x12u, cmd, sizeof(cmd), &cmd_len) ||
        cmd_len != 3u || cmd[0] != 0x3Fu || cmd[1] != kI2cHidOpGetReport || cmd[2] != 0x12u)
    {
        return false;
    }
    return true;
}

TOUCHPAD_PTP_NOINLINE bool SelfTestI2cHidPtpBridge() noexcept
{
    static I2cHidTouchpadBridge bridge;
    bridge.Reset();

    I2cHidDescriptor desc{};
    desc.hid_desc_length = static_cast<u16>(kI2cHidDescBytes);
    desc.bcd_version = kI2cHidBcdVersion10;
    desc.report_desc_length = 128u;
    desc.report_desc_register = 0x0002u;
    desc.input_register = 0x0003u;
    desc.max_input_length = static_cast<u16>(kI2cHidInputLenPrefixBytes + kPtpReportBytes);
    desc.command_register = 0x0005u;
    desc.data_register = 0x0006u;
    desc.vendor_id = 0x06CBu; // Synaptics
    desc.product_id = 0xCE17u;

    u8 desc_wire[kI2cHidDescBytes]{};
    if (!EncodeI2cHidDescriptor(desc, desc_wire, sizeof(desc_wire)))
    {
        return false;
    }

    const TouchpadConfig cfg{};
    if (bridge.InitFixedPtp(desc_wire, sizeof(desc_wire), cfg) != I2cHidStatus::Ok)
    {
        return false;
    }

    // Feed two 1-finger frames wrapped in I2C-HID length-prefixed packets -> PointerMove.
    TouchpadFrame f1{};
    f1.contact_count = 1u;
    f1.scan_time = 100u;
    f1.contacts[0].contact_id = 1u;
    f1.contacts[0].tip_switch = true;
    f1.contacts[0].confidence = true;
    f1.contacts[0].x = 1500;
    f1.contacts[0].y = 1000;
    f1.contacts[0].width = 80;
    f1.contacts[0].height = 80;

    u8 ptp_wire[kPtpReportBytes]{};
    u8 i2c_pkt[kI2cHidInputLenPrefixBytes + kPtpReportBytes]{};
    usize pkt_len = 0u;
    if (!EncodePtpReport(f1, ptp_wire, kPtpReportBytes) ||
        !EncodeI2cHidInputPacket(ptp_wire, kPtpReportBytes, i2c_pkt, sizeof(i2c_pkt), &pkt_len))
    {
        return false;
    }

    TouchpadEvent ev{};
    CompositorGestureAction action{};
    if (bridge.IngestInputPacket(i2c_pkt, pkt_len, &ev, &action) != I2cHidStatus::Ok ||
        ev.kind != TouchpadEventKind::None)
    {
        return false;
    }

    f1.scan_time = 200u;
    f1.contacts[0].x = 1540;
    f1.contacts[0].y = 1020;
    if (!EncodePtpReport(f1, ptp_wire, kPtpReportBytes) ||
        !EncodeI2cHidInputPacket(ptp_wire, kPtpReportBytes, i2c_pkt, sizeof(i2c_pkt), &pkt_len))
    {
        return false;
    }

    if (bridge.IngestInputPacket(i2c_pkt, pkt_len, &ev, &action) != I2cHidStatus::Ok ||
        ev.kind != TouchpadEventKind::PointerMove || ev.dx <= 0 || ev.dy <= 0 ||
        action.kind != CompositorActionKind::CursorMove)
    {
        return false;
    }

    // Reset sentinel cleanly resets active session without failing.
    const u8 reset_pkt[2] = {0x00u, 0x00u};
    if (bridge.IngestInputPacket(reset_pkt, sizeof(reset_pkt), &ev, &action) != I2cHidStatus::ResetSentinel ||
        bridge.Stats().reset_sentinels != 1u || bridge.Stats().frames_decoded != 2u)
    {
        return false;
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Pure I2C-HID v1.0 Descriptor, Input Packet, and Command Framing Helpers
// ---------------------------------------------------------------------------

I2cHidStatus ParseI2cHidDescriptor(const u8* raw, usize len, I2cHidDescriptor* out) noexcept
{
    if (raw == nullptr || out == nullptr)
    {
        return I2cHidStatus::InvalidArg;
    }
    *out = I2cHidDescriptor{};

    if (len < kI2cHidDescBytes)
    {
        return I2cHidStatus::Truncated;
    }

    I2cHidDescriptor parsed{};
    parsed.hid_desc_length = ReadU16LE(raw + 0u);
    parsed.bcd_version = ReadU16LE(raw + 2u);
    parsed.report_desc_length = ReadU16LE(raw + 4u);
    parsed.report_desc_register = ReadU16LE(raw + 6u);
    parsed.input_register = ReadU16LE(raw + 8u);
    parsed.max_input_length = ReadU16LE(raw + 10u);
    parsed.output_register = ReadU16LE(raw + 12u);
    parsed.max_output_length = ReadU16LE(raw + 14u);
    parsed.command_register = ReadU16LE(raw + 16u);
    parsed.data_register = ReadU16LE(raw + 18u);
    parsed.vendor_id = ReadU16LE(raw + 20u);
    parsed.product_id = ReadU16LE(raw + 22u);
    parsed.version_id = ReadU16LE(raw + 24u);
    parsed.reserved = ReadU32LE(raw + 26u);

    if (parsed.hid_desc_length != static_cast<u16>(kI2cHidDescBytes))
    {
        return I2cHidStatus::InvalidDescLength;
    }
    if (parsed.bcd_version != kI2cHidBcdVersion10)
    {
        return I2cHidStatus::UnsupportedVersion;
    }
    if (parsed.report_desc_length == 0u)
    {
        return I2cHidStatus::InvalidReportDescLength;
    }
    if (parsed.max_input_length < static_cast<u16>(kI2cHidInputLenPrefixBytes))
    {
        return I2cHidStatus::InvalidMaxInputLength;
    }
    if (parsed.reserved != 0u)
    {
        return I2cHidStatus::NonZeroReserved;
    }

    *out = parsed;
    return I2cHidStatus::Ok;
}

bool EncodeI2cHidDescriptor(const I2cHidDescriptor& desc, u8* out, usize out_cap) noexcept
{
    if (out == nullptr || out_cap < kI2cHidDescBytes)
    {
        return false;
    }
    WriteU16LE(out + 0u, desc.hid_desc_length);
    WriteU16LE(out + 2u, desc.bcd_version);
    WriteU16LE(out + 4u, desc.report_desc_length);
    WriteU16LE(out + 6u, desc.report_desc_register);
    WriteU16LE(out + 8u, desc.input_register);
    WriteU16LE(out + 10u, desc.max_input_length);
    WriteU16LE(out + 12u, desc.output_register);
    WriteU16LE(out + 14u, desc.max_output_length);
    WriteU16LE(out + 16u, desc.command_register);
    WriteU16LE(out + 18u, desc.data_register);
    WriteU16LE(out + 20u, desc.vendor_id);
    WriteU16LE(out + 22u, desc.product_id);
    WriteU16LE(out + 24u, desc.version_id);
    WriteU32LE(out + 26u, desc.reserved);
    return true;
}

I2cHidStatus ExtractI2cHidInputReport(const I2cHidDescriptor& desc, const u8* raw_packet, usize raw_len,
                                      I2cHidInputSlice* out_slice) noexcept
{
    if (raw_packet == nullptr || out_slice == nullptr)
    {
        return I2cHidStatus::InvalidArg;
    }
    *out_slice = I2cHidInputSlice{};

    if (desc.max_input_length < static_cast<u16>(kI2cHidInputLenPrefixBytes))
    {
        return I2cHidStatus::InvalidMaxInputLength;
    }
    if (raw_len < kI2cHidInputLenPrefixBytes)
    {
        return I2cHidStatus::Truncated;
    }

    const u16 wire_len = ReadU16LE(raw_packet);
    out_slice->wire_length = wire_len;

    if (wire_len == kI2cHidResetSentinel)
    {
        return I2cHidStatus::ResetSentinel;
    }
    if (wire_len == 1u || wire_len > desc.max_input_length || static_cast<usize>(wire_len) > raw_len)
    {
        return I2cHidStatus::MalformedInputLength;
    }
    if (wire_len == static_cast<u16>(kI2cHidInputLenPrefixBytes))
    {
        return I2cHidStatus::EmptyReport;
    }

    out_slice->payload = raw_packet + kI2cHidInputLenPrefixBytes;
    out_slice->payload_len = static_cast<usize>(wire_len) - kI2cHidInputLenPrefixBytes;
    return I2cHidStatus::Ok;
}

bool EncodeI2cHidInputPacket(const u8* payload, usize payload_len, u8* out_packet, usize out_cap,
                             usize* out_packet_len) noexcept
{
    if (out_packet == nullptr || out_packet_len == nullptr)
    {
        return false;
    }
    if (payload == nullptr && payload_len != 0u)
    {
        return false;
    }
    if (payload_len > (0xFFFFu - kI2cHidInputLenPrefixBytes))
    {
        return false;
    }
    const usize total = payload_len + kI2cHidInputLenPrefixBytes;
    if (total > out_cap)
    {
        return false;
    }

    WriteU16LE(out_packet, static_cast<u16>(total));
    for (usize i = 0u; i < payload_len; ++i)
    {
        out_packet[kI2cHidInputLenPrefixBytes + i] = payload[i];
    }
    *out_packet_len = total;
    return true;
}

bool EncodeI2cHidCommand(u8 opcode, u8 report_type_or_power, u8 report_id, u8* out_cmd, usize out_cap,
                         usize* out_len) noexcept
{
    if (out_cmd == nullptr || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;

    if (opcode == kI2cHidOpReset)
    {
        if (out_cap < 2u)
        {
            return false;
        }
        out_cmd[0] = 0x00u;
        out_cmd[1] = kI2cHidOpReset;
        *out_len = 2u;
        return true;
    }

    if (opcode == kI2cHidOpSetPower)
    {
        if (out_cap < 2u || (report_type_or_power != kI2cHidPowerOn && report_type_or_power != kI2cHidPowerSleep))
        {
            return false;
        }
        out_cmd[0] = static_cast<u8>(report_type_or_power & 0x03u);
        out_cmd[1] = kI2cHidOpSetPower;
        *out_len = 2u;
        return true;
    }

    if (opcode == kI2cHidOpGetReport || opcode == kI2cHidOpSetReport)
    {
        if (report_type_or_power < kI2cHidReportTypeInput || report_type_or_power > kI2cHidReportTypeFeature)
        {
            return false;
        }
        const bool extended_id = (report_id >= 0x0Fu);
        const usize needed = extended_id ? 3u : 2u;
        if (out_cap < needed)
        {
            return false;
        }
        const u8 id_nibble = extended_id ? 0x0Fu : static_cast<u8>(report_id & 0x0Fu);
        out_cmd[0] = static_cast<u8>(((report_type_or_power & 0x03u) << 4u) | id_nibble);
        out_cmd[1] = static_cast<u8>(opcode & 0x0Fu);
        if (extended_id)
        {
            out_cmd[2] = report_id;
        }
        *out_len = needed;
        return true;
    }

    return false;
}

// ---------------------------------------------------------------------------
// Precision Touchpad PTP Decode Bridge Entrypoints
// ---------------------------------------------------------------------------

DecodeStatus TouchpadPtpDecode(const u8* report, u32 len, const TouchpadConfig& cfg, TouchpadFrame* out_frame) noexcept
{
    return DecodePtpReport(report, len, cfg, out_frame);
}

I2cHidStatus DecodeI2cHidPtpReport(const I2cHidDescriptor& desc, const u8* raw_packet, usize raw_len,
                                   const TouchpadConfig& cfg, TouchpadFrame* out_frame,
                                   DecodeStatus* out_decode_status) noexcept
{
    if (out_decode_status != nullptr)
    {
        *out_decode_status = DecodeStatus::Ok;
    }
    if (out_frame == nullptr)
    {
        return I2cHidStatus::InvalidArg;
    }

    I2cHidInputSlice slice{};
    const I2cHidStatus extract = ExtractI2cHidInputReport(desc, raw_packet, raw_len, &slice);
    if (extract != I2cHidStatus::Ok)
    {
        return extract;
    }

    if (slice.payload_len > 0xFFFFFFFFu)
    {
        return I2cHidStatus::MalformedInputLength;
    }
    const DecodeStatus dec = TouchpadPtpDecode(slice.payload, static_cast<u32>(slice.payload_len), cfg, out_frame);
    if (out_decode_status != nullptr)
    {
        *out_decode_status = dec;
    }
    return (dec == DecodeStatus::Ok) ? I2cHidStatus::Ok : I2cHidStatus::DecodeFailed;
}

I2cHidStatus DecodeI2cHidPtpReportHid(const I2cHidDescriptor& desc, const PtpDescriptorLayout& layout,
                                      PtpFrameAssembler& assembler, const u8* raw_packet, usize raw_len,
                                      const TouchpadConfig& cfg, TouchpadFrame* out_frame,
                                      DecodeStatus* out_decode_status) noexcept
{
    if (out_decode_status != nullptr)
    {
        *out_decode_status = DecodeStatus::Ok;
    }
    if (out_frame == nullptr)
    {
        return I2cHidStatus::InvalidArg;
    }

    I2cHidInputSlice slice{};
    const I2cHidStatus extract = ExtractI2cHidInputReport(desc, raw_packet, raw_len, &slice);
    if (extract != I2cHidStatus::Ok)
    {
        return extract;
    }

    const DecodeStatus dec = assembler.Ingest(layout, slice.payload, slice.payload_len, cfg, out_frame);
    if (out_decode_status != nullptr)
    {
        *out_decode_status = dec;
    }
    if (dec == DecodeStatus::FramePartial)
    {
        return I2cHidStatus::FramePartial;
    }
    return (dec == DecodeStatus::Ok) ? I2cHidStatus::Ok : I2cHidStatus::DecodeFailed;
}

// ---------------------------------------------------------------------------
// Stateful I2C-HID Precision Touchpad Pipeline Bridge
// ---------------------------------------------------------------------------

void I2cHidTouchpadBridge::Reset() noexcept
{
    m_initialized = false;
    m_use_dynamic_layout = false;
    m_desc = I2cHidDescriptor{};
    m_layout = PtpDescriptorLayout{};
    m_assembler.Reset();
    m_tracker.Reset();
    m_translator.Reset();
    m_stats = I2cHidBridgeStats{};
}

I2cHidStatus I2cHidTouchpadBridge::InitFixedPtp(const u8* hid_desc, usize hid_desc_len, const TouchpadConfig& cfg,
                                                const CompositorGestureConfig& gesture_cfg) noexcept
{
    Reset();
    I2cHidDescriptor parsed{};
    const I2cHidStatus st = ParseI2cHidDescriptor(hid_desc, hid_desc_len, &parsed);
    if (st != I2cHidStatus::Ok)
    {
        return st;
    }

    m_desc = parsed;
    m_use_dynamic_layout = false;
    m_tracker.Configure(cfg);
    m_translator.Configure(gesture_cfg);
    m_initialized = true;
    return I2cHidStatus::Ok;
}

I2cHidStatus I2cHidTouchpadBridge::InitDynamicHidPtp(const u8* hid_desc, usize hid_desc_len, const u8* report_desc,
                                                     usize report_desc_len, const TouchpadConfig& cfg,
                                                     const CompositorGestureConfig& gesture_cfg,
                                                     PtpParseStatus* out_parse_status) noexcept
{
    Reset();
    if (out_parse_status != nullptr)
    {
        *out_parse_status = PtpParseStatus::Ok;
    }

    I2cHidDescriptor parsed{};
    const I2cHidStatus st = ParseI2cHidDescriptor(hid_desc, hid_desc_len, &parsed);
    if (st != I2cHidStatus::Ok)
    {
        return st;
    }
    if (report_desc == nullptr || report_desc_len < static_cast<usize>(parsed.report_desc_length))
    {
        return I2cHidStatus::Truncated;
    }

    PtpDescriptorLayout layout{};
    const PtpParseStatus pst =
        ParsePtpReportDescriptor(report_desc, static_cast<usize>(parsed.report_desc_length), &layout);
    if (out_parse_status != nullptr)
    {
        *out_parse_status = pst;
    }
    if (pst != PtpParseStatus::Ok)
    {
        return I2cHidStatus::ReportDescFailed;
    }

    m_desc = parsed;
    m_layout = layout;
    m_use_dynamic_layout = true;
    m_tracker.Configure(cfg);
    m_translator.Configure(gesture_cfg);
    m_initialized = true;
    return I2cHidStatus::Ok;
}

I2cHidStatus I2cHidTouchpadBridge::IngestInputPacket(const u8* raw_packet, usize raw_len, TouchpadEvent* out_event,
                                                     CompositorGestureAction* out_action,
                                                     DecodeStatus* out_decode_status, TouchpadFrame* out_frame) noexcept
{
    if (out_event != nullptr)
    {
        *out_event = TouchpadEvent::None();
    }
    if (out_action != nullptr)
    {
        *out_action = CompositorGestureAction::None();
    }
    if (out_decode_status != nullptr)
    {
        *out_decode_status = DecodeStatus::Ok;
    }

    if (!m_initialized)
    {
        return I2cHidStatus::NotInitialized;
    }

    ++m_stats.packets_seen;

    TouchpadFrame frame{};
    DecodeStatus dec_status = DecodeStatus::Ok;
    const I2cHidStatus st =
        m_use_dynamic_layout
            ? DecodeI2cHidPtpReportHid(m_desc, m_layout, m_assembler, raw_packet, raw_len, m_tracker.Config(), &frame,
                                       &dec_status)
            : DecodeI2cHidPtpReport(m_desc, raw_packet, raw_len, m_tracker.Config(), &frame, &dec_status);

    if (out_decode_status != nullptr)
    {
        *out_decode_status = dec_status;
    }

    if (st == I2cHidStatus::ResetSentinel)
    {
        ++m_stats.reset_sentinels;
        m_assembler.Reset();
        m_tracker.Reset();
        m_translator.Reset();
        return st;
    }
    if (st == I2cHidStatus::FramePartial)
    {
        return st;
    }
    if (st == I2cHidStatus::EmptyReport)
    {
        ++m_stats.empty_reports;
        return st;
    }
    if (st == I2cHidStatus::DecodeFailed)
    {
        ++m_stats.decode_failures;
        return st;
    }
    if (st != I2cHidStatus::Ok)
    {
        ++m_stats.malformed_packets;
        return st;
    }

    const TouchpadEvent ev = m_tracker.ProcessFrame(frame);
    const CompositorGestureAction act = m_translator.Translate(ev);
    ++m_stats.frames_decoded;

    if (out_frame != nullptr)
    {
        *out_frame = frame;
    }
    if (out_event != nullptr)
    {
        *out_event = ev;
    }
    if (out_action != nullptr)
    {
        *out_action = act;
    }
    return I2cHidStatus::Ok;
}

void TouchpadPtpSelfTest()
{
    if (!SelfTestI2cHidDescriptorAndInput())
    {
        EmitSelftestFail("i2c-hid-desc-input");
        return;
    }
    if (!SelfTestI2cHidPtpBridge())
    {
        EmitSelftestFail("i2c-hid-ptp-bridge");
        return;
    }
    EmitSelftestPass("i2c-hid-v1.0+ptp-bridge");
}

} // namespace duetos::drivers::input::touchpad
