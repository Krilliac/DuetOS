#include "drivers/usb/usb_class_desc.h"

#include "drivers/usb/usb_audio.h"
#if !defined(DUETOS_HOSTED_TEST)
#include "usbclass.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#endif

namespace duetos::drivers::usb
{

namespace
{

#if !defined(DUETOS_HOSTED_TEST)
static_assert(sizeof(DuetosUsbClassEndpointSet) == sizeof(UsbClassEndpointSet),
              "Rust USB class endpoint ABI drifted from the C++ wrapper");
static_assert(alignof(DuetosUsbClassEndpointSet) == alignof(UsbClassEndpointSet),
              "Rust USB class endpoint ABI alignment drifted from the C++ wrapper");
static_assert(__builtin_offsetof(DuetosUsbClassEndpointSet, iso_out) ==
                  __builtin_offsetof(UsbClassEndpointSet, iso_out),
              "Rust USB class endpoint ABI field drifted from the C++ wrapper");
static_assert(sizeof(UsbClassConfigSummary) >= sizeof(DuetosUsbClassSummary),
              "C++ USB class summary must contain the full Rust ABI prefix");
static_assert(alignof(DuetosUsbClassSummary) == alignof(UsbClassConfigSummary),
              "Rust USB class summary ABI alignment drifted from the C++ wrapper");
static_assert(__builtin_offsetof(DuetosUsbClassSummary, bluetooth) ==
                  __builtin_offsetof(UsbClassConfigSummary, bluetooth),
              "Rust USB class summary ABI field drifted from the C++ wrapper");
#endif

void ClearSummary(UsbClassConfigSummary& out)
{
    auto* bytes = reinterpret_cast<volatile u8*>(&out);
    for (u64 i = 0; i < sizeof(out); ++i)
        bytes[i] = 0;
}

#if !defined(DUETOS_HOSTED_TEST)
void CopyEndpointSet(const DuetosUsbClassEndpointSet& src, UsbClassEndpointSet& dst)
{
    dst.bulk_in = src.bulk_in;
    dst.bulk_out = src.bulk_out;
    dst.interrupt_in = src.interrupt_in;
    dst.interrupt_out = src.interrupt_out;
    dst.iso_in = src.iso_in;
    dst.iso_out = src.iso_out;
}
#endif

void RecordEndpointIntoSet(UsbClassEndpointSet& dst, u8 ep_addr, u8 ep_attr)
{
    const u8 xfer = ep_attr & 0x03u;
    const bool is_in = (ep_addr & 0x80u) != 0u;
    if (xfer == 0x01u)
    {
        if (is_in && dst.iso_in == 0u)
            dst.iso_in = ep_addr;
        else if (!is_in && dst.iso_out == 0u)
            dst.iso_out = ep_addr;
    }
    else if (xfer == 0x02u)
    {
        if (is_in && dst.bulk_in == 0u)
            dst.bulk_in = ep_addr;
        else if (!is_in && dst.bulk_out == 0u)
            dst.bulk_out = ep_addr;
    }
    else if (xfer == 0x03u)
    {
        if (is_in && dst.interrupt_in == 0u)
            dst.interrupt_in = ep_addr;
        else if (!is_in && dst.interrupt_out == 0u)
            dst.interrupt_out = ep_addr;
    }
}

void AugmentSummaryWithAudio(const u8* buf, u32 len, UsbClassConfigSummary& out)
{
    if (buf == nullptr || len < 9u)
        return;
    const u16 w_total = static_cast<u16>(static_cast<u16>(buf[2]) | (static_cast<u16>(buf[3]) << 8u));
    if (w_total < 9u || static_cast<u32>(w_total) > len)
        return;

    u8 active_audio_sub = 0u; // 1 = AudioControl, 2 = AudioStreaming
    u32 off = buf[0];
    while (off < static_cast<u32>(w_total))
    {
        if (off + 2u > static_cast<u32>(w_total))
            break;
        const u8 b_len = buf[off];
        const u8 b_type = buf[off + 1u];
        if (b_len < 2u || off + static_cast<u32>(b_len) > static_cast<u32>(w_total))
            break;
        const u8* d = buf + off;
        if (b_type == kUsbDescTypeInterface && b_len >= 9u)
        {
            const u8 cls = d[5];
            const u8 sub = d[6];
            const u8 proto = d[7];
            if (cls == kUsbAudioClass && sub == kUsbAudioSubClassControl)
            {
                active_audio_sub = kUsbAudioSubClassControl;
                out.flags |= kUsbClassFlagAudioControl;
                if (proto == kUsbAudioProtocolUac2)
                    out.flags |= kUsbClassFlagAudioUac2;
            }
            else if (cls == kUsbAudioClass && sub == kUsbAudioSubClassStreaming)
            {
                active_audio_sub = kUsbAudioSubClassStreaming;
                out.flags |= kUsbClassFlagAudioStreaming;
                if (proto == kUsbAudioProtocolUac2)
                    out.flags |= kUsbClassFlagAudioUac2;
            }
            else
            {
                active_audio_sub = 0u;
            }
        }
        else if (b_type == kUsbDescTypeEndpoint && b_len >= 7u && active_audio_sub != 0u)
        {
            if (active_audio_sub == kUsbAudioSubClassControl)
                RecordEndpointIntoSet(out.audio_control, d[2], d[3]);
            else if (active_audio_sub == kUsbAudioSubClassStreaming)
                RecordEndpointIntoSet(out.audio_streaming, d[2], d[3]);
        }
        off += static_cast<u32>(b_len);
    }

    UsbAudioDescriptorInfo audio_info{};
    if (UsbAudioParseConfigDescriptor(buf, len, &audio_info))
    {
        out.flags |= kUsbClassFlagAudioControl | kUsbClassFlagAudioStreaming;
        if (audio_info.version == UsbAudioVersion::Uac2)
            out.flags |= kUsbClassFlagAudioUac2;
        if (audio_info.playback.valid && out.audio_streaming.iso_out == 0u)
            out.audio_streaming.iso_out = audio_info.playback.ep_addr;
        if (audio_info.capture.valid && out.audio_streaming.iso_in == 0u)
            out.audio_streaming.iso_in = audio_info.capture.ep_addr;
    }
}

#if defined(DUETOS_HOSTED_TEST)
bool ParseConfigStandalone(const u8* buf, u32 len, UsbClassConfigSummary& out)
{
    if (buf == nullptr || len < 9u || buf[0] < 9u || buf[1] != kUsbDescTypeConfig)
        return false;
    const u16 w_total = static_cast<u16>(static_cast<u16>(buf[2]) | (static_cast<u16>(buf[3]) << 8u));
    if (w_total < 9u || static_cast<u32>(w_total) > len)
        return false;

    out.config_value = buf[5];
    u8 cur_cls = 0u;
    u8 cur_sub = 0u;
    u8 cur_proto = 0u;
    u32 off = buf[0];
    while (off < static_cast<u32>(w_total))
    {
        if (off + 2u > static_cast<u32>(w_total))
            return false;
        const u8 b_len = buf[off];
        const u8 b_type = buf[off + 1u];
        if (b_len < 2u || off + static_cast<u32>(b_len) > static_cast<u32>(w_total))
            return false;
        const u8* d = buf + off;
        if (b_type == kUsbDescTypeInterface)
        {
            if (b_len < 9u)
                return false;
            ++out.interface_count;
            cur_cls = d[5];
            cur_sub = d[6];
            cur_proto = d[7];
            if (cur_cls == 0x08u && cur_sub == 0x06u && cur_proto == 0x50u)
                out.flags |= kUsbClassFlagMscBulkOnly;
            else if (cur_cls == 0x09u)
                out.flags |= kUsbClassFlagHub;
            else if (cur_cls == 0x0Eu && cur_sub == 0x01u)
                out.flags |= kUsbClassFlagUvcControl;
            else if (cur_cls == 0x0Eu && cur_sub == 0x02u)
                out.flags |= kUsbClassFlagUvcStreaming;
            else if (cur_cls == 0xE0u && cur_sub == 0x01u && cur_proto == 0x01u)
                out.flags |= kUsbClassFlagBluetooth;
        }
        else if (b_type == kUsbDescTypeEndpoint)
        {
            if (b_len < 7u)
                return false;
            ++out.endpoint_count;
            if (cur_cls == 0x08u && cur_sub == 0x06u && cur_proto == 0x50u)
                RecordEndpointIntoSet(out.msc, d[2], d[3]);
            else if (cur_cls == 0x09u)
                RecordEndpointIntoSet(out.hub, d[2], d[3]);
            else if (cur_cls == 0x0Eu && cur_sub == 0x01u)
                RecordEndpointIntoSet(out.uvc_control, d[2], d[3]);
            else if (cur_cls == 0x0Eu && cur_sub == 0x02u)
                RecordEndpointIntoSet(out.uvc_streaming, d[2], d[3]);
            else if (cur_cls == 0xE0u && cur_sub == 0x01u && cur_proto == 0x01u)
                RecordEndpointIntoSet(out.bluetooth, d[2], d[3]);
        }
        off += static_cast<u32>(b_len);
    }
    out.parse_ok = true;
    out.bytes_consumed = static_cast<u32>(w_total);
    return true;
}
#endif

#if !defined(DUETOS_HOSTED_TEST)
void ExpectEq(u32 actual, u32 expected, const char* what)
{
    if (actual == expected)
        return;
    arch::SerialWrite("[usb-class-desc-selftest] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite(" actual=");
    arch::SerialWriteHex(actual);
    arch::SerialWrite(" expected=");
    arch::SerialWriteHex(expected);
    arch::SerialWrite("\n");
    core::PanicWithValue("drivers/usb/class-desc", "USB class descriptor parser self-test mismatch", actual);
}

constexpr u8 kUac1ConfigDescriptor[] = {
    0x09, 0x02, 0x68, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
    0x09, 0x24, 0x01, 0x00, 0x01, 0x28, 0x00, 0x01, 0x01, 0x0C, 0x24, 0x02, 0x01, 0x01, 0x01, 0x00, 0x02, 0x03,
    0x00, 0x00, 0x00, 0x0A, 0x24, 0x06, 0x02, 0x01, 0x01, 0x03, 0x00, 0x00, 0x00, 0x09, 0x24, 0x03, 0x03, 0x01,
    0x03, 0x00, 0x02, 0x00, 0x09, 0x04, 0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x09, 0x04, 0x01, 0x01, 0x01,
    0x01, 0x02, 0x00, 0x00, 0x07, 0x24, 0x01, 0x01, 0x01, 0x01, 0x00, 0x0E, 0x24, 0x02, 0x01, 0x02, 0x02, 0x10,
    0x02, 0x44, 0xAC, 0x00, 0x80, 0xBB, 0x00, 0x07, 0x05, 0x01, 0x01, 0xC0, 0x00, 0x01,
};
#endif

#if !defined(DUETOS_HOSTED_TEST)
constexpr u8 kMscConfigDescriptor[] = {
    0x09, 0x02, 0x20, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, // Config, total 32
    0x09, 0x04, 0x00, 0x00, 0x02, 0x08, 0x06, 0x50, 0x00, // MSC SCSI BBB
    0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00,             // Bulk IN
    0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00,             // Bulk OUT
};

constexpr u8 kHubConfigDescriptor[] = {
    0x09, 0x02, 0x19, 0x00, 0x01, 0x01, 0x00, 0xE0, 0x00, // Config, total 25
    0x09, 0x04, 0x00, 0x00, 0x01, 0x09, 0x00, 0x00, 0x00, // Hub interface
    0x07, 0x05, 0x81, 0x03, 0x01, 0x00, 0x0C,             // Interrupt IN
};

constexpr u8 kUvcConfigDescriptor[] = {
    0x09, 0x02, 0x30, 0x00, 0x02, 0x01, 0x00, 0x80, 0xFA, // Config, total 48
    0x09, 0x04, 0x00, 0x00, 0x01, 0x0E, 0x01, 0x00, 0x00, // VideoControl
    0x07, 0x05, 0x83, 0x03, 0x10, 0x00, 0x08,             // Interrupt IN
    0x09, 0x04, 0x01, 0x00, 0x02, 0x0E, 0x02, 0x00, 0x00, // VideoStreaming
    0x07, 0x05, 0x84, 0x01, 0x00, 0x04, 0x01,             // Iso IN
    0x07, 0x05, 0x05, 0x01, 0x00, 0x04, 0x01,             // Iso OUT
};

constexpr u8 kBluetoothConfigDescriptor[] = {
    0x09, 0x02, 0x27, 0x00, 0x01, 0x01, 0x00, 0xE0, 0x32, // Config, total 39
    0x09, 0x04, 0x00, 0x00, 0x03, 0xE0, 0x01, 0x01, 0x00, // BT HCI USB
    0x07, 0x05, 0x81, 0x03, 0x10, 0x00, 0x01,             // Interrupt IN events
    0x07, 0x05, 0x82, 0x02, 0x40, 0x00, 0x00,             // Bulk IN ACL
    0x07, 0x05, 0x02, 0x02, 0x40, 0x00, 0x00,             // Bulk OUT ACL
};

constexpr u8 kMalformedConfigDescriptor[] = {
    0x09, 0x02, 0x20, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x09,
    0x04, 0x00, 0x00, 0x02, 0x08, 0x06, 0x50, 0x00, 0x01, 0x05, // invalid bLength=1 for endpoint-shaped descriptor
};
#endif

} // namespace

bool UsbClassParseConfigDescriptor(const u8* buf, u32 len, UsbClassConfigSummary* out)
{
    if (out == nullptr)
        return false;

    ClearSummary(*out);

#if defined(DUETOS_HOSTED_TEST)
    const bool ok = ParseConfigStandalone(buf, len, *out);
#else
    DuetosUsbClassSummary rustSummary{};
    const bool ok = duetos_usbclass_parse_config(buf, len, &rustSummary);
    out->parse_ok = rustSummary.parse_ok;
    out->bytes_consumed = rustSummary.bytes_consumed;
    out->config_value = rustSummary.config_value;
    out->interface_count = rustSummary.interface_count;
    out->endpoint_count = rustSummary.endpoint_count;
    out->flags = rustSummary.flags;
    CopyEndpointSet(rustSummary.msc, out->msc);
    CopyEndpointSet(rustSummary.hub, out->hub);
    CopyEndpointSet(rustSummary.uvc_control, out->uvc_control);
    CopyEndpointSet(rustSummary.uvc_streaming, out->uvc_streaming);
    CopyEndpointSet(rustSummary.bluetooth, out->bluetooth);
#endif
    if (ok)
        AugmentSummaryWithAudio(buf, len, *out);
    return ok;
}

void UsbClassDescriptorSelfTest()
{
#if !defined(DUETOS_HOSTED_TEST)
    KLOG_TRACE_SCOPE("drivers/usb/class-desc", "UsbClassDescriptorSelfTest");

    {
        UsbClassConfigSummary s{};
        const bool ok = UsbClassParseConfigDescriptor(kMscConfigDescriptor, sizeof(kMscConfigDescriptor), &s);
        ExpectEq(u32(ok), 1, "msc parse_ok");
        ExpectEq(s.interface_count, 1, "msc interface_count");
        ExpectEq(s.endpoint_count, 2, "msc endpoint_count");
        ExpectEq(s.flags & kUsbClassFlagMscBulkOnly, kUsbClassFlagMscBulkOnly, "msc flag");
        ExpectEq(s.msc.bulk_in, 0x81, "msc bulk_in");
        ExpectEq(s.msc.bulk_out, 0x02, "msc bulk_out");
    }
    {
        UsbClassConfigSummary s{};
        const bool ok = UsbClassParseConfigDescriptor(kHubConfigDescriptor, sizeof(kHubConfigDescriptor), &s);
        ExpectEq(u32(ok), 1, "hub parse_ok");
        ExpectEq(s.flags & kUsbClassFlagHub, kUsbClassFlagHub, "hub flag");
        ExpectEq(s.hub.interrupt_in, 0x81, "hub interrupt_in");
    }
    {
        UsbClassConfigSummary s{};
        const bool ok = UsbClassParseConfigDescriptor(kUvcConfigDescriptor, sizeof(kUvcConfigDescriptor), &s);
        ExpectEq(u32(ok), 1, "uvc parse_ok");
        ExpectEq(s.interface_count, 2, "uvc interface_count");
        ExpectEq(s.bytes_consumed, sizeof(kUvcConfigDescriptor), "uvc bytes_consumed");
        ExpectEq(s.flags & kUsbClassFlagUvcControl, kUsbClassFlagUvcControl, "uvc control flag");
        ExpectEq(s.flags & kUsbClassFlagUvcStreaming, kUsbClassFlagUvcStreaming, "uvc streaming flag");
        ExpectEq(s.uvc_control.interrupt_in, 0x83, "uvc control interrupt_in");
        ExpectEq(s.uvc_streaming.iso_in, 0x84, "uvc streaming iso_in");
        ExpectEq(s.uvc_streaming.iso_out, 0x05, "uvc streaming iso_out");
    }
    {
        UsbClassConfigSummary s{};
        const bool ok =
            UsbClassParseConfigDescriptor(kBluetoothConfigDescriptor, sizeof(kBluetoothConfigDescriptor), &s);
        ExpectEq(u32(ok), 1, "bt parse_ok");
        ExpectEq(s.flags & kUsbClassFlagBluetooth, kUsbClassFlagBluetooth, "bt flag");
        ExpectEq(s.bluetooth.interrupt_in, 0x81, "bt interrupt_in");
        ExpectEq(s.bluetooth.bulk_in, 0x82, "bt bulk_in");
        ExpectEq(s.bluetooth.bulk_out, 0x02, "bt bulk_out");
    }
    {
        UsbClassConfigSummary s{};
        const bool ok = UsbClassParseConfigDescriptor(kUac1ConfigDescriptor, sizeof(kUac1ConfigDescriptor), &s);
        ExpectEq(u32(ok), 1, "uac1 parse_ok");
        ExpectEq(s.flags & kUsbClassFlagAudioControl, kUsbClassFlagAudioControl, "uac1 ac flag");
        ExpectEq(s.flags & kUsbClassFlagAudioStreaming, kUsbClassFlagAudioStreaming, "uac1 as flag");
        ExpectEq(s.audio_streaming.iso_out, 0x01, "uac1 iso_out");
    }
    {
        UsbClassConfigSummary s{};
        const bool ok =
            UsbClassParseConfigDescriptor(kMalformedConfigDescriptor, sizeof(kMalformedConfigDescriptor), &s);
        ExpectEq(u32(ok), 0, "malformed rejected");
        ExpectEq(u32(s.parse_ok), 0, "malformed parse_ok false");
    }

    arch::SerialWrite("[usb-class-desc-selftest] PASS (MSC + hub + UVC + Bluetooth + UAC1 descriptors parsed)\n");
#endif
}

} // namespace duetos::drivers::usb
