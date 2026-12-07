#include "net/ipp.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/usb/usb_printer.h"
#include "drivers/usb/uvc.h"

namespace duetos::net::ipp
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define IPP_NOINLINE __declspec(noinline)
#else
#define IPP_NOINLINE __attribute__((noinline))
#endif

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

usize CStrLen(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    usize n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool CStrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

u16 ReadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

u32 ReadBe32(const u8* p)
{
    return (static_cast<u32>(p[0]) << 24u) | (static_cast<u32>(p[1]) << 16u) | (static_cast<u32>(p[2]) << 8u) |
           static_cast<u32>(p[3]);
}

void WriteBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

void WriteBe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>((v >> 24u) & 0xFFu);
    p[1] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[3] = static_cast<u8>(v & 0xFFu);
}

bool IsSupportedVersion(u8 major, u8 minor)
{
    return (major == 1u && minor <= 1u) || (major == 2u && minor <= 2u);
}

bool IsValidRequestId(u32 request_id)
{
    return request_id >= 1u && (request_id & 0x80000000u) == 0u;
}

bool IsValidGroupTag(u8 tag)
{
    return tag == kTagOperationAttributes || tag == kTagJobAttributes || tag == kTagPrinterAttributes ||
           tag == kTagUnsupportedAttributes;
}

bool IsStringValueTag(u8 tag)
{
    return tag == kTagOctetString || tag == kTagTextWithoutLanguage || tag == kTagNameWithoutLanguage ||
           tag == kTagKeyword || tag == kTagUri || tag == kTagUriScheme || tag == kTagCharset ||
           tag == kTagNaturalLanguage || tag == kTagMimeMediaType;
}

bool IsValidValueTag(u8 tag)
{
    if (IsStringValueTag(tag))
    {
        return true;
    }
    return tag == kTagInteger || tag == kTagBoolean || tag == kTagEnum || tag == kTagUnsupported ||
           tag == kTagUnknown || tag == kTagNoValue;
}

bool ValidateValueTagPayload(u8 tag, const u8* val, usize val_len)
{
    if (tag == kTagInteger || tag == kTagEnum)
    {
        return val_len == 4u;
    }
    if (tag == kTagBoolean)
    {
        return val_len == 1u && val != nullptr && (val[0] == 0u || val[0] == 1u);
    }
    if (tag == kTagUnsupported || tag == kTagUnknown || tag == kTagNoValue)
    {
        return val_len == 0u;
    }
    return IsStringValueTag(tag);
}

bool PrepareNewAttr(IppMessage* msg, u8 group_tag, const char* name, bool additional_value, IppAttribute** out_attr)
{
    if (msg == nullptr || out_attr == nullptr || !IsValidGroupTag(group_tag) || msg->attr_count >= kMaxAttributes)
    {
        return false;
    }

    IppAttribute& slot = msg->attrs[msg->attr_count];
    ZeroBytes(&slot, sizeof(slot));
    slot.group_tag = group_tag;
    slot.is_additional_value = additional_value;

    if (additional_value)
    {
        if (msg->attr_count == 0u || msg->attrs[msg->attr_count - 1u].group_tag != group_tag)
        {
            return false;
        }
        const IppAttribute& prev = msg->attrs[msg->attr_count - 1u];
        slot.name_len = prev.name_len;
        CopyBytes(slot.name, prev.name, static_cast<usize>(prev.name_len) + 1u);
    }
    else
    {
        const usize nlen = CStrLen(name);
        if (nlen == 0u || nlen > kMaxNameLen)
        {
            return false;
        }
        slot.name_len = static_cast<u16>(nlen);
        CopyBytes(slot.name, name, nlen);
        slot.name[nlen] = '\0';
    }

    *out_attr = &slot;
    return true;
}

// ---------------------------------------------------------------------------
// Self-test helpers (noinline + static scratch keeps stack frames < 256 B)
// ---------------------------------------------------------------------------

IPP_NOINLINE bool SelfTestUvc()
{
    using namespace duetos::drivers::usb::uvc;

    // Minimal UVC 1.1 configuration descriptor:
    // Config(9) + VC Iface(9) + VC Header(13) + Camera Terminal(18) +
    // Processing Unit(12) + Output Terminal(9) + VC Int EP(7) +
    // VS Iface alt0(9) + VS Input Header(14) + MJPEG Format(11) +
    // MJPEG Frame(30) + VS Iface alt1(9) + VS Iso IN EP(7) = 157 bytes (0x009D).
    static constexpr u8 kUvc11Cfg[] = {
        0x09,
        0x02,
        0x9D,
        0x00,
        0x02,
        0x01,
        0x00,
        0x80,
        0xFA, // Config (157 B)
        0x09,
        0x04,
        0x00,
        0x00,
        0x01,
        0x0E,
        0x01,
        0x00,
        0x00, // VC Iface 0
        // VC_HEADER: bcdUVC=0x0110, wTotal=52, dwClock=48000000 (0x02DC6C00), bInCollection=1, baInterfaceNr[0]=1
        0x0D,
        0x24,
        0x01,
        0x10,
        0x01,
        0x34,
        0x00,
        0x00,
        0x6C,
        0xDC,
        0x02,
        0x01,
        0x01,
        // Camera Terminal (id=1, type=0x0201, bControlSize=3, bmControls=0x00000A)
        0x12,
        0x24,
        0x02,
        0x01,
        0x01,
        0x02,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x03,
        0x0A,
        0x00,
        0x00,
        // Processing Unit (id=2, src=1, maxMult=0, bControlSize=2, bmControls=0x0003, iProc=0, stds=0)
        0x0C,
        0x24,
        0x05,
        0x02,
        0x01,
        0x00,
        0x00,
        0x02,
        0x03,
        0x00,
        0x00,
        0x00,
        // Output Terminal (id=3, type=0x0101, assoc=0, src=2)
        0x09,
        0x24,
        0x03,
        0x03,
        0x01,
        0x01,
        0x00,
        0x02,
        0x00,
        // VC Interrupt IN EP 0x83
        0x07,
        0x05,
        0x83,
        0x03,
        0x10,
        0x00,
        0x08,
        // VS Iface 1 alt 0
        0x09,
        0x04,
        0x01,
        0x00,
        0x00,
        0x0E,
        0x02,
        0x00,
        0x00,
        // VS_INPUT_HEADER: numFormats=1, wTotal=55, bEndpointAddress=0x81, termLink=3, ctrlSize=1, bmaControls[0]=0x01
        0x0E,
        0x24,
        0x01,
        0x01,
        0x37,
        0x00,
        0x81,
        0x00,
        0x03,
        0x00,
        0x00,
        0x00,
        0x01,
        0x01,
        // VS_FORMAT_MJPEG: idx=1, numFrames=1
        0x0B,
        0x24,
        0x06,
        0x01,
        0x01,
        0x01,
        0x01,
        0x00,
        0x00,
        0x00,
        0x00,
        // VS_FRAME_MJPEG: idx=1, 1280x720, maxFrame=1843200 (0x001C2000), defInt=333333 (0x00051615), 1 discrete
        0x1E,
        0x24,
        0x07,
        0x01,
        0x00,
        0x00,
        0x05,
        0xD0,
        0x02,
        0x00,
        0x10,
        0x0E,
        0x00,
        0x00,
        0x20,
        0x1C,
        0x00,
        0x00,
        0x20,
        0x1C,
        0x00,
        0x15,
        0x16,
        0x05,
        0x00,
        0x01,
        0x15,
        0x16,
        0x05,
        0x00,
        // VS Iface 1 alt 1 + Iso IN EP 0x81 (MPS 1024)
        0x09,
        0x04,
        0x01,
        0x01,
        0x01,
        0x0E,
        0x02,
        0x00,
        0x00,
        0x07,
        0x05,
        0x81,
        0x05,
        0x00,
        0x04,
        0x01,
    };

    static UvcDescriptorInfo info;
    if (!ParseConfigDescriptor(kUvc11Cfg, sizeof(kUvc11Cfg), &info) || !info.valid)
    {
        return false;
    }
    if (info.vc_header.bcd_uvc != kBcdUvc11 || info.vc_header.clock_frequency_hz != 48000000u ||
        info.vc_header.in_collection != 1u || info.vc_header.vs_interface_nrs[0] != 1u)
    {
        return false;
    }
    if (!info.camera_terminal.present || !info.processing_unit.present || !info.output_terminal.present ||
        info.vs_input_header.endpoint_address != 0x81u || info.format_count != 1u || info.frame_count != 1u ||
        info.frames[0].width != 1280u || info.frames[0].height != 720u ||
        info.frames[0].default_frame_interval != 333333u || info.frames[0].max_video_frame_size != 1843200u)
    {
        return false;
    }

    // Truncated descriptor must be rejected.
    if (ParseConfigDescriptor(kUvc11Cfg, sizeof(kUvc11Cfg) - 10u, &info))
    {
        return false;
    }

    // Probe/Commit 34-byte & 48-byte round-trip.
    static UvcProbeCommitControl pc_in;
    static UvcProbeCommitControl pc_out;
    static u8 wire[48];
    ZeroBytes(&pc_in, sizeof(pc_in));
    pc_in.bm_hint = 0x0001u;
    pc_in.format_index = 1u;
    pc_in.frame_index = 1u;
    pc_in.frame_interval = 333333u;
    pc_in.max_video_frame_size = 1843200u;
    pc_in.max_payload_transfer_size = 3072u;
    pc_in.clock_frequency = 48000000u;
    pc_in.framing_info = 0x03u;
    pc_in.bit_depth_luma = 8u;
    pc_in.bm_layout_per_stream = 0x1122334455667788ULL;

    usize written = 0u;
    if (!EncodeProbeCommit(pc_in, kProbeCommitSizeUvc15, wire, sizeof(wire), &written) ||
        written != kProbeCommitSizeUvc15 || !DecodeProbeCommit(wire, written, &pc_out))
    {
        return false;
    }
    if (pc_out.frame_interval != 333333u || pc_out.clock_frequency != 48000000u ||
        pc_out.bm_layout_per_stream != 0x1122334455667788ULL)
    {
        return false;
    }

    // Payload header with FID | EOF | PTS | SCR | EOH (12 bytes + 4 bytes payload).
    static constexpr u8 kPkt[16] = {
        0x0C, 0x8Fu, 0x78, 0x56, 0x34, 0x12, 0xEF, 0xCD, 0xAB, 0x89, 0x34, 0x02, 0xAA, 0xBB, 0xCC, 0xDD,
    };
    static UvcPayloadHeader hdr;
    if (!ParsePayloadHeader(kPkt, sizeof(kPkt), &hdr) || !hdr.fid || !hdr.eof || !hdr.has_pts || !hdr.has_scr ||
        hdr.error || hdr.pts != 0x12345678u || hdr.scr_stc != 0x89ABCDEFu || hdr.scr_sof != 0x0234u ||
        hdr.payload_length != 4u)
    {
        return false;
    }

    return true;
}

IPP_NOINLINE bool SelfTestUsbPrinter()
{
    using namespace duetos::drivers::usb::printer;

    // IEEE 1284 Device ID string with 2-byte BE total length prefix.
    static constexpr char kIdBody[] =
        "MFG:DuetPrint;MDL:LaserJet 9000;CMD:PCL5,PJL,PDF;CLS:PRINTER;DES:DuetOS Reference Laser;";
    static u8 id_wire[sizeof(kIdBody) + 2u];
    const usize total_len = 2u + (sizeof(kIdBody) - 1u);
    WriteBe16(id_wire, static_cast<u16>(total_len));
    CopyBytes(id_wire + 2u, kIdBody, sizeof(kIdBody) - 1u);

    static Ieee1284DeviceId dev_id;
    if (!ParseIeee1284DeviceId(id_wire, total_len, &dev_id) || !dev_id.valid || !CStrEq(dev_id.mfg, "DuetPrint") ||
        !CStrEq(dev_id.mdl, "LaserJet 9000") || !CStrEq(dev_id.cmd, "PCL5,PJL,PDF") || !CStrEq(dev_id.cls, "PRINTER") ||
        !CStrEq(dev_id.des, "DuetOS Reference Laser"))
    {
        return false;
    }

    // Oversized length prefix rejected safely.
    id_wire[0] = 0x0Fu;
    id_wire[1] = 0xFFu;
    if (ParseIeee1284DeviceId(id_wire, total_len, &dev_id))
    {
        return false;
    }

    // Port status decoding.
    const UsbPrinterPortStatus ready = DecodePortStatus(static_cast<u8>(kPortStatusSelected | kPortStatusNotError));
    const UsbPrinterPortStatus empty = DecodePortStatus(static_cast<u8>(kPortStatusPaperEmpty | kPortStatusSelected));
    if (!ready.IsReady() || empty.IsReady() || !empty.paper_empty || empty.not_error)
    {
        return false;
    }

    // Bidirectional printer session enqueue / pause / dequeue.
    static UsbPrinterDescriptorInfo desc;
    ZeroBytes(&desc, sizeof(desc));
    desc.valid = true;
    desc.protocol = kProtoBidirectional;
    desc.ep_bulk_out = 0x02u;
    desc.ep_bulk_out_mps = 64u;
    desc.ep_bulk_in = 0x81u;
    desc.ep_bulk_in_mps = 64u;

    static UsbPrinterSession session;
    if (!SessionAttach(&session, 1u, desc))
    {
        return false;
    }

    static constexpr u8 kJobBytes[80] = {0x1B, 0x25, 0x2D, 0x31, 0x32, 0x33, 0x34, 0x35, 0x58};
    u32 chunks = 0u;
    if (!SessionEnqueueJobData(&session, 7u, kJobBytes, sizeof(kJobBytes), true, &chunks) || chunks != 2u)
    {
        return false;
    }

    // Paper empty blocks dequeue; clearing restores dequeue.
    SessionUpdatePortStatus(&session,
                            static_cast<u8>(kPortStatusPaperEmpty | kPortStatusSelected | kPortStatusNotError));
    static UsbPrintChunk out_chunk;
    if (SessionDequeueChunk(&session, &out_chunk) != PrintDequeueResult::PrinterNotReady)
    {
        return false;
    }
    SessionUpdatePortStatus(&session, static_cast<u8>(kPortStatusSelected | kPortStatusNotError));
    if (SessionDequeueChunk(&session, &out_chunk) != PrintDequeueResult::Ok || out_chunk.length != 64u ||
        out_chunk.final_chunk)
    {
        return false;
    }
    if (SessionDequeueChunk(&session, &out_chunk) != PrintDequeueResult::Ok || out_chunk.length != 16u ||
        !out_chunk.final_chunk)
    {
        return false;
    }
    return true;
}

IPP_NOINLINE bool SelfTestIpp()
{
    static IppMessage req;
    static IppMessage dec;
    static u8 wire[512];

    if (!BuildPrintJob(&req, kVersionMajor2, kVersionMinor0, 42u, "ipp://printer.local:631/ipp/print", "test.pdf",
                       "application/pdf", 2))
    {
        return false;
    }

    static constexpr u8 kDoc[] = "%PDF-1.7\n%%EOF\n";
    usize written = 0u;
    if (!Encode(req, kDoc, sizeof(kDoc) - 1u, wire, sizeof(wire), &written))
    {
        return false;
    }
    if (!Decode(wire, written, &dec))
    {
        return false;
    }
    if (dec.version_major != kVersionMajor2 || dec.version_minor != kVersionMinor0 || dec.code != kOpPrintJob ||
        dec.request_id != 42u || dec.document_length != (sizeof(kDoc) - 1u))
    {
        return false;
    }

    const IppAttribute* copies = FindAttr(dec, kTagJobAttributes, "copies");
    i32 copies_val = 0;
    if (copies == nullptr || !AttrAsInt(*copies, &copies_val) || copies_val != 2)
    {
        return false;
    }

    // Truncated message (missing end-of-attributes tag) must fail decode.
    if (Decode(wire, 16u, &dec))
    {
        return false;
    }
    return true;
}

} // namespace

void MessageInit(IppMessage* msg, u8 ver_major, u8 ver_minor, u16 code, u32 request_id)
{
    if (msg == nullptr)
    {
        return;
    }
    ZeroBytes(msg, sizeof(*msg));
    msg->version_major = ver_major;
    msg->version_minor = ver_minor;
    msg->code = code;
    msg->request_id = request_id;
}

bool AddStringAttr(IppMessage* msg, u8 group_tag, u8 value_tag, const char* name, const char* val,
                   bool additional_value)
{
    if (!IsStringValueTag(value_tag) || val == nullptr)
    {
        return false;
    }
    const usize vlen = CStrLen(val);
    if (vlen > kMaxValueLen)
    {
        return false;
    }

    IppAttribute* slot = nullptr;
    if (!PrepareNewAttr(msg, group_tag, name, additional_value, &slot))
    {
        return false;
    }
    slot->value_tag = value_tag;
    slot->value_len = static_cast<u16>(vlen);
    CopyBytes(slot->value, val, vlen);
    slot->value[vlen] = 0u;
    ++msg->attr_count;
    return true;
}

bool AddIntAttr(IppMessage* msg, u8 group_tag, u8 value_tag, const char* name, i32 val, bool additional_value)
{
    if (value_tag != kTagInteger && value_tag != kTagEnum)
    {
        return false;
    }

    IppAttribute* slot = nullptr;
    if (!PrepareNewAttr(msg, group_tag, name, additional_value, &slot))
    {
        return false;
    }
    slot->value_tag = value_tag;
    slot->value_len = 4u;
    WriteBe32(slot->value, static_cast<u32>(val));
    slot->value[4] = 0u;
    ++msg->attr_count;
    return true;
}

bool AddBoolAttr(IppMessage* msg, u8 group_tag, const char* name, bool val, bool additional_value)
{
    IppAttribute* slot = nullptr;
    if (!PrepareNewAttr(msg, group_tag, name, additional_value, &slot))
    {
        return false;
    }
    slot->value_tag = kTagBoolean;
    slot->value_len = 1u;
    slot->value[0] = val ? 1u : 0u;
    slot->value[1] = 0u;
    ++msg->attr_count;
    return true;
}

const IppAttribute* FindAttr(const IppMessage& msg, u8 group_tag, const char* name)
{
    if (name == nullptr)
    {
        return nullptr;
    }
    const usize count =
        (static_cast<usize>(msg.attr_count) <= kMaxAttributes) ? static_cast<usize>(msg.attr_count) : kMaxAttributes;
    for (usize i = 0u; i < count; ++i)
    {
        const IppAttribute& a = msg.attrs[i];
        if ((group_tag == 0u || a.group_tag == group_tag) && CStrEq(a.name, name))
        {
            return &a;
        }
    }
    return nullptr;
}

bool AttrAsInt(const IppAttribute& attr, i32* out)
{
    if (out == nullptr || (attr.value_tag != kTagInteger && attr.value_tag != kTagEnum) || attr.value_len != 4u)
    {
        return false;
    }
    *out = static_cast<i32>(ReadBe32(attr.value));
    return true;
}

bool AttrAsBool(const IppAttribute& attr, bool* out)
{
    if (out == nullptr || attr.value_tag != kTagBoolean || attr.value_len != 1u ||
        (attr.value[0] != 0u && attr.value[0] != 1u))
    {
        return false;
    }
    *out = (attr.value[0] != 0u);
    return true;
}

bool AttrAsString(const IppAttribute& attr, char* out, usize out_cap)
{
    if (out == nullptr || out_cap == 0u || !IsStringValueTag(attr.value_tag))
    {
        return false;
    }
    if (static_cast<usize>(attr.value_len) >= out_cap)
    {
        return false;
    }
    for (usize i = 0u; i < static_cast<usize>(attr.value_len); ++i)
    {
        out[i] = static_cast<char>(attr.value[i]);
    }
    out[attr.value_len] = '\0';
    return true;
}

bool Encode(const IppMessage& msg, const u8* doc_payload, usize doc_len, u8* out, usize out_cap, usize* out_written)
{
    if (out_written != nullptr)
    {
        *out_written = 0u;
    }
    if (out == nullptr || out_cap < kHeaderSize + 1u)
    {
        return false;
    }
    if (!IsSupportedVersion(msg.version_major, msg.version_minor) || !IsValidRequestId(msg.request_id) ||
        msg.attr_count > kMaxAttributes)
    {
        return false;
    }
    if (doc_len > 0u && doc_payload == nullptr)
    {
        return false;
    }

    usize pos = 0u;
    out[pos++] = msg.version_major;
    out[pos++] = msg.version_minor;
    WriteBe16(out + pos, msg.code);
    pos += 2u;
    WriteBe32(out + pos, msg.request_id);
    pos += 4u;

    u8 active_group = 0u;
    bool has_prev_in_group = false;

    for (u8 i = 0u; i < msg.attr_count; ++i)
    {
        const IppAttribute& a = msg.attrs[i];
        if (!IsValidGroupTag(a.group_tag) || !IsValidValueTag(a.value_tag) || a.name_len > kMaxNameLen ||
            a.value_len > kMaxValueLen || !ValidateValueTagPayload(a.value_tag, a.value, a.value_len))
        {
            return false;
        }

        if (a.group_tag != active_group)
        {
            if (pos + 1u > out_cap)
            {
                return false;
            }
            out[pos++] = a.group_tag;
            active_group = a.group_tag;
            has_prev_in_group = false;
        }

        const u16 wire_name_len = a.is_additional_value ? 0u : a.name_len;
        if (a.is_additional_value)
        {
            if (!has_prev_in_group)
            {
                return false;
            }
        }
        else
        {
            if (wire_name_len == 0u)
            {
                return false;
            }
            has_prev_in_group = true;
        }

        const usize need = 1u + 2u + static_cast<usize>(wire_name_len) + 2u + static_cast<usize>(a.value_len);
        if (need > out_cap - pos)
        {
            return false;
        }

        out[pos++] = a.value_tag;
        WriteBe16(out + pos, wire_name_len);
        pos += 2u;
        if (wire_name_len > 0u)
        {
            CopyBytes(out + pos, a.name, wire_name_len);
            pos += wire_name_len;
        }
        WriteBe16(out + pos, a.value_len);
        pos += 2u;
        if (a.value_len > 0u)
        {
            CopyBytes(out + pos, a.value, a.value_len);
            pos += a.value_len;
        }
    }

    if (1u > out_cap - pos)
    {
        return false;
    }
    out[pos++] = kTagEndOfAttributes;

    if (doc_len > 0u)
    {
        if (doc_len > out_cap - pos)
        {
            return false;
        }
        CopyBytes(out + pos, doc_payload, doc_len);
        pos += doc_len;
    }

    if (out_written != nullptr)
    {
        *out_written = pos;
    }
    return true;
}

bool Decode(const u8* buf, usize len, IppMessage* out)
{
    if (out == nullptr)
    {
        return false;
    }
    ZeroBytes(out, sizeof(*out));
    if (buf == nullptr || len < kHeaderSize + 1u)
    {
        return false;
    }

    const u8 ver_major = buf[0];
    const u8 ver_minor = buf[1];
    const u16 code = ReadBe16(buf + 2u);
    const u32 req_id = ReadBe32(buf + 4u);
    if (!IsSupportedVersion(ver_major, ver_minor) || !IsValidRequestId(req_id))
    {
        return false;
    }

    out->version_major = ver_major;
    out->version_minor = ver_minor;
    out->code = code;
    out->request_id = req_id;

    usize pos = kHeaderSize;
    u8 current_group = 0u;
    bool has_prev_in_group = false;
    bool seen_end = false;

    while (pos < len)
    {
        const u8 tag = buf[pos++];
        if (tag == kTagEndOfAttributes)
        {
            seen_end = true;
            out->document_offset = pos;
            out->document_length = len - pos;
            break;
        }

        if (tag < 0x10u)
        {
            if (!IsValidGroupTag(tag))
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
            current_group = tag;
            has_prev_in_group = false;
            continue;
        }

        if (current_group == 0u || !IsValidValueTag(tag) || out->attr_count >= kMaxAttributes)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }

        if (len - pos < 2u)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u16 name_len = ReadBe16(buf + pos);
        pos += 2u;
        if (name_len > kMaxNameLen || len - pos < static_cast<usize>(name_len))
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u8* name_ptr = buf + pos;
        pos += static_cast<usize>(name_len);

        if (len - pos < 2u)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u16 val_len = ReadBe16(buf + pos);
        pos += 2u;
        if (val_len > kMaxValueLen || len - pos < static_cast<usize>(val_len))
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        const u8* val_ptr = buf + pos;
        pos += static_cast<usize>(val_len);

        if (!ValidateValueTagPayload(tag, val_ptr, val_len))
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }

        IppAttribute& attr = out->attrs[out->attr_count];
        ZeroBytes(&attr, sizeof(attr));
        attr.group_tag = current_group;
        attr.value_tag = tag;

        if (name_len == 0u)
        {
            if (!has_prev_in_group || out->attr_count == 0u)
            {
                ZeroBytes(out, sizeof(*out));
                return false;
            }
            const IppAttribute& prev = out->attrs[out->attr_count - 1u];
            attr.is_additional_value = true;
            attr.name_len = prev.name_len;
            CopyBytes(attr.name, prev.name, static_cast<usize>(prev.name_len) + 1u);
        }
        else
        {
            attr.is_additional_value = false;
            attr.name_len = name_len;
            CopyBytes(attr.name, name_ptr, name_len);
            attr.name[name_len] = '\0';
            has_prev_in_group = true;
        }

        attr.value_len = val_len;
        if (val_len > 0u)
        {
            CopyBytes(attr.value, val_ptr, val_len);
        }
        attr.value[val_len] = 0u;
        ++out->attr_count;
    }

    if (!seen_end)
    {
        ZeroBytes(out, sizeof(*out));
        return false;
    }
    return true;
}

bool BuildGetPrinterAttributes(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri)
{
    if (out == nullptr || printer_uri == nullptr || !IsSupportedVersion(ver_major, ver_minor) ||
        !IsValidRequestId(request_id))
    {
        return false;
    }
    MessageInit(out, ver_major, ver_minor, kOpGetPrinterAttributes, request_id);
    return AddStringAttr(out, kTagOperationAttributes, kTagCharset, "attributes-charset", "utf-8") &&
           AddStringAttr(out, kTagOperationAttributes, kTagNaturalLanguage, "attributes-natural-language", "en") &&
           AddStringAttr(out, kTagOperationAttributes, kTagUri, "printer-uri", printer_uri);
}

bool BuildPrintJob(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                   const char* job_name, const char* document_format, i32 copies)
{
    if (out == nullptr || printer_uri == nullptr || !IsSupportedVersion(ver_major, ver_minor) ||
        !IsValidRequestId(request_id))
    {
        return false;
    }
    MessageInit(out, ver_major, ver_minor, kOpPrintJob, request_id);
    if (!AddStringAttr(out, kTagOperationAttributes, kTagCharset, "attributes-charset", "utf-8") ||
        !AddStringAttr(out, kTagOperationAttributes, kTagNaturalLanguage, "attributes-natural-language", "en") ||
        !AddStringAttr(out, kTagOperationAttributes, kTagUri, "printer-uri", printer_uri))
    {
        return false;
    }
    if (job_name != nullptr && job_name[0] != '\0')
    {
        if (!AddStringAttr(out, kTagOperationAttributes, kTagNameWithoutLanguage, "job-name", job_name))
        {
            return false;
        }
    }
    if (document_format != nullptr && document_format[0] != '\0')
    {
        if (!AddStringAttr(out, kTagOperationAttributes, kTagMimeMediaType, "document-format", document_format))
        {
            return false;
        }
    }
    if (copies > 0)
    {
        if (!AddIntAttr(out, kTagJobAttributes, kTagInteger, "copies", copies))
        {
            return false;
        }
    }
    return true;
}

bool BuildGetJobAttributes(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                           i32 job_id)
{
    if (out == nullptr || printer_uri == nullptr || job_id <= 0 || !IsSupportedVersion(ver_major, ver_minor) ||
        !IsValidRequestId(request_id))
    {
        return false;
    }
    MessageInit(out, ver_major, ver_minor, kOpGetJobAttributes, request_id);
    return AddStringAttr(out, kTagOperationAttributes, kTagCharset, "attributes-charset", "utf-8") &&
           AddStringAttr(out, kTagOperationAttributes, kTagNaturalLanguage, "attributes-natural-language", "en") &&
           AddStringAttr(out, kTagOperationAttributes, kTagUri, "printer-uri", printer_uri) &&
           AddIntAttr(out, kTagOperationAttributes, kTagInteger, "job-id", job_id);
}

bool BuildCancelJob(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri, i32 job_id)
{
    if (out == nullptr || printer_uri == nullptr || job_id <= 0 || !IsSupportedVersion(ver_major, ver_minor) ||
        !IsValidRequestId(request_id))
    {
        return false;
    }
    MessageInit(out, ver_major, ver_minor, kOpCancelJob, request_id);
    return AddStringAttr(out, kTagOperationAttributes, kTagCharset, "attributes-charset", "utf-8") &&
           AddStringAttr(out, kTagOperationAttributes, kTagNaturalLanguage, "attributes-natural-language", "en") &&
           AddStringAttr(out, kTagOperationAttributes, kTagUri, "printer-uri", printer_uri) &&
           AddIntAttr(out, kTagOperationAttributes, kTagInteger, "job-id", job_id);
}

void UvcPrinterIppSelfTest()
{
    if (!SelfTestUvc())
    {
        arch::SerialWrite("[uvc-printer-ipp-selftest] FAIL (uvc)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x200Au);
        return;
    }
    if (!SelfTestUsbPrinter())
    {
        arch::SerialWrite("[uvc-printer-ipp-selftest] FAIL (usb-printer)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x200Au);
        return;
    }
    if (!SelfTestIpp())
    {
        arch::SerialWrite("[uvc-printer-ipp-selftest] FAIL (ipp)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x200Au);
        return;
    }
    arch::SerialWrite("[uvc-printer-ipp-selftest] PASS "
                      "(UVC 1.1/1.5 VC+VS+probe/commit+hdr + USB Printer 1284/status/queue + IPP v1.1/2.0)\n");
}

} // namespace duetos::net::ipp
