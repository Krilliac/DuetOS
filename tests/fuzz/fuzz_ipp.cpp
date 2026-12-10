// libFuzzer harness for the IPP / Print Spooler / UVC / USB Printer parsers:
//   - kernel/net/ipp.cpp                 (RFC 8010 / 8011 IPP wire codec)
//   - kernel/net/print_spooler.cpp       (PrintSpooler::HandleIppRequest + UvcFrameRing)
//   - kernel/drivers/usb/uvc.cpp         (UVC 1.1/1.5 descriptors, Probe/Commit, payload hdr)
//   - kernel/drivers/usb/usb_printer.cpp (USB Printer Class 0x07 descriptors + IEEE 1284 ID)
//
// Byte 0 selects the entry point / state-machine mode (0..7) so the seed
// generator can drive every parser directly from cycle 1 while libFuzzer
// mutates cross-mode payloads freely. Inputs are capped at 8192 bytes.

#include "debug/probes.h"
#include "drivers/usb/usb_printer.h"
#include "drivers/usb/uvc.h"
#include "net/ipp.h"
#include "net/print_spooler.h"

#include <cstddef>
#include <cstdint>

// ipp.cpp and print_spooler.cpp fire KBP_PROBE_V only inside their boot
// self-tests (never called by the harness); satisfy the link with a no-op.
namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace
{

using namespace duetos;
namespace ipp = duetos::net::ipp;
namespace spooler = duetos::net::spooler;
namespace uvc = duetos::drivers::usb::uvc;
namespace printer = duetos::drivers::usb::printer;

constexpr usize kMaxFuzzInputBytes = 8192u;

// Keep large tables in static storage (never on the stack).
spooler::PrintSpooler g_spooler{};
spooler::UvcFrameRing g_uvc_ring{};
ipp::IppMessage g_ipp_msg{};
ipp::IppMessage g_ipp_rsp{};
uvc::UvcDescriptorInfo g_uvc_desc{};
printer::UsbPrinterSession g_printer_session{};
u8 g_wire_out[1024]{};
u8 g_frame_out[spooler::kUvcMaxFrameBytes]{};

struct FuzzSinkState
{
    u32 calls;
    u8 toggle_mask;
};

bool FuzzSinkWrite(void* ctx, u32, u8, const printer::UsbPrintChunk* chunk)
{
    auto* st = static_cast<FuzzSinkState*>(ctx);
    if (st == nullptr || chunk == nullptr)
    {
        return false;
    }
    const u32 c = st->calls++;
    // Occasionally exercise sink backpressure deterministically from fuzz bits.
    if (st->toggle_mask != 0u && ((c & 0x03u) == static_cast<u32>(st->toggle_mask & 0x03u)))
    {
        return false;
    }
    return true;
}

void InitSpoolerWithDefaultPrinter(const printer::Ieee1284DeviceId* dev_id, u8 status_byte, FuzzSinkState* sink)
{
    g_spooler.Reset();
    printer::UsbPrinterDescriptorInfo desc{};
    desc.valid = true;
    desc.config_value = 1u;
    desc.interface_num = 0u;
    desc.alt_setting = 1u;
    desc.protocol = printer::kProtoBidirectional;
    desc.ep_bulk_out = 0x02u;
    desc.ep_bulk_out_mps = 64u;
    desc.ep_bulk_in = 0x81u;
    desc.ep_bulk_in_mps = 64u;
    (void)g_spooler.AttachPrinter(0u, 1u, desc, dev_id, "ipp://duetos.local:631/ipp/print");
    (void)g_spooler.UpdatePrinterPortStatus(0u, status_byte);
    g_spooler.SetSinkOps(spooler::SpoolerSinkOps{&FuzzSinkWrite, sink});
}

void FuzzIppDecode(const u8* buf, usize len)
{
    if (!ipp::Decode(buf, len, &g_ipp_msg))
    {
        return;
    }

    char str_buf[80]{};
    i32 int_val = 0;
    bool bool_val = false;
    for (u8 i = 0u; i < g_ipp_msg.attr_count && i < ipp::kMaxAttributes; ++i)
    {
        const ipp::IppAttribute& a = g_ipp_msg.attrs[i];
        (void)ipp::AttrAsInt(a, &int_val);
        (void)ipp::AttrAsBool(a, &bool_val);
        (void)ipp::AttrAsString(a, str_buf, sizeof(str_buf));
    }
    (void)ipp::FindAttr(g_ipp_msg, ipp::kTagOperationAttributes, "printer-uri");
    (void)ipp::FindAttr(g_ipp_msg, ipp::kTagJobAttributes, "copies");

    const u8* doc = (g_ipp_msg.document_length > 0u) ? (buf + g_ipp_msg.document_offset) : nullptr;
    usize written = 0u;
    (void)ipp::Encode(g_ipp_msg, doc, g_ipp_msg.document_length, g_wire_out, sizeof(g_wire_out), &written);
}

void FuzzSpoolerSingle(const u8* buf, usize len)
{
    FuzzSinkState sink{0u, 0u};
    const u8 ready_status = static_cast<u8>(printer::kPortStatusSelected | printer::kPortStatusNotError);
    InitSpoolerWithDefaultPrinter(nullptr, ready_status, &sink);

    usize rsp_len = 0u;
    if (g_spooler.HandleIppRequest(buf, len, g_wire_out, sizeof(g_wire_out), &rsp_len) && rsp_len > 0u)
    {
        (void)ipp::Decode(g_wire_out, rsp_len, &g_ipp_rsp);
    }
    (void)g_spooler.Pump(8u);
    (void)g_spooler.GetStats();
}

void FuzzSpoolerStream(const u8* buf, usize len)
{
    if (len < 2u)
    {
        return;
    }
    const u8 init_status = buf[0];
    FuzzSinkState sink{0u, buf[1]};
    InitSpoolerWithDefaultPrinter(nullptr, init_status, &sink);

    usize off = 2u;
    for (u32 step = 0u; step < 8u && off + 2u <= len; ++step)
    {
        const u16 chunk_len = static_cast<u16>(static_cast<u16>(buf[off]) | (static_cast<u16>(buf[off + 1u]) << 8u));
        off += 2u;
        const usize avail = len - off;
        const usize take = (static_cast<usize>(chunk_len) <= avail) ? static_cast<usize>(chunk_len) : avail;

        usize rsp_len = 0u;
        if (g_spooler.HandleIppRequest(buf + off, take, g_wire_out, sizeof(g_wire_out), &rsp_len) && rsp_len > 0u)
        {
            (void)ipp::Decode(g_wire_out, rsp_len, &g_ipp_rsp);
        }
        off += take;

        // Interleave pump, port status toggles, and soft reset deterministically.
        (void)g_spooler.Pump(2u);
        if ((step & 0x03u) == 2u)
        {
            (void)g_spooler.UpdatePrinterPortStatus(
                0u, static_cast<u8>(printer::kPortStatusSelected | printer::kPortStatusNotError));
        }
        else if ((step & 0x03u) == 3u)
        {
            (void)g_spooler.SoftResetPrinter(0u);
        }
    }
    (void)g_spooler.Pump(16u);
    (void)g_spooler.GetStats();
}

void FuzzUvcPayloadAndRing(const u8* buf, usize len)
{
    g_uvc_ring.Reset();

    // Direct single-packet header parse + ingest.
    uvc::UvcPayloadHeader hdr{};
    if (uvc::ParsePayloadHeader(buf, len, &hdr))
    {
        (void)g_uvc_ring.IngestPacket(buf, len);
    }

    // Length-prefixed multi-packet stream: [u16 LE pkt_len][pkt bytes]...
    g_uvc_ring.Reset();
    usize off = 0u;
    for (u32 n = 0u; n < 16u && off + 2u <= len; ++n)
    {
        const u16 pkt_len = static_cast<u16>(static_cast<u16>(buf[off]) | (static_cast<u16>(buf[off + 1u]) << 8u));
        off += 2u;
        const usize avail = len - off;
        const usize take = (static_cast<usize>(pkt_len) <= avail) ? static_cast<usize>(pkt_len) : avail;
        (void)g_uvc_ring.IngestPacket(buf + off, take);
        off += take;
    }

    spooler::UvcFrameMeta meta{};
    while (g_uvc_ring.PopFrame(g_frame_out, sizeof(g_frame_out), &meta))
    {
    }
    (void)g_uvc_ring.GetStats();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0u || size > static_cast<size_t>(kMaxFuzzInputBytes))
    {
        return 0;
    }

    const u8 sel = static_cast<u8>(data[0] & 0x07u);
    const auto* buf = reinterpret_cast<const u8*>(data + 1u);
    const usize len = static_cast<usize>(size - 1u);

    switch (sel)
    {
    case 0u:
        FuzzIppDecode(buf, len);
        break;
    case 1u:
        FuzzSpoolerSingle(buf, len);
        break;
    case 2u:
        FuzzSpoolerStream(buf, len);
        break;
    case 3u:
        (void)uvc::ParseConfigDescriptor(buf, len, &g_uvc_desc);
        break;
    case 4u:
    {
        uvc::UvcProbeCommitControl ctrl{};
        if (uvc::DecodeProbeCommit(buf, len, &ctrl))
        {
            u8 reenc[48]{};
            usize written = 0u;
            (void)uvc::EncodeProbeCommit(ctrl, static_cast<usize>(ctrl.wire_size), reenc, sizeof(reenc), &written);
        }
        break;
    }
    case 5u:
        FuzzUvcPayloadAndRing(buf, len);
        break;
    case 6u:
    {
        printer::UsbPrinterDescriptorInfo pinfo{};
        if (printer::ParseConfigDescriptor(buf, len, &pinfo))
        {
            if (printer::SessionAttach(&g_printer_session, 1u, pinfo))
            {
                if (len > 0u)
                {
                    (void)printer::SessionUpdatePortStatus(&g_printer_session, buf[0]);
                    (void)printer::SessionIngestBackchannel(&g_printer_session, buf, len);
                }
                u32 chunks = 0u;
                (void)printer::SessionEnqueueJobData(&g_printer_session, 1u, buf, (len > 256u) ? 256u : len, true,
                                                     &chunks);
                printer::UsbPrintChunk out_chunk{};
                (void)printer::SessionDequeueChunk(&g_printer_session, &out_chunk);
                printer::SessionDetach(&g_printer_session);
            }
        }
        break;
    }
    case 7u:
    default:
    {
        printer::Ieee1284DeviceId dev_id{};
        if (printer::ParseIeee1284DeviceId(buf, len, &dev_id))
        {
            FuzzSinkState sink{0u, 0u};
            const u8 ready_status = static_cast<u8>(printer::kPortStatusSelected | printer::kPortStatusNotError);
            InitSpoolerWithDefaultPrinter(&dev_id, ready_status, &sink);
            if (ipp::BuildGetPrinterAttributes(&g_ipp_msg, ipp::kVersionMajor2, ipp::kVersionMinor0, 1u,
                                               "ipp://duetos.local:631/ipp/print"))
            {
                u8 req_wire[256]{};
                usize req_len = 0u;
                usize rsp_len = 0u;
                if (ipp::Encode(g_ipp_msg, nullptr, 0u, req_wire, sizeof(req_wire), &req_len))
                {
                    (void)g_spooler.HandleIppRequest(req_wire, req_len, g_wire_out, sizeof(g_wire_out), &rsp_len);
                }
            }
        }
        break;
    }
    }

    return 0;
}
