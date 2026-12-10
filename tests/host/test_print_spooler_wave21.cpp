// Hosted unit tests for Wave 21 Track 10:
//   1. Multi-Job IPP v1.1/2.0 Print Spooler (`PrintSpooler` + spinlock wrappers):
//      - Get-Printer-Attributes (idle/processing/stopped, none/media-empty/offline,
//        IEEE 1284 printer-name / make-and-model)
//      - Validate-Job (valid + unsupported document-format rejection)
//      - Print-Job + Get-Job-Attributes + Get-Jobs + SpoolerPump chunk delivery
//      - Create-Job + multi-part Send-Document + Cancel-Job + state transitions
//      - 16-job capacity enforcement, slot reclamation, multi-printer URI routing
//   2. USB Printer paper-empty pause/resume, sink backpressure retry, and
//      USB SOFT_RESET recovery without losing or duplicating bytes.
//   3. UVC Frame-Buffer Ring (`UvcFrameRing`): multi-packet reassembly (EOF &
//      FID toggle), error frame drop, oversized (> 4096 B) frame drop without
//      corrupting prior frames, and 4-slot ring wrap.
//   4. Malformed IPP / UVC / IEEE 1284 rejection.
//   5. `PrintSpoolerSelfTest()` PASS verification in `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/usb/usb_printer.h"
#include "drivers/usb/uvc.h"
#include "net/ipp.h"
#include "net/print_spooler.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
namespace ipp = duetos::net::ipp;
namespace spooler = duetos::net::spooler;
namespace printer = duetos::drivers::usb::printer;
namespace uvc = duetos::drivers::usb::uvc;

// Keep large tables out of stack frames (mirrors kernel BSS usage).
spooler::PrintSpooler g_test_spooler{};
spooler::UvcFrameRing g_test_ring{};

struct RecordingSink
{
    u32 printer_filter;
    bool use_filter;
    u32 fail_next_count;
    u32 chunks_accepted;
    u32 last_job_id;
    bool saw_final_chunk;
    std::vector<u8> bytes;
};

bool RecordingSinkWrite(void* ctx, u32 printer_idx, u8, const printer::UsbPrintChunk* chunk)
{
    auto* s = static_cast<RecordingSink*>(ctx);
    if (s == nullptr || chunk == nullptr)
    {
        return false;
    }
    if (s->fail_next_count > 0u)
    {
        --s->fail_next_count;
        return false;
    }
    if (!s->use_filter || s->printer_filter == printer_idx)
    {
        s->bytes.insert(s->bytes.end(), chunk->data, chunk->data + chunk->length);
        ++s->chunks_accepted;
        s->last_job_id = chunk->job_id;
        if (chunk->final_chunk)
        {
            s->saw_final_chunk = true;
        }
    }
    return true;
}

printer::UsbPrinterDescriptorInfo MakeBidiPrinterDesc()
{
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
    return desc;
}

printer::Ieee1284DeviceId MakeSampleDeviceId()
{
    const std::string body = "MFG:DuetPrint;MDL:LaserJet 9000;CMD:PCL5,PDF;CLS:PRINTER;DES:Reference Laser;";
    std::vector<u8> wire(2u + body.size());
    const u16 len16 = static_cast<u16>(wire.size());
    wire[0] = static_cast<u8>((len16 >> 8u) & 0xFFu);
    wire[1] = static_cast<u8>(len16 & 0xFFu);
    std::memcpy(wire.data() + 2u, body.data(), body.size());

    printer::Ieee1284DeviceId dev_id{};
    const bool ok = printer::ParseIeee1284DeviceId(wire.data(), static_cast<usize>(wire.size()), &dev_id);
    EXPECT_TRUE(ok);
    return dev_id;
}

bool SendIpp(spooler::PrintSpooler& sp, const ipp::IppMessage& req, const u8* doc, usize doc_len,
             ipp::IppMessage* out_rsp)
{
    std::vector<u8> req_wire(static_cast<size_t>(doc_len) + 512u);
    usize req_written = 0u;
    if (!ipp::Encode(req, doc, doc_len, req_wire.data(), static_cast<usize>(req_wire.size()), &req_written))
    {
        return false;
    }

    u8 rsp_wire[1024] = {};
    usize rsp_written = 0u;
    if (!sp.HandleIppRequest(req_wire.data(), req_written, rsp_wire, sizeof(rsp_wire), &rsp_written))
    {
        return false;
    }
    return ipp::Decode(rsp_wire, rsp_written, out_rsp);
}

// ===========================================================================
// 1. Get-Printer-Attributes (states + reasons + 1284) & Validate-Job
// ===========================================================================
void TestPrinterAttributesAndValidateJob()
{
    g_test_spooler.Reset();
    const char* uri = "ipp://duetos.local:631/ipp/print";

    // Detached printer reports stopped + offline + not accepting.
    {
        ipp::IppMessage req{};
        ipp::IppMessage rsp{};
        EXPECT_TRUE(ipp::BuildGetPrinterAttributes(&req, ipp::kVersionMajor2, ipp::kVersionMinor0, 1u, uri));
        EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
        EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);

        const ipp::IppAttribute* st = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-state");
        const ipp::IppAttribute* rs = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-state-reasons");
        const ipp::IppAttribute* ac = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-is-accepting-jobs");
        EXPECT_TRUE(st != nullptr);
        EXPECT_TRUE(rs != nullptr);
        EXPECT_TRUE(ac != nullptr);
        if (st != nullptr && rs != nullptr && ac != nullptr)
        {
            i32 state_val = 0;
            bool acc_val = true;
            char reason[32] = {};
            EXPECT_TRUE(ipp::AttrAsInt(*st, &state_val));
            EXPECT_EQ(state_val, spooler::kPrinterStateStopped);
            EXPECT_TRUE(ipp::AttrAsString(*rs, reason, sizeof(reason)));
            EXPECT_STREQ(reason, "offline");
            EXPECT_TRUE(ipp::AttrAsBool(*ac, &acc_val));
            EXPECT_FALSE(acc_val);
        }

        // Validate-Job on detached printer returns NotAcceptingJobs.
        EXPECT_TRUE(spooler::BuildValidateJob(&req, 2u, 0u, 2u, uri, "doc.pdf", "application/pdf", 1));
        EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
        EXPECT_EQ(rsp.code, spooler::kStatusServerErrorNotAcceptingJobs);
    }

    // Attach printer with IEEE 1284 Device ID.
    const printer::UsbPrinterDescriptorInfo desc = MakeBidiPrinterDesc();
    const printer::Ieee1284DeviceId dev_id = MakeSampleDeviceId();
    EXPECT_TRUE(g_test_spooler.AttachPrinter(0u, 1u, desc, &dev_id, uri));

    {
        ipp::IppMessage req{};
        ipp::IppMessage rsp{};
        EXPECT_TRUE(ipp::BuildGetPrinterAttributes(&req, 2u, 0u, 3u, uri));
        EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
        EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);

        const ipp::IppAttribute* st = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-state");
        const ipp::IppAttribute* rs = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-state-reasons");
        const ipp::IppAttribute* mm = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-make-and-model");
        const ipp::IppAttribute* nm = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-name");
        const ipp::IppAttribute* ac = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-is-accepting-jobs");
        EXPECT_TRUE(st != nullptr && rs != nullptr && mm != nullptr && nm != nullptr && ac != nullptr);
        if (st != nullptr && rs != nullptr && mm != nullptr && nm != nullptr && ac != nullptr)
        {
            i32 state_val = 0;
            bool acc_val = false;
            char buf[68] = {};
            EXPECT_TRUE(ipp::AttrAsInt(*st, &state_val));
            EXPECT_EQ(state_val, spooler::kPrinterStateIdle);
            EXPECT_TRUE(ipp::AttrAsString(*rs, buf, sizeof(buf)));
            EXPECT_STREQ(buf, "none");
            EXPECT_TRUE(ipp::AttrAsString(*nm, buf, sizeof(buf)));
            EXPECT_STREQ(buf, "LaserJet 9000");
            EXPECT_TRUE(ipp::AttrAsString(*mm, buf, sizeof(buf)));
            EXPECT_STREQ(buf, "DuetPrint LaserJet 9000");
            EXPECT_TRUE(ipp::AttrAsBool(*ac, &acc_val));
            EXPECT_TRUE(acc_val);
        }

        // Validate-Job: valid format passes without creating any job.
        EXPECT_TRUE(spooler::BuildValidateJob(&req, 2u, 0u, 4u, uri, "spec.pdf", "application/pdf", 2));
        EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
        EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
        EXPECT_EQ(g_test_spooler.GetStats().jobs_submitted, 0u);

        // Validate-Job: unsupported MIME type rejected.
        EXPECT_TRUE(spooler::BuildValidateJob(&req, 2u, 0u, 5u, uri, "bad.bin", "application/x-unknown-fmt", 1));
        EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
        EXPECT_EQ(rsp.code, ipp::kStatusClientErrorDocumentFormatNotSupported);
    }
}

// ===========================================================================
// 2. Full IPP Print-Job + Create-Job/Send-Document + Cancel-Job + Get-Jobs
// ===========================================================================
void TestIppFullLifecycle()
{
    g_test_spooler.Reset();
    const char* uri = "ipp://duetos.local:631/ipp/print";
    const printer::UsbPrinterDescriptorInfo desc = MakeBidiPrinterDesc();
    EXPECT_TRUE(g_test_spooler.AttachPrinter(0u, 1u, desc, nullptr, uri));

    RecordingSink sink{0u, false, 0u, 0u, 0u, false, {}};
    g_test_spooler.SetSinkOps(spooler::SpoolerSinkOps{&RecordingSinkWrite, &sink});

    // Print-Job (200 bytes -> 4 chunks: 64 + 64 + 64 + 8).
    std::vector<u8> pdf_doc(200u);
    for (size_t i = 0u; i < pdf_doc.size(); ++i)
    {
        pdf_doc[i] = static_cast<u8>((i * 13u + 5u) & 0xFFu);
    }

    ipp::IppMessage req{};
    ipp::IppMessage rsp{};
    EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 10u, uri, "quarterly.pdf", "application/pdf", 2));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, pdf_doc.data(), static_cast<usize>(pdf_doc.size()), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);

    i32 job1_id = 0;
    const ipp::IppAttribute* jid = ipp::FindAttr(rsp, ipp::kTagJobAttributes, "job-id");
    EXPECT_TRUE(jid != nullptr && ipp::AttrAsInt(*jid, &job1_id));
    EXPECT_EQ(job1_id, 1);

    // Get-Job-Attributes before pumping.
    EXPECT_TRUE(ipp::BuildGetJobAttributes(&req, 2u, 0u, 11u, uri, job1_id));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    const ipp::IppAttribute* jname = ipp::FindAttr(rsp, ipp::kTagJobAttributes, "job-name");
    char name_buf[64] = {};
    EXPECT_TRUE(jname != nullptr && ipp::AttrAsString(*jname, name_buf, sizeof(name_buf)));
    EXPECT_STREQ(name_buf, "quarterly.pdf");

    // Pump all 4 chunks of job 1 to completion.
    EXPECT_EQ(g_test_spooler.Pump(8u), 4u);
    EXPECT_EQ(sink.chunks_accepted, 4u);
    EXPECT_TRUE(sink.saw_final_chunk);
    EXPECT_EQ(sink.bytes.size(), pdf_doc.size());
    EXPECT_EQ(std::memcmp(sink.bytes.data(), pdf_doc.data(), pdf_doc.size()), 0);

    spooler::SpoolJobInfo info{};
    EXPECT_TRUE(g_test_spooler.GetJobInfo(static_cast<u32>(job1_id), &info));
    EXPECT_EQ(info.state, spooler::JobState::Completed);
    EXPECT_EQ(info.delivered_bytes, 200u);
    EXPECT_EQ(info.chunks_delivered, 4u);

    // Create-Job (job 2) + two Send-Document requests (last=false, then last=true).
    EXPECT_TRUE(spooler::BuildCreateJob(&req, 1u, 1u, 12u, uri, "multipart.txt", "text/plain", 1));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    i32 job2_id = 0;
    jid = ipp::FindAttr(rsp, ipp::kTagJobAttributes, "job-id");
    EXPECT_TRUE(jid != nullptr && ipp::AttrAsInt(*jid, &job2_id));
    EXPECT_EQ(job2_id, 2);

    // Job 2 is PendingHeld until last-document=true; pumping produces nothing.
    EXPECT_EQ(g_test_spooler.Pump(4u), 0u);

    const char* part1 = "Part-One-Data:";
    const char* part2 = "Part-Two-Final!";
    EXPECT_TRUE(spooler::BuildSendDocument(&req, 1u, 1u, 13u, uri, job2_id, "text/plain", false));
    EXPECT_TRUE(
        SendIpp(g_test_spooler, req, reinterpret_cast<const u8*>(part1), static_cast<usize>(std::strlen(part1)), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    EXPECT_EQ(g_test_spooler.Pump(4u), 0u);

    EXPECT_TRUE(spooler::BuildSendDocument(&req, 1u, 1u, 14u, uri, job2_id, "text/plain", true));
    EXPECT_TRUE(
        SendIpp(g_test_spooler, req, reinterpret_cast<const u8*>(part2), static_cast<usize>(std::strlen(part2)), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);

    // Sending another document after last-document=true returns NotPossible.
    EXPECT_TRUE(spooler::BuildSendDocument(&req, 1u, 1u, 15u, uri, job2_id, "text/plain", true));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, reinterpret_cast<const u8*>("extra"), 5u, &rsp));
    EXPECT_EQ(rsp.code, spooler::kStatusClientErrorNotPossible);

    // Submit job 3 via Print-Job, then cancel job 3 before pumping.
    const char* canceled_doc = "NEVER PRINT THIS";
    EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 16u, uri, "cancelme.txt", "text/plain", 1));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, reinterpret_cast<const u8*>(canceled_doc),
                        static_cast<usize>(std::strlen(canceled_doc)), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    i32 job3_id = 0;
    jid = ipp::FindAttr(rsp, ipp::kTagJobAttributes, "job-id");
    EXPECT_TRUE(jid != nullptr && ipp::AttrAsInt(*jid, &job3_id));
    EXPECT_EQ(job3_id, 3);

    // Get-Jobs ("not-completed") sees jobs 2 and 3.
    EXPECT_TRUE(spooler::BuildGetJobs(&req, 2u, 0u, 17u, uri, "not-completed", 5));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    u32 job_id_attrs = 0u;
    for (u8 i = 0u; i < rsp.attr_count; ++i)
    {
        if (rsp.attrs[i].group_tag == ipp::kTagJobAttributes && std::strcmp(rsp.attrs[i].name, "job-id") == 0)
        {
            ++job_id_attrs;
        }
    }
    EXPECT_EQ(job_id_attrs, 2u);

    // Cancel job 3 -> Ok; second cancel -> NotPossible; unknown id -> NotFound.
    EXPECT_TRUE(ipp::BuildCancelJob(&req, 2u, 0u, 18u, uri, job3_id));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);

    EXPECT_TRUE(ipp::BuildCancelJob(&req, 2u, 0u, 19u, uri, job3_id));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    EXPECT_EQ(rsp.code, spooler::kStatusClientErrorNotPossible);

    EXPECT_TRUE(ipp::BuildCancelJob(&req, 2u, 0u, 20u, uri, 9999));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusClientErrorNotFound);

    // Pump job 2 -> exact concatenated bytes; canceled job 3 delivers nothing.
    sink.bytes.clear();
    sink.chunks_accepted = 0u;
    sink.saw_final_chunk = false;
    EXPECT_EQ(g_test_spooler.Pump(8u), 1u);
    const std::string expected_j2 = std::string(part1) + std::string(part2);
    EXPECT_EQ(sink.bytes.size(), expected_j2.size());
    EXPECT_EQ(std::memcmp(sink.bytes.data(), expected_j2.data(), expected_j2.size()), 0);
    EXPECT_EQ(g_test_spooler.Pump(4u), 0u);

    // Get-Jobs ("completed") sees jobs 1, 2, 3 (all terminal).
    EXPECT_TRUE(spooler::BuildGetJobs(&req, 2u, 0u, 21u, uri, "completed", 5));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    job_id_attrs = 0u;
    for (u8 i = 0u; i < rsp.attr_count; ++i)
    {
        if (rsp.attrs[i].group_tag == ipp::kTagJobAttributes && std::strcmp(rsp.attrs[i].name, "job-id") == 0)
        {
            ++job_id_attrs;
        }
    }
    EXPECT_EQ(job_id_attrs, 3u);
}

// ===========================================================================
// 3. Paper-Empty Pause/Resume, Sink Backpressure, SOFT_RESET & 16-Job Limit
// ===========================================================================
void TestPaperEmptySoftResetAndCapacity()
{
    g_test_spooler.Reset();
    const char* uri0 = "ipp://duetos.local:631/ipp/print";
    const char* uri1 = "ipp://duetos.local:631/ipp/print1";
    const printer::UsbPrinterDescriptorInfo desc = MakeBidiPrinterDesc();
    EXPECT_TRUE(g_test_spooler.AttachPrinter(0u, 1u, desc, nullptr, uri0));
    EXPECT_TRUE(g_test_spooler.AttachPrinter(1u, 2u, desc, nullptr, uri1));

    RecordingSink sink{0u, true, 0u, 0u, 0u, false, {}};
    g_test_spooler.SetSinkOps(spooler::SpoolerSinkOps{&RecordingSinkWrite, &sink});

    // Submit 160-byte job (3 chunks: 64 + 64 + 32).
    std::vector<u8> doc(160u);
    for (size_t i = 0u; i < doc.size(); ++i)
    {
        doc[i] = static_cast<u8>((i * 5u + 11u) & 0xFFu);
    }

    ipp::IppMessage req{};
    ipp::IppMessage rsp{};
    EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 30u, uri0, "pause.bin", "application/octet-stream", 1));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, doc.data(), static_cast<usize>(doc.size()), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);

    // Pump 1 chunk (64 B).
    EXPECT_EQ(g_test_spooler.Pump(1u), 1u);
    EXPECT_EQ(sink.bytes.size(), 64u);

    // Paper-empty event -> printer-state=stopped, reason=media-empty, Pump returns 0, job held cleanly.
    EXPECT_TRUE(g_test_spooler.UpdatePrinterPortStatus(
        0u,
        static_cast<u8>(printer::kPortStatusPaperEmpty | printer::kPortStatusSelected | printer::kPortStatusNotError)));
    EXPECT_EQ(g_test_spooler.Pump(4u), 0u);
    EXPECT_EQ(sink.bytes.size(), 64u);

    spooler::SpoolJobInfo info{};
    EXPECT_TRUE(g_test_spooler.GetJobInfo(1u, &info));
    EXPECT_EQ(info.state, spooler::JobState::ProcessingStopped);

    EXPECT_TRUE(ipp::BuildGetPrinterAttributes(&req, 2u, 0u, 31u, uri0));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, nullptr, 0u, &rsp));
    const ipp::IppAttribute* rs = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-state-reasons");
    char reason_buf[32] = {};
    EXPECT_TRUE(rs != nullptr && ipp::AttrAsString(*rs, reason_buf, sizeof(reason_buf)));
    EXPECT_STREQ(reason_buf, "media-empty");

    // Reload paper + inject 1 transient sink backpressure event -> zero data lost!
    EXPECT_TRUE(g_test_spooler.UpdatePrinterPortStatus(
        0u, static_cast<u8>(printer::kPortStatusSelected | printer::kPortStatusNotError)));
    sink.fail_next_count = 1u;
    EXPECT_EQ(g_test_spooler.Pump(4u), 0u); // Stalled on chunk 1, retained in pending_chunk
    EXPECT_EQ(g_test_spooler.GetStats().sink_backpressure_events, 1u);

    // Next pump delivers chunk 1 (64 B) + chunk 2 (32 B) = exact 160 bytes!
    EXPECT_EQ(g_test_spooler.Pump(4u), 2u);
    EXPECT_EQ(sink.bytes.size(), doc.size());
    EXPECT_EQ(std::memcmp(sink.bytes.data(), doc.data(), doc.size()), 0);
    EXPECT_TRUE(g_test_spooler.GetJobInfo(1u, &info));
    EXPECT_EQ(info.state, spooler::JobState::Completed);

    // USB SOFT_RESET recovery: deliver 1 chunk, inject hardware error (0x00),
    // SoftResetPrinter(0) flushes USB FIFO + rewinds staged_offset to delivered_bytes,
    // then Pump completes remaining 96 bytes with zero loss or duplication.
    sink.bytes.clear();
    sink.chunks_accepted = 0u;
    EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 32u, uri0, "reset.bin", "application/octet-stream", 1));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, doc.data(), static_cast<usize>(doc.size()), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    EXPECT_EQ(g_test_spooler.Pump(1u), 1u);
    EXPECT_EQ(sink.bytes.size(), 64u);

    EXPECT_TRUE(g_test_spooler.UpdatePrinterPortStatus(0u, 0x00u));
    EXPECT_EQ(g_test_spooler.Pump(2u), 0u);
    EXPECT_TRUE(g_test_spooler.SoftResetPrinter(0u));
    EXPECT_EQ(g_test_spooler.GetStats().soft_resets, 1u);
    EXPECT_EQ(g_test_spooler.Pump(4u), 2u);
    EXPECT_EQ(sink.bytes.size(), doc.size());
    EXPECT_EQ(std::memcmp(sink.bytes.data(), doc.data(), doc.size()), 0);

    // 16-job capacity limit & slot reclamation (routed to printer 1 via uri1).
    g_test_spooler.Reset();
    EXPECT_TRUE(g_test_spooler.AttachPrinter(0u, 1u, desc, nullptr, uri0));
    EXPECT_TRUE(g_test_spooler.AttachPrinter(1u, 2u, desc, nullptr, uri1));

    const u8 tiny[4] = {1u, 2u, 3u, 4u};
    for (u32 n = 0u; n < spooler::kSpoolerMaxJobs; ++n)
    {
        EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 100u + n, (n & 1u) ? uri1 : uri0, "bulk", "text/plain", 1));
        EXPECT_TRUE(SendIpp(g_test_spooler, req, tiny, sizeof(tiny), &rsp));
        EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
    }
    // 17th active non-terminal job rejected with ServerErrorBusy.
    EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 200u, uri0, "overflow", "text/plain", 1));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, tiny, sizeof(tiny), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusServerErrorBusy);

    // Cancel job 1 -> frees a terminal slot for reclamation; 17th now succeeds!
    EXPECT_TRUE(g_test_spooler.CancelJob(1u));
    EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 201u, uri0, "reclaimed", "text/plain", 1));
    EXPECT_TRUE(SendIpp(g_test_spooler, req, tiny, sizeof(tiny), &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);
}

// ===========================================================================
// 4. UVC Multi-Packet Frame Ring Reassembly + Error/Oversize Drop + Wrap
// ===========================================================================
void TestUvcFrameRing()
{
    g_test_ring.Reset();

    // Frame 1: 3 packets (FID=0, PTS+SCR on pkt 0, continuation pkt 1, EOF pkt 2 -> 24 B).
    const u8 f1_p0[20] = {
        0x0Cu, static_cast<u8>(uvc::kPayloadHdrPts | uvc::kPayloadHdrScr | uvc::kPayloadHdrEoh),
        0x78u, 0x56u,
        0x34u,
        0x12u, // PTS = 0x12345678
        0x10u, 0x20u,
        0x30u, 0x40u,
        0x55u,
        0x01u, // SCR STC = 0x40302010, SOF = 0x0155
        0xA0u, 0xA1u,
        0xA2u, 0xA3u,
        0xA4u, 0xA5u,
        0xA6u, 0xA7u,
    };
    const u8 f1_p1[10] = {0x02u, uvc::kPayloadHdrEoh, 0xA8u, 0xA9u, 0xAAu, 0xABu, 0xACu, 0xADu, 0xAEu, 0xAFu};
    const u8 f1_p2[10] = {0x02u, static_cast<u8>(uvc::kPayloadHdrEof | uvc::kPayloadHdrEoh),
                          0xB0u, 0xB1u,
                          0xB2u, 0xB3u,
                          0xB4u, 0xB5u,
                          0xB6u, 0xB7u};

    EXPECT_TRUE(g_test_ring.IngestPacket(f1_p0, sizeof(f1_p0)));
    EXPECT_TRUE(g_test_ring.IngestPacket(f1_p1, sizeof(f1_p1)));
    EXPECT_TRUE(g_test_ring.IngestPacket(f1_p2, sizeof(f1_p2)));
    EXPECT_EQ(g_test_ring.GetStats().queued_frames, 1u);

    // Frame 2: starts clean (FID=1), then second packet sets ERR (no EOF) ->
    // Frame 3 (FID=0) triggers FID toggle which drops errored Frame 2 cleanly
    // WITHOUT corrupting Frame 1!
    const u8 f2_p0[8] = {0x02u, static_cast<u8>(uvc::kPayloadHdrFid | uvc::kPayloadHdrEoh), 1u, 2u, 3u, 4u, 5u, 6u};
    const u8 f2_p1_err[6] = {0x02u, static_cast<u8>(uvc::kPayloadHdrFid | uvc::kPayloadHdrErr | uvc::kPayloadHdrEoh),
                             0xEEu, 0xEEu,
                             0xEEu, 0xEEu};
    const u8 f3_p0[8] = {0x02u, uvc::kPayloadHdrEoh, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u};
    const u8 f4_p0[6] = {0x02u, static_cast<u8>(uvc::kPayloadHdrFid | uvc::kPayloadHdrEof | uvc::kPayloadHdrEoh),
                         0x77u, 0x88u,
                         0x99u, 0xAAu};

    EXPECT_TRUE(g_test_ring.IngestPacket(f2_p0, sizeof(f2_p0)));
    EXPECT_FALSE(g_test_ring.IngestPacket(f2_p1_err, sizeof(f2_p1_err)));
    EXPECT_TRUE(g_test_ring.IngestPacket(f3_p0, sizeof(f3_p0))); // FID toggle drops Frame 2
    EXPECT_TRUE(g_test_ring.IngestPacket(f4_p0, sizeof(f4_p0))); // FID toggle commits Frame 3, EOF commits Frame 4

    spooler::UvcRingStats st = g_test_ring.GetStats();
    EXPECT_EQ(st.frames_dropped_error, 1u);
    EXPECT_EQ(st.frames_completed, 3u);
    EXPECT_EQ(st.queued_frames, 3u);

    // Oversized frame (> 4096 B across two 2500 B packets) must be dropped cleanly
    // without touching the 3 valid frames already in the ring!
    std::vector<u8> big_pkt(2u + 2500u, 0xCCu);
    big_pkt[0] = 0x02u;
    big_pkt[1] = uvc::kPayloadHdrEoh; // FID=0
    EXPECT_TRUE(g_test_ring.IngestPacket(big_pkt.data(), static_cast<usize>(big_pkt.size())));
    big_pkt[1] = static_cast<u8>(uvc::kPayloadHdrEof | uvc::kPayloadHdrEoh);
    EXPECT_FALSE(g_test_ring.IngestPacket(big_pkt.data(), static_cast<usize>(big_pkt.size())));

    st = g_test_ring.GetStats();
    EXPECT_EQ(st.frames_dropped_oversized, 1u);
    EXPECT_EQ(st.queued_frames, 3u);

    // PopFrame with undersized buffer fails without losing Frame 1.
    u8 small_buf[8] = {};
    spooler::UvcFrameMeta meta{};
    EXPECT_FALSE(g_test_ring.PopFrame(small_buf, sizeof(small_buf), &meta));
    EXPECT_EQ(g_test_ring.GetStats().queued_frames, 3u);

    // Pop Frame 1, Frame 3, Frame 4 and verify exact payloads & metadata.
    u8 out[64] = {};
    EXPECT_TRUE(g_test_ring.PopFrame(out, sizeof(out), &meta));
    EXPECT_EQ(meta.byte_length, 24u);
    EXPECT_TRUE(meta.has_pts);
    EXPECT_EQ(meta.pts, 0x12345678u);
    EXPECT_TRUE(meta.has_scr);
    EXPECT_EQ(meta.scr_stc, 0x40302010u);
    EXPECT_EQ(meta.scr_sof, 0x0155u);
    EXPECT_EQ(out[0], 0xA0u);
    EXPECT_EQ(out[8], 0xA8u);
    EXPECT_EQ(out[16], 0xB0u);
    EXPECT_EQ(out[23], 0xB7u);

    EXPECT_TRUE(g_test_ring.PopFrame(out, sizeof(out), &meta));
    EXPECT_EQ(meta.byte_length, 6u);
    EXPECT_EQ(out[0], 0x11u);
    EXPECT_EQ(out[5], 0x66u);

    EXPECT_TRUE(g_test_ring.PopFrame(out, sizeof(out), &meta));
    EXPECT_EQ(meta.byte_length, 4u);
    EXPECT_EQ(out[0], 0x77u);
    EXPECT_EQ(out[3], 0xAAu);
    EXPECT_FALSE(g_test_ring.PopFrame(out, sizeof(out), &meta));

    // Ring wrap test: push 6 frames into 4-slot ring -> oldest 2 overwritten, last 4 retained.
    g_test_ring.Reset();
    for (u8 idx = 0u; idx < 6u; ++idx)
    {
        const u8 fid_bit = static_cast<u8>((idx & 1u) ? uvc::kPayloadHdrFid : 0u);
        const u8 pkt[6] = {
            0x02u,
            static_cast<u8>(fid_bit | uvc::kPayloadHdrEof | uvc::kPayloadHdrEoh),
            static_cast<u8>(0x30u + idx),
            static_cast<u8>(0x40u + idx),
            static_cast<u8>(0x50u + idx),
            static_cast<u8>(0x60u + idx),
        };
        EXPECT_TRUE(g_test_ring.IngestPacket(pkt, sizeof(pkt)));
    }
    st = g_test_ring.GetStats();
    EXPECT_EQ(st.queued_frames, spooler::kUvcRingSlots);
    EXPECT_EQ(st.frames_overwritten, 2u);

    for (u8 expected = 2u; expected < 6u; ++expected)
    {
        EXPECT_TRUE(g_test_ring.PopFrame(out, sizeof(out), &meta));
        EXPECT_EQ(meta.byte_length, 4u);
        EXPECT_EQ(out[0], static_cast<u8>(0x30u + expected));
    }
    EXPECT_EQ(g_test_ring.GetStats().queued_frames, 0u);
}

// ===========================================================================
// 5. Malformed IPP / UVC / IEEE 1284 Rejection
// ===========================================================================
void TestMalformedRejection()
{
    g_test_spooler.Reset();
    const printer::UsbPrinterDescriptorInfo desc = MakeBidiPrinterDesc();
    EXPECT_TRUE(g_test_spooler.AttachPrinter(0u, 1u, desc, nullptr, "ipp://duetos.local:631/ipp/print"));

    u8 rsp_wire[256] = {};
    usize rsp_len = 0u;

    // Truncated / bad-version / zero-req-id IPP wire rejected cleanly.
    const u8 bad_short[4] = {0x02, 0x00, 0x00, 0x0B};
    const u8 bad_ver[9] = {0x03, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x03};
    const u8 bad_reqid[9] = {0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x00, 0x03};
    const u8 no_end[9] = {0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x01};
    EXPECT_FALSE(g_test_spooler.HandleIppRequest(nullptr, 10u, rsp_wire, sizeof(rsp_wire), &rsp_len));
    EXPECT_FALSE(g_test_spooler.HandleIppRequest(bad_short, sizeof(bad_short), rsp_wire, sizeof(rsp_wire), &rsp_len));
    EXPECT_FALSE(g_test_spooler.HandleIppRequest(bad_ver, sizeof(bad_ver), rsp_wire, sizeof(rsp_wire), &rsp_len));
    EXPECT_FALSE(g_test_spooler.HandleIppRequest(bad_reqid, sizeof(bad_reqid), rsp_wire, sizeof(rsp_wire), &rsp_len));
    EXPECT_FALSE(g_test_spooler.HandleIppRequest(no_end, sizeof(no_end), rsp_wire, sizeof(rsp_wire), &rsp_len));

    // Unknown IPP operation -> decodable RFC 8011 OperationNotSupported response.
    const u8 unknown_op[9] = {0x02, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x07, 0x03};
    EXPECT_TRUE(g_test_spooler.HandleIppRequest(unknown_op, sizeof(unknown_op), rsp_wire, sizeof(rsp_wire), &rsp_len));
    ipp::IppMessage rsp{};
    EXPECT_TRUE(ipp::Decode(rsp_wire, rsp_len, &rsp));
    EXPECT_EQ(rsp.code, spooler::kStatusServerErrorOperationNotSupported);

    // Missing mandatory operation attributes -> BadRequest response.
    const u8 missing_attrs[9] = {0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x08, 0x03};
    EXPECT_TRUE(
        g_test_spooler.HandleIppRequest(missing_attrs, sizeof(missing_attrs), rsp_wire, sizeof(rsp_wire), &rsp_len));
    EXPECT_TRUE(ipp::Decode(rsp_wire, rsp_len, &rsp));
    EXPECT_EQ(rsp.code, ipp::kStatusClientErrorBadRequest);

    // Malformed UVC packets rejected cleanly by UvcFrameRing.
    g_test_ring.Reset();
    const u8 uvc_too_short[1] = {0x02};
    const u8 uvc_hdr_oob[4] = {0x0C, 0x80, 0x00, 0x00};
    const u8 uvc_pts_trunc[4] = {0x04, uvc::kPayloadHdrPts, 0x00, 0x00};
    EXPECT_FALSE(g_test_ring.IngestPacket(nullptr, 4u));
    EXPECT_FALSE(g_test_ring.IngestPacket(uvc_too_short, sizeof(uvc_too_short)));
    EXPECT_FALSE(g_test_ring.IngestPacket(uvc_hdr_oob, sizeof(uvc_hdr_oob)));
    EXPECT_FALSE(g_test_ring.IngestPacket(uvc_pts_trunc, sizeof(uvc_pts_trunc)));
    EXPECT_EQ(g_test_ring.GetStats().malformed_packets, 4u);

    // Malformed IEEE 1284 Device IDs rejected cleanly.
    printer::Ieee1284DeviceId bad_id{};
    const u8 id_zero[4] = {0x00, 0x00, 'A', 'B'};
    const u8 id_over[8] = {0x01, 0x00, 'M', 'F', 'G', ':', 'X', ';'};
    const u8 id_nocolon[8] = {0x00, 0x08, 'B', 'A', 'D', 'D', 'A', 'T'};
    EXPECT_FALSE(printer::ParseIeee1284DeviceId(id_zero, sizeof(id_zero), &bad_id));
    EXPECT_FALSE(printer::ParseIeee1284DeviceId(id_over, sizeof(id_over), &bad_id));
    EXPECT_FALSE(printer::ParseIeee1284DeviceId(id_nocolon, sizeof(id_nocolon), &bad_id));
}

// ===========================================================================
// 6. Reentrant / Concurrent SpoolerPump `in_flight` Busy Guard
// ===========================================================================
struct ReentrantSinkState
{
    spooler::PrintSpooler* direct_spooler; // nullptr => invoke global SpoolerPump
    u32 calls;
    u32 reentrant_attempts;
    u32 reentrant_busy_hits;
    u32 reentrant_delivered_total;
    bool fail_on_second_call;
    bool saw_in_flight_true;
    std::vector<u16> sequences;
    std::vector<u8> bytes;
};

bool ReentrantSinkWrite(void* ctx, u32 printer_idx, u8, const printer::UsbPrintChunk* chunk)
{
    auto* st = static_cast<ReentrantSinkState*>(ctx);
    if (st == nullptr || chunk == nullptr)
    {
        return false;
    }
    const u32 call_idx = st->calls++;

    if (st->direct_spooler != nullptr)
    {
        const spooler::SpoolPrinterSlot* slot = st->direct_spooler->GetPrinter(printer_idx);
        if (slot != nullptr && slot->in_flight)
        {
            st->saw_in_flight_true = true;
        }
    }

    // Attempt a reentrant pump from inside write_chunk while `in_flight` is set.
    if (call_idx < 2u)
    {
        ++st->reentrant_attempts;
        spooler::SpoolerPumpStatus nested_status = spooler::SpoolerPumpStatus::Idle;
        const u32 nested_delivered = (st->direct_spooler != nullptr) ? st->direct_spooler->Pump(4u, &nested_status)
                                                                     : spooler::SpoolerPump(4u, &nested_status);
        st->reentrant_delivered_total += nested_delivered;
        if (nested_status == spooler::SpoolerPumpStatus::Busy)
        {
            ++st->reentrant_busy_hits;
        }
    }

    // Simulate USB backpressure on the second chunk AFTER the reentrant pump
    // probe to verify `in_flight` clears cleanly and `pending_chunk` stays intact.
    if (st->fail_on_second_call && call_idx == 1u)
    {
        return false;
    }

    st->sequences.push_back(chunk->sequence);
    st->bytes.insert(st->bytes.end(), chunk->data, chunk->data + chunk->length);
    return true;
}

void TestReentrantSpoolerPumpBusyGuard()
{
    const char* uri = "ipp://duetos.local:631/ipp/print";
    const printer::UsbPrinterDescriptorInfo desc = MakeBidiPrinterDesc();

    // 192-byte payload -> 3 exact 64-byte chunks.
    std::vector<u8> payload(192u);
    for (size_t i = 0u; i < payload.size(); ++i)
    {
        payload[i] = static_cast<u8>((i * 17u + 9u) & 0xFFu);
    }

    // (a) Global spinlock-guarded `SpoolerPump` reentrancy + backpressure path.
    {
        spooler::SpoolerReset();
        EXPECT_TRUE(spooler::SpoolerAttachPrinter(0u, 4u, desc, nullptr, uri));

        ReentrantSinkState sink{nullptr, 0u, 0u, 0u, 0u, true, false, {}, {}};
        spooler::SpoolerSetSinkOps(spooler::SpoolerSinkOps{&ReentrantSinkWrite, &sink});

        ipp::IppMessage req{};
        std::vector<u8> req_wire(payload.size() + 256u);
        u8 rsp_wire[512] = {};
        usize req_len = 0u;
        usize rsp_len = 0u;
        EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 91u, uri, "reentrant.bin", "application/octet-stream", 1));
        EXPECT_TRUE(ipp::Encode(req, payload.data(), static_cast<usize>(payload.size()), req_wire.data(),
                                static_cast<usize>(req_wire.size()), &req_len));
        EXPECT_TRUE(spooler::SpoolerHandleIppRequest(req_wire.data(), req_len, rsp_wire, sizeof(rsp_wire), &rsp_len));

        // First pump delivers chunk 0 (reentrant call sees Busy), then hits
        // backpressure on chunk 1 (reentrant call also sees Busy).
        spooler::SpoolerPumpStatus st1 = spooler::SpoolerPumpStatus::Idle;
        EXPECT_EQ(spooler::SpoolerPump(4u, &st1), 1u);
        EXPECT_EQ(st1, spooler::SpoolerPumpStatus::Backpressure);
        EXPECT_EQ(sink.reentrant_attempts, 2u);
        EXPECT_EQ(sink.reentrant_busy_hits, 2u);
        EXPECT_EQ(sink.reentrant_delivered_total, 0u);
        EXPECT_EQ(sink.bytes.size(), 64u);

        const spooler::SpoolerStats mid_stats = spooler::SpoolerGetStats();
        EXPECT_EQ(mid_stats.pump_busy_rejects, 2u);
        EXPECT_EQ(mid_stats.sink_backpressure_events, 1u);

        // Resume pump: `in_flight` was cleared on backpressure and `pending_chunk`
        // holds chunk 1 intact, so chunks 1 & 2 deliver in exact FIFO order.
        spooler::SpoolerPumpStatus st2 = spooler::SpoolerPumpStatus::Idle;
        EXPECT_EQ(spooler::SpoolerPump(4u, &st2), 2u);
        EXPECT_EQ(st2, spooler::SpoolerPumpStatus::Ok);
        EXPECT_EQ(sink.bytes.size(), payload.size());
        EXPECT_EQ(std::memcmp(sink.bytes.data(), payload.data(), payload.size()), 0);
        EXPECT_EQ(sink.sequences.size(), 3u);
        if (sink.sequences.size() == 3u)
        {
            EXPECT_EQ(static_cast<u16>(sink.sequences[0] + 1u), sink.sequences[1]);
            EXPECT_EQ(static_cast<u16>(sink.sequences[1] + 1u), sink.sequences[2]);
        }

        spooler::SpoolJobInfo info{};
        EXPECT_TRUE(spooler::SpoolerGetJobInfo(1u, &info));
        EXPECT_EQ(info.state, spooler::JobState::Completed);
        EXPECT_EQ(info.delivered_bytes, 192u);
    }

    // (b) Direct `PrintSpooler::Pump` reentrancy verifies `in_flight` flag lifecycle.
    {
        g_test_spooler.Reset();
        EXPECT_TRUE(g_test_spooler.AttachPrinter(0u, 5u, desc, nullptr, uri));

        ReentrantSinkState sink{&g_test_spooler, 0u, 0u, 0u, 0u, true, false, {}, {}};
        g_test_spooler.SetSinkOps(spooler::SpoolerSinkOps{&ReentrantSinkWrite, &sink});

        ipp::IppMessage req{};
        ipp::IppMessage rsp{};
        EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 92u, uri, "direct.bin", "application/octet-stream", 1));
        EXPECT_TRUE(SendIpp(g_test_spooler, req, payload.data(), static_cast<usize>(payload.size()), &rsp));
        EXPECT_EQ(rsp.code, ipp::kStatusSuccessfulOk);

        spooler::SpoolerPumpStatus st1 = spooler::SpoolerPumpStatus::Idle;
        EXPECT_EQ(g_test_spooler.Pump(4u, &st1), 1u);
        EXPECT_EQ(st1, spooler::SpoolerPumpStatus::Backpressure);
        EXPECT_TRUE(sink.saw_in_flight_true);
        EXPECT_EQ(sink.reentrant_busy_hits, 2u);
        EXPECT_FALSE(g_test_spooler.GetPrinter(0u)->in_flight);
        EXPECT_TRUE(g_test_spooler.GetPrinter(0u)->has_pending_chunk);

        spooler::SpoolerPumpStatus st2 = spooler::SpoolerPumpStatus::Idle;
        EXPECT_EQ(g_test_spooler.Pump(4u, &st2), 2u);
        EXPECT_EQ(st2, spooler::SpoolerPumpStatus::Ok);
        EXPECT_FALSE(g_test_spooler.GetPrinter(0u)->in_flight);
        EXPECT_FALSE(g_test_spooler.GetPrinter(0u)->has_pending_chunk);
        EXPECT_EQ(sink.bytes.size(), payload.size());
        EXPECT_EQ(std::memcmp(sink.bytes.data(), payload.data(), payload.size()), 0);
    }
}

// ===========================================================================
// 7. Global Spinlock Wrappers + PrintSpoolerSelfTest() PASS Verification
// ===========================================================================
void TestGlobalWrappersAndSelfTest()
{
    spooler::SpoolerReset();
    spooler::UvcRingReset();

    const printer::UsbPrinterDescriptorInfo desc = MakeBidiPrinterDesc();
    EXPECT_TRUE(spooler::SpoolerAttachPrinter(0u, 3u, desc, nullptr, "ipp://duetos.local:631/ipp/print"));

    RecordingSink sink{0u, false, 0u, 0u, 0u, false, {}};
    spooler::SpoolerSetSinkOps(spooler::SpoolerSinkOps{&RecordingSinkWrite, &sink});

    ipp::IppMessage req{};
    u8 req_wire[512] = {};
    u8 rsp_wire[512] = {};
    usize req_len = 0u;
    usize rsp_len = 0u;
    const char* doc = "Global wrapper print payload!";
    EXPECT_TRUE(
        ipp::BuildPrintJob(&req, 2u, 0u, 77u, "ipp://duetos.local:631/ipp/print", "global.txt", "text/plain", 1));
    EXPECT_TRUE(ipp::Encode(req, reinterpret_cast<const u8*>(doc), static_cast<usize>(std::strlen(doc)), req_wire,
                            sizeof(req_wire), &req_len));
    EXPECT_TRUE(spooler::SpoolerHandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len));
    EXPECT_EQ(spooler::SpoolerPump(4u), 1u);
    EXPECT_EQ(sink.bytes.size(), std::strlen(doc));
    EXPECT_EQ(std::memcmp(sink.bytes.data(), doc, std::strlen(doc)), 0);

    const u8 pkt[6] = {0x02u, static_cast<u8>(uvc::kPayloadHdrEof | uvc::kPayloadHdrEoh), 0x41u, 0x42u, 0x43u, 0x44u};
    EXPECT_TRUE(spooler::UvcRingIngestPacket(pkt, sizeof(pkt)));
    u8 frame_out[16] = {};
    spooler::UvcFrameMeta meta{};
    EXPECT_TRUE(spooler::UvcRingPopFrame(frame_out, sizeof(frame_out), &meta));
    EXPECT_EQ(meta.byte_length, 4u);
    EXPECT_EQ(frame_out[0], 0x41u);

    // Run boot/hosted self-test and verify PASS banner in `g_crypto_serial`.
    g_crypto_serial.clear();
    spooler::PrintSpoolerSelfTest();
    EXPECT_NE(g_crypto_serial.find("[print-spooler-selftest] PASS"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestPrinterAttributesAndValidateJob();
    TestIppFullLifecycle();
    TestPaperEmptySoftResetAndCapacity();
    TestUvcFrameRing();
    TestMalformedRejection();
    TestReentrantSpoolerPumpBusyGuard();
    TestGlobalWrappersAndSelfTest();
    return duetos_host_test::finish_main("print_spooler_wave21");
}
