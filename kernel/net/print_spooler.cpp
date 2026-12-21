#include "net/print_spooler.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::net::spooler
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define SPOOLER_NOINLINE __declspec(noinline)
#else
#define SPOOLER_NOINLINE __attribute__((noinline))
#endif

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct SpoolerSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

class SpoolerLockGuard
{
  public:
    explicit SpoolerLockGuard(SpoolerSpinLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~SpoolerLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    SpoolerLockGuard(const SpoolerLockGuard&) = delete;
    SpoolerLockGuard& operator=(const SpoolerLockGuard&) = delete;

  private:
    SpoolerSpinLock& m_lock;
};

constinit SpoolerSpinLock g_spooler_lock = {};
constinit SpoolerSpinLock g_uvc_ring_lock = {};
#else
constinit sync::SpinLock g_spooler_lock = {};
constinit sync::SpinLock g_uvc_ring_lock = {};
using SpoolerLockGuard = sync::SpinLockGuard;
#endif

constinit PrintSpooler g_spooler = {};
constinit UvcFrameRing g_uvc_ring = {};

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

void CopyCStr(char* dst, usize dst_cap, const char* src)
{
    if (dst == nullptr || dst_cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    const usize max_copy = dst_cap - 1u;
    usize i = 0u;
    while (i < max_copy && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void AppendCStr(char* dst, usize dst_cap, const char* src)
{
    if (dst == nullptr || dst_cap == 0u || src == nullptr)
    {
        return;
    }
    usize cur = CStrLen(dst);
    if (cur >= dst_cap - 1u)
    {
        return;
    }
    usize i = 0u;
    while (cur < dst_cap - 1u && src[i] != '\0')
    {
        dst[cur++] = src[i++];
    }
    dst[cur] = '\0';
}

void AppendU32Decimal(char* dst, usize dst_cap, u32 val)
{
    char digits[12];
    usize n = 0u;
    if (val == 0u)
    {
        digits[n++] = '0';
    }
    else
    {
        u32 tmp = val;
        while (tmp > 0u && n < sizeof(digits))
        {
            digits[n++] = static_cast<char>('0' + static_cast<char>(tmp % 10u));
            tmp /= 10u;
        }
    }
    usize cur = CStrLen(dst);
    while (n > 0u && cur + 1u < dst_cap)
    {
        dst[cur++] = digits[--n];
    }
    if (dst_cap > 0u)
    {
        dst[(cur < dst_cap) ? cur : (dst_cap - 1u)] = '\0';
    }
}

void FormatJobUri(char* out, usize out_cap, u32 job_id)
{
    CopyCStr(out, out_cap, "ipp://duetos.local:631/jobs/");
    AppendU32Decimal(out, out_cap, job_id);
}

void FormatDefaultPrinterUri(char* out, usize out_cap, u32 printer_idx)
{
    CopyCStr(out, out_cap, "ipp://duetos.local:631/ipp/print");
    if (printer_idx > 0u)
    {
        AppendU32Decimal(out, out_cap, printer_idx);
    }
}

bool IsTerminalJobState(JobState st)
{
    return st == JobState::Canceled || st == JobState::Aborted || st == JobState::Completed;
}

bool IsSupportedDocumentFormat(const char* fmt)
{
    if (fmt == nullptr || fmt[0] == '\0')
    {
        return false;
    }
    return CStrEq(fmt, "application/octet-stream") || CStrEq(fmt, "application/pdf") || CStrEq(fmt, "text/plain") ||
           CStrEq(fmt, "image/pwg-raster") || CStrEq(fmt, "application/postscript") ||
           CStrEq(fmt, "application/vnd.hp-pcl");
}

bool IsSupportedCharset(const char* charset)
{
    return CStrEq(charset, "utf-8") || CStrEq(charset, "us-ascii");
}

bool IsSupportedOperation(u16 op)
{
    return op == ipp::kOpPrintJob || op == ipp::kOpValidateJob || op == ipp::kOpCreateJob ||
           op == ipp::kOpSendDocument || op == ipp::kOpCancelJob || op == ipp::kOpGetJobAttributes ||
           op == ipp::kOpGetJobs || op == ipp::kOpGetPrinterAttributes;
}

bool IsSupportedIppVersion(u8 ver_major, u8 ver_minor)
{
    return (ver_major == 1u && ver_minor <= 1u) || (ver_major == 2u && ver_minor <= 2u);
}

const char* JobStateReasonString(const SpoolJob& job)
{
    switch (job.state)
    {
    case JobState::Pending:
        return "none";
    case JobState::PendingHeld:
        return job.document_closed ? "printer-stopped" : "job-incoming";
    case JobState::Processing:
        return "job-printing";
    case JobState::ProcessingStopped:
        return "printer-stopped";
    case JobState::Canceled:
        return "job-canceled-by-user";
    case JobState::Aborted:
        return "aborted-by-system";
    case JobState::Completed:
        return "job-completed-successfully";
    default:
        return "none";
    }
}

void FillJobInfo(const SpoolJob& src, SpoolJobInfo* out)
{
    ZeroBytes(out, sizeof(*out));
    out->active = src.active;
    out->job_id = src.job_id;
    out->printer_idx = src.printer_idx;
    out->state = src.state;
    out->copies = src.copies;
    out->document_closed = src.document_closed;
    out->payload_len = src.payload_len;
    out->staged_offset = src.staged_offset;
    out->delivered_bytes = src.delivered_bytes;
    out->chunks_delivered = src.chunks_delivered;
    CopyCStr(out->job_name, sizeof(out->job_name), src.job_name);
    CopyCStr(out->document_format, sizeof(out->document_format), src.document_format);
}

void InitErrorResponse(ipp::IppMessage* rsp, u8 ver_major, u8 ver_minor, u16 status_code, u32 request_id,
                       const char* status_msg)
{
    ipp::MessageInit(rsp, ver_major, ver_minor, status_code, request_id);
    (void)ipp::AddStringAttr(rsp, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8");
    (void)ipp::AddStringAttr(rsp, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage, "attributes-natural-language",
                             "en");
    if (status_msg != nullptr && status_msg[0] != '\0')
    {
        (void)ipp::AddStringAttr(rsp, ipp::kTagOperationAttributes, ipp::kTagTextWithoutLanguage, "status-message",
                                 status_msg);
    }
}

void AddStandardJobReplyAttrs(ipp::IppMessage* rsp, const SpoolJob& job)
{
    char job_uri[kSpoolerPrinterUriMax];
    FormatJobUri(job_uri, sizeof(job_uri), job.job_id);
    (void)ipp::AddIntAttr(rsp, ipp::kTagJobAttributes, ipp::kTagInteger, "job-id", static_cast<i32>(job.job_id));
    (void)ipp::AddStringAttr(rsp, ipp::kTagJobAttributes, ipp::kTagUri, "job-uri", job_uri);
    (void)ipp::AddIntAttr(rsp, ipp::kTagJobAttributes, ipp::kTagEnum, "job-state", static_cast<i32>(job.state));
    (void)ipp::AddStringAttr(rsp, ipp::kTagJobAttributes, ipp::kTagKeyword, "job-state-reasons",
                             JobStateReasonString(job));
}

bool ValidateMandatoryOpAttrs(const ipp::IppMessage& req, char* out_uri, usize out_uri_cap)
{
    const ipp::IppAttribute* charset_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "attributes-charset");
    const ipp::IppAttribute* lang_attr =
        ipp::FindAttr(req, ipp::kTagOperationAttributes, "attributes-natural-language");
    const ipp::IppAttribute* uri_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "printer-uri");
    if (charset_attr == nullptr || lang_attr == nullptr || uri_attr == nullptr)
    {
        return false;
    }

    char charset_buf[32];
    char lang_buf[32];
    if (!ipp::AttrAsString(*charset_attr, charset_buf, sizeof(charset_buf)) || !IsSupportedCharset(charset_buf))
    {
        return false;
    }
    if (!ipp::AttrAsString(*lang_attr, lang_buf, sizeof(lang_buf)) || lang_buf[0] == '\0')
    {
        return false;
    }
    if (!ipp::AttrAsString(*uri_attr, out_uri, out_uri_cap) || out_uri[0] == '\0')
    {
        return false;
    }
    return true;
}

SpoolJob* FindJobById(PrintSpooler& sp, u32 job_id)
{
    if (job_id == 0u)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        if (sp.jobs_[i].active && sp.jobs_[i].job_id == job_id)
        {
            return &sp.jobs_[i];
        }
    }
    return nullptr;
}

const SpoolJob* FindJobByIdConst(const PrintSpooler& sp, u32 job_id)
{
    if (job_id == 0u)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        if (sp.jobs_[i].active && sp.jobs_[i].job_id == job_id)
        {
            return &sp.jobs_[i];
        }
    }
    return nullptr;
}

bool ResolvePrinterIndex(const PrintSpooler& sp, const char* printer_uri, u32* out_idx)
{
    if (out_idx == nullptr)
    {
        return false;
    }
    // Exact URI match first across attached printers.
    if (printer_uri != nullptr && printer_uri[0] != '\0')
    {
        for (u32 i = 0u; i < kSpoolerMaxPrinters; ++i)
        {
            if (sp.printers_[i].attached && CStrEq(sp.printers_[i].uri, printer_uri))
            {
                *out_idx = i;
                return true;
            }
        }
    }
    // Fallback to first attached printer.
    for (u32 i = 0u; i < kSpoolerMaxPrinters; ++i)
    {
        if (sp.printers_[i].attached)
        {
            *out_idx = i;
            return true;
        }
    }
    return false;
}

u32 CountNonTerminalJobsForPrinter(const PrintSpooler& sp, u32 printer_idx)
{
    u32 cnt = 0u;
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        const SpoolJob& j = sp.jobs_[i];
        if (j.active && j.printer_idx == printer_idx && !IsTerminalJobState(j.state))
        {
            ++cnt;
        }
    }
    return cnt;
}

bool PrinterHasProcessingWork(const PrintSpooler& sp, u32 printer_idx)
{
    const SpoolPrinterSlot& slot = sp.printers_[printer_idx];
    if (slot.has_pending_chunk || slot.session.queue_count > 0u)
    {
        return true;
    }
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        const SpoolJob& j = sp.jobs_[i];
        if (j.active && j.printer_idx == printer_idx &&
            (j.state == JobState::Processing || j.state == JobState::ProcessingStopped))
        {
            return true;
        }
    }
    return false;
}

void QueryPrinterStateAndReason(const PrintSpooler& sp, bool has_printer, u32 printer_idx, i32* out_state,
                                const char** out_reason, bool* out_accepting)
{
    if (!has_printer || printer_idx >= kSpoolerMaxPrinters || !sp.printers_[printer_idx].attached)
    {
        *out_state = kPrinterStateStopped;
        *out_reason = "offline";
        *out_accepting = false;
        return;
    }

    const drivers::usb::printer::UsbPrinterPortStatus& ps = sp.printers_[printer_idx].session.port_status;
    *out_accepting = true;
    if (ps.paper_empty)
    {
        *out_state = kPrinterStateStopped;
        *out_reason = "media-empty";
        return;
    }
    if (!ps.selected || !ps.not_error)
    {
        *out_state = kPrinterStateStopped;
        *out_reason = "offline";
        return;
    }
    if (PrinterHasProcessingWork(sp, printer_idx))
    {
        *out_state = kPrinterStateProcessing;
        *out_reason = "none";
        return;
    }
    *out_state = kPrinterStateIdle;
    *out_reason = "none";
}

SpoolJob* AllocateJobSlot(PrintSpooler& sp)
{
    // Prefer an unused slot first.
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        if (!sp.jobs_[i].active)
        {
            return &sp.jobs_[i];
        }
    }
    // Reclaim the oldest terminal job slot when all 16 slots are occupied.
    SpoolJob* oldest_terminal = nullptr;
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        SpoolJob& j = sp.jobs_[i];
        if (j.active && IsTerminalJobState(j.state))
        {
            if (oldest_terminal == nullptr || j.submit_order < oldest_terminal->submit_order)
            {
                oldest_terminal = &j;
            }
        }
    }
    if (oldest_terminal != nullptr)
    {
        ZeroBytes(oldest_terminal, sizeof(*oldest_terminal));
    }
    return oldest_terminal;
}

SpoolJob* SelectActiveJobForPrinter(PrintSpooler& sp, u32 printer_idx)
{
    SpoolPrinterSlot& slot = sp.printers_[printer_idx];
    if (slot.active_job_id != 0u)
    {
        SpoolJob* cur = FindJobById(sp, slot.active_job_id);
        if (cur != nullptr && cur->printer_idx == printer_idx && !IsTerminalJobState(cur->state))
        {
            return cur;
        }
        slot.active_job_id = 0u;
    }

    // Pick oldest non-terminal job on this printer whose document is closed.
    SpoolJob* best = nullptr;
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        SpoolJob& j = sp.jobs_[i];
        if (!j.active || j.printer_idx != printer_idx || IsTerminalJobState(j.state) || !j.document_closed)
        {
            continue;
        }
        if (best == nullptr || j.submit_order < best->submit_order)
        {
            best = &j;
        }
    }
    if (best != nullptr)
    {
        slot.active_job_id = best->job_id;
    }
    return best;
}

void MarkPrinterJobsStopped(PrintSpooler& sp, u32 printer_idx)
{
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        SpoolJob& j = sp.jobs_[i];
        if (!j.active || j.printer_idx != printer_idx || IsTerminalJobState(j.state))
        {
            continue;
        }
        if (j.state == JobState::Processing || j.delivered_bytes > 0u || j.staged_offset > 0u)
        {
            j.state = JobState::ProcessingStopped;
        }
        else if (j.state == JobState::Pending)
        {
            j.state = JobState::PendingHeld;
        }
    }
}

void CommitUvcStagingFrame(UvcFrameRing& ring)
{
    if (ring.staging_.meta.byte_length == 0u)
    {
        return;
    }
    if (ring.count_ >= kUvcRingSlots)
    {
        ring.read_head_ = (ring.read_head_ + 1u) % kUvcRingSlots;
        --ring.count_;
        ++ring.frames_overwritten_;
    }

    UvcFrameSlot& dst = ring.slots_[ring.write_head_];
    dst.valid = true;
    dst.meta = ring.staging_.meta;
    dst.meta.frame_seq = ++ring.next_frame_seq_;
    CopyBytes(dst.data, ring.staging_.data, static_cast<usize>(dst.meta.byte_length));

    ring.write_head_ = (ring.write_head_ + 1u) % kUvcRingSlots;
    ++ring.count_;
    ++ring.frames_completed_;
}

void ResetUvcStaging(UvcFrameRing& ring)
{
    ring.staging_active_ = false;
    ring.staging_errored_ = false;
    ring.staging_oversized_ = false;
    ring.staging_.valid = false;
    ZeroBytes(&ring.staging_.meta, sizeof(ring.staging_.meta));
}

// ---------------------------------------------------------------------------
// Self-test helpers (noinline + static scratch keeps kernel stack < 256 B)
// ---------------------------------------------------------------------------

struct SelfTestSinkState
{
    u32 chunks_rx;
    u32 bytes_rx;
    u8 buf[512];
};

bool SelfTestSinkWrite(void* ctx, u32, u8, const drivers::usb::printer::UsbPrintChunk* chunk)
{
    auto* st = static_cast<SelfTestSinkState*>(ctx);
    if (st == nullptr || chunk == nullptr)
    {
        return false;
    }
    if (static_cast<usize>(st->bytes_rx) + static_cast<usize>(chunk->length) <= sizeof(st->buf))
    {
        CopyBytes(st->buf + st->bytes_rx, chunk->data, static_cast<usize>(chunk->length));
    }
    st->bytes_rx += static_cast<u32>(chunk->length);
    ++st->chunks_rx;
    return true;
}

SPOOLER_NOINLINE bool SelfTestSpoolerIppLifecycle()
{
    using namespace drivers::usb::printer;

    static PrintSpooler sp;
    static ipp::IppMessage req;
    static ipp::IppMessage rsp;
    static u8 req_wire[512];
    static u8 rsp_wire[512];
    static SelfTestSinkState sink;

    sp.Reset();
    ZeroBytes(&sink, sizeof(sink));

    UsbPrinterDescriptorInfo desc{};
    desc.valid = true;
    desc.config_value = 1u;
    desc.interface_num = 0u;
    desc.alt_setting = 1u;
    desc.protocol = kProtoBidirectional;
    desc.ep_bulk_out = 0x02u;
    desc.ep_bulk_out_mps = 64u;
    desc.ep_bulk_in = 0x81u;
    desc.ep_bulk_in_mps = 64u;

    if (!sp.AttachPrinter(0u, 1u, desc, nullptr, "ipp://duetos.local:631/ipp/print"))
    {
        return false;
    }
    sp.SetSinkOps(SpoolerSinkOps{&SelfTestSinkWrite, &sink});

    // 1. Get-Printer-Attributes -> idle + none.
    usize req_len = 0u;
    usize rsp_len = 0u;
    if (!ipp::BuildGetPrinterAttributes(&req, ipp::kVersionMajor2, ipp::kVersionMinor0, 1u,
                                        "ipp://duetos.local:631/ipp/print") ||
        !ipp::Encode(req, nullptr, 0u, req_wire, sizeof(req_wire), &req_len) ||
        !sp.HandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len) ||
        !ipp::Decode(rsp_wire, rsp_len, &rsp) || rsp.code != ipp::kStatusSuccessfulOk)
    {
        return false;
    }
    const ipp::IppAttribute* ps_attr = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-state");
    i32 ps_val = 0;
    if (ps_attr == nullptr || !ipp::AttrAsInt(*ps_attr, &ps_val) || ps_val != kPrinterStateIdle)
    {
        return false;
    }

    // 2. Print-Job with 140 bytes (3 chunks: 64 + 64 + 12).
    static u8 doc_bytes[140];
    for (usize i = 0u; i < sizeof(doc_bytes); ++i)
    {
        doc_bytes[i] = static_cast<u8>((i * 7u + 3u) & 0xFFu);
    }
    if (!ipp::BuildPrintJob(&req, ipp::kVersionMajor2, ipp::kVersionMinor0, 2u, "ipp://duetos.local:631/ipp/print",
                            "selftest.pdf", "application/pdf", 1) ||
        !ipp::Encode(req, doc_bytes, sizeof(doc_bytes), req_wire, sizeof(req_wire), &req_len) ||
        !sp.HandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len) ||
        !ipp::Decode(rsp_wire, rsp_len, &rsp) || rsp.code != ipp::kStatusSuccessfulOk)
    {
        return false;
    }
    const ipp::IppAttribute* jid_attr = ipp::FindAttr(rsp, ipp::kTagJobAttributes, "job-id");
    i32 job1_id = 0;
    if (jid_attr == nullptr || !ipp::AttrAsInt(*jid_attr, &job1_id) || job1_id <= 0)
    {
        return false;
    }

    // Pump 1 chunk (64 B), then simulate paper-empty pause, then recover and finish.
    if (sp.Pump(1u) != 1u || sink.bytes_rx != 64u)
    {
        return false;
    }
    if (!sp.UpdatePrinterPortStatus(0u,
                                    static_cast<u8>(kPortStatusPaperEmpty | kPortStatusSelected | kPortStatusNotError)))
    {
        return false;
    }
    if (sp.Pump(4u) != 0u || sink.bytes_rx != 64u)
    {
        return false;
    }
    // Check Get-Printer-Attributes reports stopped + media-empty.
    if (!ipp::BuildGetPrinterAttributes(&req, ipp::kVersionMajor2, ipp::kVersionMinor0, 3u,
                                        "ipp://duetos.local:631/ipp/print") ||
        !ipp::Encode(req, nullptr, 0u, req_wire, sizeof(req_wire), &req_len) ||
        !sp.HandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len) ||
        !ipp::Decode(rsp_wire, rsp_len, &rsp))
    {
        return false;
    }
    const ipp::IppAttribute* reason_attr = ipp::FindAttr(rsp, ipp::kTagPrinterAttributes, "printer-state-reasons");
    char reason_buf[32];
    if (reason_attr == nullptr || !ipp::AttrAsString(*reason_attr, reason_buf, sizeof(reason_buf)) ||
        !CStrEq(reason_buf, "media-empty"))
    {
        return false;
    }

    // Clear paper-empty and finish pumping remaining 2 chunks.
    if (!sp.UpdatePrinterPortStatus(0u, static_cast<u8>(kPortStatusSelected | kPortStatusNotError)))
    {
        return false;
    }
    if (sp.Pump(4u) != 2u || sink.bytes_rx != 140u)
    {
        return false;
    }
    for (usize i = 0u; i < sizeof(doc_bytes); ++i)
    {
        if (sink.buf[i] != doc_bytes[i])
        {
            return false;
        }
    }

    // 3. Create-Job + Send-Document + Cancel-Job.
    if (!BuildCreateJob(&req, ipp::kVersionMajor1, ipp::kVersionMinor1, 4u, "ipp://duetos.local:631/ipp/print",
                        "draft.txt", "text/plain", 1) ||
        !ipp::Encode(req, nullptr, 0u, req_wire, sizeof(req_wire), &req_len) ||
        !sp.HandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len) ||
        !ipp::Decode(rsp_wire, rsp_len, &rsp) || rsp.code != ipp::kStatusSuccessfulOk)
    {
        return false;
    }
    jid_attr = ipp::FindAttr(rsp, ipp::kTagJobAttributes, "job-id");
    i32 job2_id = 0;
    if (jid_attr == nullptr || !ipp::AttrAsInt(*jid_attr, &job2_id) || job2_id <= job1_id)
    {
        return false;
    }

    static constexpr u8 kPart[] = "Hello DuetOS IPP!";
    if (!BuildSendDocument(&req, ipp::kVersionMajor1, ipp::kVersionMinor1, 5u, "ipp://duetos.local:631/ipp/print",
                           job2_id, "text/plain", true) ||
        !ipp::Encode(req, kPart, sizeof(kPart) - 1u, req_wire, sizeof(req_wire), &req_len) ||
        !sp.HandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len) ||
        !ipp::Decode(rsp_wire, rsp_len, &rsp) || rsp.code != ipp::kStatusSuccessfulOk)
    {
        return false;
    }

    if (!ipp::BuildCancelJob(&req, ipp::kVersionMajor1, ipp::kVersionMinor1, 6u, "ipp://duetos.local:631/ipp/print",
                             job2_id) ||
        !ipp::Encode(req, nullptr, 0u, req_wire, sizeof(req_wire), &req_len) ||
        !sp.HandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len) ||
        !ipp::Decode(rsp_wire, rsp_len, &rsp) || rsp.code != ipp::kStatusSuccessfulOk)
    {
        return false;
    }

    SpoolJobInfo info{};
    if (!sp.GetJobInfo(static_cast<u32>(job2_id), &info) || info.state != JobState::Canceled)
    {
        return false;
    }

    return true;
}

SPOOLER_NOINLINE bool SelfTestUvcFrameRing()
{
    using namespace drivers::usb::uvc;

    static UvcFrameRing ring;
    static u8 out_frame[64];
    ring.Reset();

    // Frame 0: two packets (FID=0, PTS=0x11223344, 6 B + EOF 4 B = 10 B).
    static constexpr u8 kPkt0[12] = {
        0x06u, static_cast<u8>(kPayloadHdrPts | kPayloadHdrEoh),
        0x44u, 0x33u,
        0x22u, 0x11u,
        0x10u, 0x20u,
        0x30u, 0x40u,
        0x50u, 0x60u,
    };
    static constexpr u8 kPkt1[6] = {
        0x02u, static_cast<u8>(kPayloadHdrEof | kPayloadHdrEoh), 0x70u, 0x80u, 0x90u, 0xA0u,
    };
    // Frame 1: errored packet (FID=1, ERR | EOF) -> must be dropped cleanly without harming Frame 0.
    static constexpr u8 kPktErr[6] = {
        0x02u, static_cast<u8>(kPayloadHdrFid | kPayloadHdrErr | kPayloadHdrEof | kPayloadHdrEoh), 0xDEu, 0xADu, 0xBEu,
        0xEFu,
    };

    if (!ring.IngestPacket(kPkt0, sizeof(kPkt0)) || !ring.IngestPacket(kPkt1, sizeof(kPkt1)))
    {
        return false;
    }
    if (ring.IngestPacket(kPktErr, sizeof(kPktErr)))
    {
        return false;
    }

    const UvcRingStats st = ring.GetStats();
    if (st.queued_frames != 1u || st.frames_completed != 1u || st.frames_dropped_error != 1u)
    {
        return false;
    }

    UvcFrameMeta meta{};
    if (!ring.PopFrame(out_frame, sizeof(out_frame), &meta) || meta.byte_length != 10u || !meta.has_pts ||
        meta.pts != 0x11223344u || out_frame[0] != 0x10u || out_frame[9] != 0xA0u)
    {
        return false;
    }
    return true;
}

SPOOLER_NOINLINE bool SelfTestGlobalWrappers()
{
    using namespace drivers::usb::printer;

    static ipp::IppMessage req;
    static ipp::IppMessage rsp;
    static u8 req_wire[256];
    static u8 rsp_wire[256];

    SpoolerReset();
    UvcRingReset();

    UsbPrinterDescriptorInfo desc{};
    desc.valid = true;
    desc.protocol = kProtoBidirectional;
    desc.ep_bulk_out = 0x01u;
    desc.ep_bulk_out_mps = 64u;
    desc.ep_bulk_in = 0x81u;
    desc.ep_bulk_in_mps = 64u;

    bool ok = SpoolerAttachPrinter(0u, 2u, desc, nullptr, "ipp://duetos.local:631/ipp/print");
    usize req_len = 0u;
    usize rsp_len = 0u;
    if (ok)
    {
        ok = BuildValidateJob(&req, ipp::kVersionMajor2, ipp::kVersionMinor0, 99u, "ipp://duetos.local:631/ipp/print",
                              "check.pdf", "application/pdf", 1) &&
             ipp::Encode(req, nullptr, 0u, req_wire, sizeof(req_wire), &req_len) &&
             SpoolerHandleIppRequest(req_wire, req_len, rsp_wire, sizeof(rsp_wire), &rsp_len) &&
             ipp::Decode(rsp_wire, rsp_len, &rsp) && rsp.code == ipp::kStatusSuccessfulOk;
    }

    SpoolerReset();
    UvcRingReset();
    return ok;
}

} // namespace

// ===========================================================================
// PrintSpooler implementation
// ===========================================================================

void PrintSpooler::Reset()
{
    ZeroBytes(this, sizeof(*this));
    next_job_id_ = 1u;
    next_submit_order_ = 1u;
}

bool PrintSpooler::AttachPrinter(u32 printer_idx, u8 slot_id,
                                 const drivers::usb::printer::UsbPrinterDescriptorInfo& desc,
                                 const drivers::usb::printer::Ieee1284DeviceId* dev_id, const char* printer_uri)
{
    if (printer_idx >= kSpoolerMaxPrinters)
    {
        return false;
    }
    SpoolPrinterSlot& slot = printers_[printer_idx];
    const u32 next_epoch = slot.reset_epoch + 1u;
    const bool was_attached = slot.attached;

    if (!drivers::usb::printer::SessionAttach(&slot.session, slot_id, desc))
    {
        return false;
    }

    slot.attached = true;
    slot.in_flight = false;
    slot.reset_epoch = next_epoch;
    slot.active_job_id = 0u;
    slot.has_pending_chunk = false;
    ZeroBytes(&slot.pending_chunk, sizeof(slot.pending_chunk));

    if (printer_uri != nullptr && printer_uri[0] != '\0')
    {
        CopyCStr(slot.uri, sizeof(slot.uri), printer_uri);
    }
    else
    {
        FormatDefaultPrinterUri(slot.uri, sizeof(slot.uri), printer_idx);
    }

    if (dev_id != nullptr && dev_id->valid)
    {
        slot.session.device_id = *dev_id;
        if (dev_id->has_mdl && dev_id->mdl[0] != '\0')
        {
            CopyCStr(slot.name, sizeof(slot.name), dev_id->mdl);
        }
        else
        {
            CopyCStr(slot.name, sizeof(slot.name), "DuetOS USB Printer");
        }
        slot.make_and_model[0] = '\0';
        if (dev_id->has_mfg && dev_id->mfg[0] != '\0')
        {
            AppendCStr(slot.make_and_model, sizeof(slot.make_and_model), dev_id->mfg);
            if (dev_id->has_mdl && dev_id->mdl[0] != '\0')
            {
                AppendCStr(slot.make_and_model, sizeof(slot.make_and_model), " ");
            }
        }
        if (dev_id->has_mdl && dev_id->mdl[0] != '\0')
        {
            AppendCStr(slot.make_and_model, sizeof(slot.make_and_model), dev_id->mdl);
        }
        if (slot.make_and_model[0] == '\0')
        {
            CopyCStr(slot.make_and_model, sizeof(slot.make_and_model), "DuetOS USB Printer");
        }
    }
    else
    {
        CopyCStr(slot.name, sizeof(slot.name), "duetos-usb-printer");
        CopyCStr(slot.make_and_model, sizeof(slot.make_and_model), "DuetOS USB Printer");
    }

    if (!was_attached)
    {
        ++stats_.printers_attached;
    }
    return true;
}

bool PrintSpooler::DetachPrinter(u32 printer_idx)
{
    if (printer_idx >= kSpoolerMaxPrinters || !printers_[printer_idx].attached)
    {
        return false;
    }
    SpoolPrinterSlot& slot = printers_[printer_idx];
    drivers::usb::printer::SessionDetach(&slot.session);
    slot.attached = false;
    slot.in_flight = false;
    ++slot.reset_epoch;
    slot.active_job_id = 0u;
    slot.has_pending_chunk = false;
    ZeroBytes(&slot.pending_chunk, sizeof(slot.pending_chunk));
    MarkPrinterJobsStopped(*this, printer_idx);
    if (stats_.printers_attached > 0u)
    {
        --stats_.printers_attached;
    }
    return true;
}

bool PrintSpooler::UpdatePrinterPortStatus(u32 printer_idx, u8 status_byte)
{
    if (printer_idx >= kSpoolerMaxPrinters || !printers_[printer_idx].attached)
    {
        return false;
    }
    SpoolPrinterSlot& slot = printers_[printer_idx];
    if (!drivers::usb::printer::SessionUpdatePortStatus(&slot.session, status_byte))
    {
        return false;
    }
    if (!slot.session.port_status.IsReady())
    {
        MarkPrinterJobsStopped(*this, printer_idx);
    }
    else
    {
        for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
        {
            SpoolJob& j = jobs_[i];
            if (!j.active || j.printer_idx != printer_idx || IsTerminalJobState(j.state))
            {
                continue;
            }
            if (j.state == JobState::ProcessingStopped)
            {
                j.state = JobState::Processing;
            }
            else if (j.state == JobState::PendingHeld && j.document_closed)
            {
                j.state = JobState::Pending;
            }
        }
    }
    return true;
}

bool PrintSpooler::IngestPrinterBackchannel(u32 printer_idx, const u8* data, usize len)
{
    if (printer_idx >= kSpoolerMaxPrinters || !printers_[printer_idx].attached)
    {
        return false;
    }
    return drivers::usb::printer::SessionIngestBackchannel(&printers_[printer_idx].session, data, len);
}

bool PrintSpooler::SoftResetPrinter(u32 printer_idx)
{
    if (printer_idx >= kSpoolerMaxPrinters || !printers_[printer_idx].attached)
    {
        return false;
    }
    SpoolPrinterSlot& slot = printers_[printer_idx];
    drivers::usb::printer::SessionSoftReset(&slot.session);
    slot.in_flight = false;
    ++slot.reset_epoch;
    slot.has_pending_chunk = false;
    ZeroBytes(&slot.pending_chunk, sizeof(slot.pending_chunk));

    // Rewind unstaged/unsent bytes of active jobs on this printer back to
    // `delivered_bytes` so USB SOFT_RESET recovers cleanly without losing
    // undelivered data that had been buffered in the flushed USB FIFO.
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        SpoolJob& j = jobs_[i];
        if (!j.active || j.printer_idx != printer_idx || IsTerminalJobState(j.state))
        {
            continue;
        }
        j.staged_offset = j.delivered_bytes;
        j.usb_final_enqueued = false;
        if (j.document_closed)
        {
            j.state = (j.delivered_bytes > 0u) ? JobState::Processing : JobState::Pending;
        }
    }

    ++stats_.soft_resets;
    return true;
}

void PrintSpooler::SetSinkOps(const SpoolerSinkOps& ops)
{
    sink_ops_ = ops;
}

bool PrintSpooler::CancelJob(u32 job_id)
{
    SpoolJob* job = FindJobById(*this, job_id);
    if (job == nullptr || IsTerminalJobState(job->state))
    {
        return false;
    }
    if (job->printer_idx < kSpoolerMaxPrinters)
    {
        SpoolPrinterSlot& slot = printers_[job->printer_idx];
        if (slot.attached)
        {
            (void)drivers::usb::printer::SessionCancelJob(&slot.session, job_id);
        }
        if (slot.has_pending_chunk && slot.pending_chunk.job_id == job_id)
        {
            slot.has_pending_chunk = false;
            ZeroBytes(&slot.pending_chunk, sizeof(slot.pending_chunk));
        }
        if (slot.active_job_id == job_id)
        {
            slot.active_job_id = 0u;
        }
    }
    job->state = JobState::Canceled;
    ++stats_.jobs_canceled;
    return true;
}

bool PrintSpooler::HandleIppRequest(const u8* req_wire, usize req_len, u8* rsp_wire, usize rsp_cap, usize* out_rsp_len)
{
    if (out_rsp_len != nullptr)
    {
        *out_rsp_len = 0u;
    }
    if (req_wire == nullptr || rsp_wire == nullptr || rsp_cap < ipp::kHeaderSize + 1u)
    {
        ++stats_.ipp_requests_rejected;
        return false;
    }
    if (!ipp::Decode(req_wire, req_len, &req_scratch_))
    {
        ++stats_.ipp_requests_rejected;
        return false;
    }

    const ipp::IppMessage& req = req_scratch_;
    ipp::IppMessage& rsp = rsp_scratch_;
    const u8 ver_maj = req.version_major;
    const u8 ver_min = req.version_minor;
    const u32 req_id = req.request_id;

    if (!IsSupportedOperation(req.code))
    {
        InitErrorResponse(&rsp, ver_maj, ver_min, kStatusServerErrorOperationNotSupported, req_id,
                          "operation-not-supported");
        ++stats_.ipp_requests_handled;
        return ipp::Encode(rsp, nullptr, 0u, rsp_wire, rsp_cap, out_rsp_len);
    }

    char printer_uri[kSpoolerPrinterUriMax + 1u];
    ZeroBytes(printer_uri, sizeof(printer_uri));
    if (!ValidateMandatoryOpAttrs(req, printer_uri, sizeof(printer_uri)))
    {
        InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id,
                          "missing-mandatory-operation-attributes");
        ++stats_.ipp_requests_handled;
        return ipp::Encode(rsp, nullptr, 0u, rsp_wire, rsp_cap, out_rsp_len);
    }

    u32 printer_idx = 0u;
    const bool has_printer = ResolvePrinterIndex(*this, printer_uri, &printer_idx);

    switch (req.code)
    {
    case ipp::kOpGetPrinterAttributes:
    {
        i32 p_state = kPrinterStateStopped;
        const char* p_reason = "offline";
        bool accepting = false;
        QueryPrinterStateAndReason(*this, has_printer, printer_idx, &p_state, &p_reason, &accepting);

        const char* uri_str = has_printer ? printers_[printer_idx].uri : "ipp://duetos.local:631/ipp/print";
        const char* name_str = has_printer ? printers_[printer_idx].name : "duetos-usb-printer";
        const char* mm_str = has_printer ? printers_[printer_idx].make_and_model : "DuetOS USB Printer";
        const u32 queued = has_printer ? CountNonTerminalJobsForPrinter(*this, printer_idx) : 0u;

        ipp::MessageInit(&rsp, ver_maj, ver_min, ipp::kStatusSuccessfulOk, req_id);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage,
                                 "attributes-natural-language", "en");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagUri, "printer-uri-supported", uri_str);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagNameWithoutLanguage, "printer-name",
                                 name_str);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagTextWithoutLanguage,
                                 "printer-make-and-model", mm_str);
        (void)ipp::AddIntAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagEnum, "printer-state", p_state);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagKeyword, "printer-state-reasons", p_reason);
        (void)ipp::AddBoolAttr(&rsp, ipp::kTagPrinterAttributes, "printer-is-accepting-jobs", accepting);
        (void)ipp::AddIntAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagInteger, "queued-job-count",
                              static_cast<i32>(queued));
        (void)ipp::AddStringAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagMimeMediaType, "document-format-default",
                                 "application/octet-stream");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagKeyword, "ipp-versions-supported", "2.0");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagPrinterAttributes, ipp::kTagKeyword, nullptr, "1.1", true);
        break;
    }

    case ipp::kOpValidateJob:
    case ipp::kOpPrintJob:
    case ipp::kOpCreateJob:
    {
        if (!has_printer)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, kStatusServerErrorNotAcceptingJobs, req_id, "printer-offline");
            break;
        }

        char doc_fmt[kSpoolerDocFormatMax];
        CopyCStr(doc_fmt, sizeof(doc_fmt), "application/octet-stream");
        const ipp::IppAttribute* fmt_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "document-format");
        if (fmt_attr != nullptr)
        {
            if (!ipp::AttrAsString(*fmt_attr, doc_fmt, sizeof(doc_fmt)) || !IsSupportedDocumentFormat(doc_fmt))
            {
                InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorDocumentFormatNotSupported, req_id,
                                  "document-format-not-supported");
                break;
            }
        }

        i32 copies = 1;
        const ipp::IppAttribute* copies_attr = ipp::FindAttr(req, ipp::kTagJobAttributes, "copies");
        if (copies_attr != nullptr)
        {
            if (!ipp::AttrAsInt(*copies_attr, &copies) || copies < 1 || copies > 99)
            {
                InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id, "invalid-copies");
                break;
            }
        }

        if (req.code == ipp::kOpValidateJob)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusSuccessfulOk, req_id, "successful-ok");
            break;
        }

        if (req.code == ipp::kOpPrintJob && req.document_length > kSpoolerJobPayloadCap)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id,
                              "document-exceeds-spool-limit");
            break;
        }

        SpoolJob* job = AllocateJobSlot(*this);
        if (job == nullptr)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusServerErrorBusy, req_id, "spooler-job-table-full");
            break;
        }

        ZeroBytes(job, sizeof(*job));
        job->active = true;
        if (next_job_id_ == 0u || next_job_id_ >= 0x7FFFFFFFu)
        {
            next_job_id_ = 1u;
        }
        job->job_id = next_job_id_++;
        job->printer_idx = printer_idx;
        job->submit_order = ++next_submit_order_;
        job->copies = copies;
        CopyCStr(job->document_format, sizeof(job->document_format), doc_fmt);

        const ipp::IppAttribute* name_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "job-name");
        if (name_attr != nullptr && ipp::AttrAsString(*name_attr, job->job_name, sizeof(job->job_name)))
        {
            if (job->job_name[0] == '\0')
            {
                CopyCStr(job->job_name, sizeof(job->job_name), "untitled");
            }
        }
        else
        {
            CopyCStr(job->job_name, sizeof(job->job_name), "untitled");
        }

        if (req.code == ipp::kOpPrintJob)
        {
            job->document_closed = true;
            if (req.document_length > 0u)
            {
                CopyBytes(job->payload, req_wire + req.document_offset, req.document_length);
                job->payload_len = static_cast<u32>(req.document_length);
            }
            job->state =
                printers_[printer_idx].session.port_status.IsReady() ? JobState::Pending : JobState::PendingHeld;
        }
        else
        {
            // Create-Job: awaits subsequent Send-Document(s).
            job->document_closed = false;
            job->state = JobState::PendingHeld;
        }

        ++stats_.jobs_submitted;

        ipp::MessageInit(&rsp, ver_maj, ver_min, ipp::kStatusSuccessfulOk, req_id);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage,
                                 "attributes-natural-language", "en");
        AddStandardJobReplyAttrs(&rsp, *job);
        break;
    }

    case ipp::kOpSendDocument:
    {
        const ipp::IppAttribute* jid_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "job-id");
        const ipp::IppAttribute* last_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "last-document");
        i32 jid_val = 0;
        bool last_doc = false;
        if (jid_attr == nullptr || !ipp::AttrAsInt(*jid_attr, &jid_val) || jid_val <= 0 || last_attr == nullptr ||
            !ipp::AttrAsBool(*last_attr, &last_doc))
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id,
                              "missing-job-id-or-last-document");
            break;
        }

        const ipp::IppAttribute* fmt_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "document-format");
        char doc_fmt[kSpoolerDocFormatMax];
        bool has_fmt = false;
        if (fmt_attr != nullptr)
        {
            if (!ipp::AttrAsString(*fmt_attr, doc_fmt, sizeof(doc_fmt)) || !IsSupportedDocumentFormat(doc_fmt))
            {
                InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorDocumentFormatNotSupported, req_id,
                                  "document-format-not-supported");
                break;
            }
            has_fmt = true;
        }

        SpoolJob* job = FindJobById(*this, static_cast<u32>(jid_val));
        if (job == nullptr)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorNotFound, req_id, "job-not-found");
            break;
        }
        if (job->document_closed || IsTerminalJobState(job->state))
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, kStatusClientErrorNotPossible, req_id, "job-already-closed");
            break;
        }
        if (req.document_length > kSpoolerJobPayloadCap ||
            static_cast<usize>(job->payload_len) > kSpoolerJobPayloadCap - req.document_length)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id,
                              "document-exceeds-spool-limit");
            break;
        }

        if (req.document_length > 0u)
        {
            CopyBytes(job->payload + job->payload_len, req_wire + req.document_offset, req.document_length);
            job->payload_len += static_cast<u32>(req.document_length);
        }
        if (has_fmt)
        {
            CopyCStr(job->document_format, sizeof(job->document_format), doc_fmt);
        }
        if (last_doc)
        {
            job->document_closed = true;
            const bool ready = (job->printer_idx < kSpoolerMaxPrinters) && printers_[job->printer_idx].attached &&
                               printers_[job->printer_idx].session.port_status.IsReady();
            job->state = ready ? JobState::Pending : JobState::PendingHeld;
        }

        ipp::MessageInit(&rsp, ver_maj, ver_min, ipp::kStatusSuccessfulOk, req_id);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage,
                                 "attributes-natural-language", "en");
        AddStandardJobReplyAttrs(&rsp, *job);
        break;
    }

    case ipp::kOpCancelJob:
    {
        const ipp::IppAttribute* jid_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "job-id");
        i32 jid_val = 0;
        if (jid_attr == nullptr || !ipp::AttrAsInt(*jid_attr, &jid_val) || jid_val <= 0)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id, "invalid-job-id");
            break;
        }

        SpoolJob* job = FindJobById(*this, static_cast<u32>(jid_val));
        if (job == nullptr)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorNotFound, req_id, "job-not-found");
            break;
        }
        if (!CancelJob(static_cast<u32>(jid_val)))
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, kStatusClientErrorNotPossible, req_id, "job-not-cancelable");
            break;
        }
        InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusSuccessfulOk, req_id, "successful-ok");
        break;
    }

    case ipp::kOpGetJobAttributes:
    {
        const ipp::IppAttribute* jid_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "job-id");
        i32 jid_val = 0;
        if (jid_attr == nullptr || !ipp::AttrAsInt(*jid_attr, &jid_val) || jid_val <= 0)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id, "invalid-job-id");
            break;
        }

        const SpoolJob* job = FindJobByIdConst(*this, static_cast<u32>(jid_val));
        if (job == nullptr)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorNotFound, req_id, "job-not-found");
            break;
        }

        const i32 k_octets = static_cast<i32>((job->payload_len + 1023u) / 1024u);
        ipp::MessageInit(&rsp, ver_maj, ver_min, ipp::kStatusSuccessfulOk, req_id);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage,
                                 "attributes-natural-language", "en");
        AddStandardJobReplyAttrs(&rsp, *job);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagJobAttributes, ipp::kTagNameWithoutLanguage, "job-name", job->job_name);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagJobAttributes, ipp::kTagMimeMediaType, "document-format",
                                 job->document_format);
        (void)ipp::AddIntAttr(&rsp, ipp::kTagJobAttributes, ipp::kTagInteger, "copies", job->copies);
        (void)ipp::AddIntAttr(&rsp, ipp::kTagJobAttributes, ipp::kTagInteger, "job-k-octets", k_octets);
        (void)ipp::AddIntAttr(&rsp, ipp::kTagJobAttributes, ipp::kTagInteger, "job-impressions-completed",
                              static_cast<i32>(job->chunks_delivered));
        break;
    }

    case ipp::kOpGetJobs:
    {
        char which_buf[24];
        CopyCStr(which_buf, sizeof(which_buf), "not-completed");
        const ipp::IppAttribute* which_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "which-jobs");
        if (which_attr != nullptr)
        {
            if (!ipp::AttrAsString(*which_attr, which_buf, sizeof(which_buf)))
            {
                InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id,
                                  "invalid-which-jobs");
                break;
            }
        }
        const bool want_not_completed = CStrEq(which_buf, "not-completed");
        const bool want_completed = CStrEq(which_buf, "completed");
        const bool want_all = CStrEq(which_buf, "all");
        if (!want_not_completed && !want_completed && !want_all)
        {
            InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id,
                              "unsupported-which-jobs");
            break;
        }

        u32 limit = 5u;
        const ipp::IppAttribute* limit_attr = ipp::FindAttr(req, ipp::kTagOperationAttributes, "limit");
        if (limit_attr != nullptr)
        {
            i32 lim_val = 0;
            if (!ipp::AttrAsInt(*limit_attr, &lim_val) || lim_val < 1)
            {
                InitErrorResponse(&rsp, ver_maj, ver_min, ipp::kStatusClientErrorBadRequest, req_id, "invalid-limit");
                break;
            }
            limit = (static_cast<u32>(lim_val) < 5u) ? static_cast<u32>(lim_val) : 5u;
        }

        ipp::MessageInit(&rsp, ver_maj, ver_min, ipp::kStatusSuccessfulOk, req_id);
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8");
        (void)ipp::AddStringAttr(&rsp, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage,
                                 "attributes-natural-language", "en");

        // Emit up to 5 jobs (2 attrs per job -> 2 + 10 = 12 <= ipp::kMaxAttributes)
        // in ascending submission order.
        u32 emitted = 0u;
        u32 last_order = 0u;
        while (emitted < limit)
        {
            const SpoolJob* next_job = nullptr;
            for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
            {
                const SpoolJob& j = jobs_[i];
                if (!j.active || j.submit_order <= last_order)
                {
                    continue;
                }
                const bool term = IsTerminalJobState(j.state);
                if (want_not_completed && term)
                {
                    continue;
                }
                if (want_completed && !term)
                {
                    continue;
                }
                if (next_job == nullptr || j.submit_order < next_job->submit_order)
                {
                    next_job = &j;
                }
            }
            if (next_job == nullptr)
            {
                break;
            }
            last_order = next_job->submit_order;
            if (!ipp::AddIntAttr(&rsp, ipp::kTagJobAttributes, ipp::kTagInteger, "job-id",
                                 static_cast<i32>(next_job->job_id)) ||
                !ipp::AddIntAttr(&rsp, ipp::kTagJobAttributes, ipp::kTagEnum, "job-state",
                                 static_cast<i32>(next_job->state)))
            {
                break;
            }
            ++emitted;
        }
        break;
    }

    default:
        InitErrorResponse(&rsp, ver_maj, ver_min, kStatusServerErrorOperationNotSupported, req_id,
                          "operation-not-supported");
        break;
    }

    ++stats_.ipp_requests_handled;
    return ipp::Encode(rsp, nullptr, 0u, rsp_wire, rsp_cap, out_rsp_len);
}

bool PrintSpooler::DequeueNextChunkForSink(SpoolerSinkOps* out_ops, u32* out_printer_idx, u8* out_slot_id,
                                           u32* out_epoch, drivers::usb::printer::UsbPrintChunk* out_chunk,
                                           bool* out_busy)
{
    using namespace drivers::usb::printer;

    if (out_busy != nullptr)
    {
        *out_busy = false;
    }
    if (out_ops == nullptr || out_printer_idx == nullptr || out_slot_id == nullptr || out_epoch == nullptr ||
        out_chunk == nullptr)
    {
        return false;
    }

    bool saw_busy = false;
    for (u32 probe = 0u; probe < kSpoolerMaxPrinters; ++probe)
    {
        const u32 p_idx = (rr_cursor_ + probe) % kSpoolerMaxPrinters;
        SpoolPrinterSlot& slot = printers_[p_idx];
        if (!slot.attached)
        {
            continue;
        }
        if (slot.in_flight)
        {
            saw_busy = true;
            continue;
        }

        // Stage unstaged bytes of this printer's active job into its USB Printer
        // chunk queue whenever free slots exist.
        SpoolJob* active = SelectActiveJobForPrinter(*this, p_idx);
        if (active != nullptr && !active->usb_final_enqueued && slot.session.queue_count < kPrintQueueSlots)
        {
            const u32 free_slots = kPrintQueueSlots - slot.session.queue_count;
            const usize max_stage = static_cast<usize>(free_slots) * kPrintChunkMaxBytes;
            const usize remaining = static_cast<usize>(active->payload_len - active->staged_offset);
            const usize slice = (remaining > max_stage) ? max_stage : remaining;
            const bool is_final =
                active->document_closed && (active->staged_offset + static_cast<u32>(slice) == active->payload_len);

            if (slice > 0u || is_final)
            {
                u32 enqueued = 0u;
                const u8* src_ptr = (slice > 0u) ? (active->payload + active->staged_offset) : nullptr;
                if (SessionEnqueueJobData(&slot.session, active->job_id, src_ptr, slice, is_final, &enqueued))
                {
                    active->staged_offset += static_cast<u32>(slice);
                    active->usb_final_enqueued = is_final;
                    if (slot.session.port_status.IsReady() &&
                        (active->state == JobState::Pending || active->state == JobState::PendingHeld ||
                         active->state == JobState::ProcessingStopped))
                    {
                        active->state = JobState::Processing;
                    }
                }
            }
        }

        // Gate delivery on USB port status before popping a pending retry chunk.
        if (!slot.session.port_status.IsReady())
        {
            if (slot.has_pending_chunk)
            {
                MarkPrinterJobsStopped(*this, p_idx);
                ++stats_.not_ready_pauses;
                continue;
            }
            if (slot.session.queue_count > 0u)
            {
                UsbPrintChunk probe_chunk{};
                const PrintDequeueResult res = SessionDequeueChunk(&slot.session, &probe_chunk);
                if (res == PrintDequeueResult::PrinterNotReady)
                {
                    MarkPrinterJobsStopped(*this, p_idx);
                    ++stats_.not_ready_pauses;
                }
            }
            continue;
        }

        if (slot.has_pending_chunk)
        {
            *out_ops = sink_ops_;
            *out_printer_idx = p_idx;
            *out_slot_id = slot.session.slot_id;
            *out_epoch = slot.reset_epoch;
            *out_chunk = slot.pending_chunk;
            slot.has_pending_chunk = false;
            slot.in_flight = true;
            ZeroBytes(&slot.pending_chunk, sizeof(slot.pending_chunk));
            rr_cursor_ = (p_idx + 1u) % kSpoolerMaxPrinters;
            return true;
        }

        const PrintDequeueResult res = SessionDequeueChunk(&slot.session, out_chunk);
        if (res == PrintDequeueResult::Ok)
        {
            *out_ops = sink_ops_;
            *out_printer_idx = p_idx;
            *out_slot_id = slot.session.slot_id;
            *out_epoch = slot.reset_epoch;
            slot.in_flight = true;
            rr_cursor_ = (p_idx + 1u) % kSpoolerMaxPrinters;
            return true;
        }
        if (res == PrintDequeueResult::PrinterNotReady)
        {
            MarkPrinterJobsStopped(*this, p_idx);
            ++stats_.not_ready_pauses;
        }
    }

    if (saw_busy)
    {
        ++stats_.pump_busy_rejects;
        if (out_busy != nullptr)
        {
            *out_busy = true;
        }
    }
    return false;
}

void PrintSpooler::CompleteSinkChunk(u32 printer_idx, u32 epoch, const drivers::usb::printer::UsbPrintChunk& chunk,
                                     bool accepted)
{
    if (printer_idx >= kSpoolerMaxPrinters)
    {
        return;
    }
    SpoolPrinterSlot& slot = printers_[printer_idx];
    if (!slot.attached || slot.reset_epoch != epoch)
    {
        return;
    }

    // Clear per-printer in-flight serialization guard unconditionally on all
    // exit paths (accepted, backpressure, canceled, or completed).
    slot.in_flight = false;

    SpoolJob* job = FindJobById(*this, chunk.job_id);
    if (!accepted)
    {
        ++stats_.sink_backpressure_events;
        if (job != nullptr && !IsTerminalJobState(job->state))
        {
            slot.pending_chunk = chunk;
            slot.has_pending_chunk = true;
            job->state = JobState::ProcessingStopped;
        }
        return;
    }

    ++stats_.chunks_delivered;
    stats_.bytes_delivered += static_cast<u32>(chunk.length);

    if (job != nullptr && !IsTerminalJobState(job->state))
    {
        job->delivered_bytes += static_cast<u32>(chunk.length);
        ++job->chunks_delivered;
        if (chunk.final_chunk)
        {
            job->state = JobState::Completed;
            ++stats_.jobs_completed;
            if (slot.active_job_id == job->job_id)
            {
                slot.active_job_id = 0u;
            }
        }
        else if (slot.session.port_status.IsReady())
        {
            job->state = JobState::Processing;
        }
    }
}

u32 PrintSpooler::Pump(u32 max_chunks, SpoolerPumpStatus* out_status)
{
    u32 delivered = 0u;
    SpoolerPumpStatus final_status = SpoolerPumpStatus::Idle;
    for (u32 step = 0u; step < max_chunks; ++step)
    {
        SpoolerSinkOps ops{};
        u32 printer_idx = 0u;
        u8 usb_slot_id = 0u;
        u32 epoch = 0u;
        drivers::usb::printer::UsbPrintChunk chunk{};
        bool busy = false;
        if (!DequeueNextChunkForSink(&ops, &printer_idx, &usb_slot_id, &epoch, &chunk, &busy))
        {
            if (delivered == 0u && busy)
            {
                final_status = SpoolerPumpStatus::Busy;
            }
            break;
        }

        // Fail closed when no transport sink is registered: never silently
        // discard chunks or fabricate JobState::Completed (triage-D:H10 BS37).
        bool accepted = false;
        if (ops.write_chunk != nullptr)
        {
            accepted = ops.write_chunk(ops.ctx, printer_idx, usb_slot_id, &chunk);
        }
        CompleteSinkChunk(printer_idx, epoch, chunk, accepted);
        if (!accepted)
        {
            final_status = SpoolerPumpStatus::Backpressure;
            break;
        }
        ++delivered;
        final_status = SpoolerPumpStatus::Ok;
    }
    if (out_status != nullptr)
    {
        *out_status = final_status;
    }
    return delivered;
}

bool PrintSpooler::GetJobInfo(u32 job_id, SpoolJobInfo* out) const
{
    if (out == nullptr)
    {
        return false;
    }
    const SpoolJob* job = FindJobByIdConst(*this, job_id);
    if (job == nullptr)
    {
        ZeroBytes(out, sizeof(*out));
        return false;
    }
    FillJobInfo(*job, out);
    return true;
}

SpoolerStats PrintSpooler::GetStats() const
{
    SpoolerStats out = stats_;
    u32 non_term = 0u;
    for (u32 i = 0u; i < kSpoolerMaxJobs; ++i)
    {
        if (jobs_[i].active && !IsTerminalJobState(jobs_[i].state))
        {
            ++non_term;
        }
    }
    out.active_jobs = non_term;
    return out;
}

const SpoolPrinterSlot* PrintSpooler::GetPrinter(u32 printer_idx) const
{
    if (printer_idx >= kSpoolerMaxPrinters)
    {
        return nullptr;
    }
    return &printers_[printer_idx];
}

// ===========================================================================
// UvcFrameRing implementation
// ===========================================================================

void UvcFrameRing::Reset()
{
    ZeroBytes(this, sizeof(*this));
    drivers::usb::uvc::FrameTrackerReset(&tracker_);
}

bool UvcFrameRing::IngestPacket(const u8* pkt, usize pkt_len)
{
    using namespace drivers::usb::uvc;

    UvcPayloadHeader hdr{};
    if (!ParsePayloadHeader(pkt, pkt_len, &hdr))
    {
        ++malformed_packets_;
        return false;
    }

    // If FID flipped before we update `tracker_`, finalize the prior in-flight
    // staging frame without ever touching completed ring slots on error/oversize.
    if (tracker_.initialized && hdr.fid != tracker_.current_fid)
    {
        if (staging_active_)
        {
            if (staging_errored_)
            {
                ++frames_dropped_error_;
            }
            else if (staging_oversized_)
            {
                ++frames_dropped_oversized_;
            }
            else if (staging_.meta.byte_length > 0u)
            {
                CommitUvcStagingFrame(*this);
            }
            ResetUvcStaging(*this);
        }
    }

    const bool tracker_ok = FrameTrackerIngest(&tracker_, hdr);

    if (!staging_active_)
    {
        staging_active_ = true;
        staging_errored_ = false;
        staging_oversized_ = false;
        staging_.valid = false;
        ZeroBytes(&staging_.meta, sizeof(staging_.meta));
        staging_.meta.fid = hdr.fid;
        staging_.meta.has_pts = hdr.has_pts;
        staging_.meta.pts = hdr.pts;
        staging_.meta.has_scr = hdr.has_scr;
        staging_.meta.scr_stc = hdr.scr_stc;
        staging_.meta.scr_sof = hdr.scr_sof;
        staging_.meta.still_image = hdr.still_image;
    }
    else
    {
        if (!staging_.meta.has_pts && hdr.has_pts)
        {
            staging_.meta.has_pts = true;
            staging_.meta.pts = hdr.pts;
        }
        if (hdr.has_scr)
        {
            staging_.meta.has_scr = true;
            staging_.meta.scr_stc = hdr.scr_stc;
            staging_.meta.scr_sof = hdr.scr_sof;
        }
        if (hdr.still_image)
        {
            staging_.meta.still_image = true;
        }
    }

    if (!tracker_ok || hdr.error)
    {
        staging_errored_ = true;
        if (hdr.eof)
        {
            ++frames_dropped_error_;
            ResetUvcStaging(*this);
        }
        return false;
    }

    if (!staging_errored_ && !staging_oversized_ && hdr.payload_length > 0u)
    {
        if (hdr.payload_length > kUvcMaxFrameBytes ||
            static_cast<usize>(staging_.meta.byte_length) > kUvcMaxFrameBytes - hdr.payload_length)
        {
            staging_oversized_ = true;
        }
        else
        {
            CopyBytes(staging_.data + staging_.meta.byte_length, pkt + hdr.payload_offset, hdr.payload_length);
            staging_.meta.byte_length += static_cast<u32>(hdr.payload_length);
        }
    }

    if (hdr.eof)
    {
        if (staging_errored_)
        {
            ++frames_dropped_error_;
            ResetUvcStaging(*this);
            return false;
        }
        if (staging_oversized_)
        {
            ++frames_dropped_oversized_;
            ResetUvcStaging(*this);
            return false;
        }
        if (staging_.meta.byte_length > 0u)
        {
            CommitUvcStagingFrame(*this);
        }
        ResetUvcStaging(*this);
        return true;
    }

    return !staging_oversized_;
}

bool UvcFrameRing::PopFrame(u8* out_buf, usize out_cap, UvcFrameMeta* out_meta)
{
    if (count_ == 0u)
    {
        return false;
    }
    UvcFrameSlot& slot = slots_[read_head_];
    if (!slot.valid)
    {
        return false;
    }
    if (out_buf != nullptr && out_cap < static_cast<usize>(slot.meta.byte_length))
    {
        return false;
    }
    if (out_buf != nullptr && slot.meta.byte_length > 0u)
    {
        CopyBytes(out_buf, slot.data, static_cast<usize>(slot.meta.byte_length));
    }
    if (out_meta != nullptr)
    {
        *out_meta = slot.meta;
    }

    slot.valid = false;
    ZeroBytes(&slot.meta, sizeof(slot.meta));
    read_head_ = (read_head_ + 1u) % kUvcRingSlots;
    --count_;
    ++frames_popped_;
    return true;
}

const UvcFrameSlot* UvcFrameRing::PeekFrame(u32 index_from_oldest) const
{
    if (index_from_oldest >= count_)
    {
        return nullptr;
    }
    const u32 idx = (read_head_ + index_from_oldest) % kUvcRingSlots;
    return slots_[idx].valid ? &slots_[idx] : nullptr;
}

UvcRingStats UvcFrameRing::GetStats() const
{
    UvcRingStats st{};
    st.queued_frames = count_;
    st.frames_completed = frames_completed_;
    st.frames_popped = frames_popped_;
    st.frames_dropped_error = frames_dropped_error_;
    st.frames_dropped_oversized = frames_dropped_oversized_;
    st.frames_overwritten = frames_overwritten_;
    st.malformed_packets = malformed_packets_;
    st.tracker_fid_toggles = tracker_.fid_toggles;
    st.tracker_last_completed_bytes = tracker_.last_completed_bytes;
    return st;
}

// ===========================================================================
// IPP Client Request Builders
// ===========================================================================

bool BuildValidateJob(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                      const char* job_name, const char* document_format, i32 copies)
{
    if (out == nullptr || printer_uri == nullptr || !IsSupportedIppVersion(ver_major, ver_minor) || request_id == 0u ||
        (request_id & 0x80000000u) != 0u)
    {
        return false;
    }
    ipp::MessageInit(out, ver_major, ver_minor, ipp::kOpValidateJob, request_id);
    if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage, "attributes-natural-language",
                            "en") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagUri, "printer-uri", printer_uri))
    {
        return false;
    }
    if (job_name != nullptr && job_name[0] != '\0')
    {
        if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagNameWithoutLanguage, "job-name", job_name))
        {
            return false;
        }
    }
    if (document_format != nullptr && document_format[0] != '\0')
    {
        if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagMimeMediaType, "document-format",
                                document_format))
        {
            return false;
        }
    }
    if (copies > 0)
    {
        if (!ipp::AddIntAttr(out, ipp::kTagJobAttributes, ipp::kTagInteger, "copies", copies))
        {
            return false;
        }
    }
    return true;
}

bool BuildCreateJob(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                    const char* job_name, const char* document_format, i32 copies)
{
    if (out == nullptr || printer_uri == nullptr || !IsSupportedIppVersion(ver_major, ver_minor) || request_id == 0u ||
        (request_id & 0x80000000u) != 0u)
    {
        return false;
    }
    ipp::MessageInit(out, ver_major, ver_minor, ipp::kOpCreateJob, request_id);
    if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage, "attributes-natural-language",
                            "en") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagUri, "printer-uri", printer_uri))
    {
        return false;
    }
    if (job_name != nullptr && job_name[0] != '\0')
    {
        if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagNameWithoutLanguage, "job-name", job_name))
        {
            return false;
        }
    }
    if (document_format != nullptr && document_format[0] != '\0')
    {
        if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagMimeMediaType, "document-format",
                                document_format))
        {
            return false;
        }
    }
    if (copies > 0)
    {
        if (!ipp::AddIntAttr(out, ipp::kTagJobAttributes, ipp::kTagInteger, "copies", copies))
        {
            return false;
        }
    }
    return true;
}

bool BuildSendDocument(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                       i32 job_id, const char* document_format, bool last_document)
{
    if (out == nullptr || printer_uri == nullptr || job_id <= 0 || !IsSupportedIppVersion(ver_major, ver_minor) ||
        request_id == 0u || (request_id & 0x80000000u) != 0u)
    {
        return false;
    }
    ipp::MessageInit(out, ver_major, ver_minor, ipp::kOpSendDocument, request_id);
    if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage, "attributes-natural-language",
                            "en") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagUri, "printer-uri", printer_uri) ||
        !ipp::AddIntAttr(out, ipp::kTagOperationAttributes, ipp::kTagInteger, "job-id", job_id) ||
        !ipp::AddBoolAttr(out, ipp::kTagOperationAttributes, "last-document", last_document))
    {
        return false;
    }
    if (document_format != nullptr && document_format[0] != '\0')
    {
        if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagMimeMediaType, "document-format",
                                document_format))
        {
            return false;
        }
    }
    return true;
}

bool BuildGetJobs(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                  const char* which_jobs, i32 limit)
{
    if (out == nullptr || printer_uri == nullptr || !IsSupportedIppVersion(ver_major, ver_minor) || request_id == 0u ||
        (request_id & 0x80000000u) != 0u)
    {
        return false;
    }
    ipp::MessageInit(out, ver_major, ver_minor, ipp::kOpGetJobs, request_id);
    if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagCharset, "attributes-charset", "utf-8") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagNaturalLanguage, "attributes-natural-language",
                            "en") ||
        !ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagUri, "printer-uri", printer_uri))
    {
        return false;
    }
    if (which_jobs != nullptr && which_jobs[0] != '\0')
    {
        if (!ipp::AddStringAttr(out, ipp::kTagOperationAttributes, ipp::kTagKeyword, "which-jobs", which_jobs))
        {
            return false;
        }
    }
    if (limit > 0)
    {
        if (!ipp::AddIntAttr(out, ipp::kTagOperationAttributes, ipp::kTagInteger, "limit", limit))
        {
            return false;
        }
    }
    return true;
}

// ===========================================================================
// Spinlock-Guarded Global Kernel Wrappers
// ===========================================================================

void SpoolerReset()
{
    SpoolerLockGuard guard(g_spooler_lock);
    g_spooler.Reset();
}

bool SpoolerAttachPrinter(u32 printer_idx, u8 slot_id, const drivers::usb::printer::UsbPrinterDescriptorInfo& desc,
                          const drivers::usb::printer::Ieee1284DeviceId* dev_id, const char* printer_uri)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.AttachPrinter(printer_idx, slot_id, desc, dev_id, printer_uri);
}

bool SpoolerDetachPrinter(u32 printer_idx)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.DetachPrinter(printer_idx);
}

bool SpoolerUpdatePortStatus(u32 printer_idx, u8 status_byte)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.UpdatePrinterPortStatus(printer_idx, status_byte);
}

bool SpoolerIngestBackchannel(u32 printer_idx, const u8* data, usize len)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.IngestPrinterBackchannel(printer_idx, data, len);
}

bool SpoolerSoftReset(u32 printer_idx)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.SoftResetPrinter(printer_idx);
}

void SpoolerSetSinkOps(const SpoolerSinkOps& ops)
{
    SpoolerLockGuard guard(g_spooler_lock);
    g_spooler.SetSinkOps(ops);
}

bool SpoolerHandleIppRequest(const u8* req_wire, usize req_len, u8* rsp_wire, usize rsp_cap, usize* out_rsp_len)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.HandleIppRequest(req_wire, req_len, rsp_wire, rsp_cap, out_rsp_len);
}

bool SpoolerCancelJob(u32 job_id)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.CancelJob(job_id);
}

u32 SpoolerPump(u32 max_chunks, SpoolerPumpStatus* out_status)
{
    u32 delivered = 0u;
    SpoolerPumpStatus final_status = SpoolerPumpStatus::Idle;
    for (u32 step = 0u; step < max_chunks; ++step)
    {
        SpoolerSinkOps ops{};
        u32 printer_idx = 0u;
        u8 usb_slot_id = 0u;
        u32 epoch = 0u;
        drivers::usb::printer::UsbPrintChunk chunk{};
        bool have_chunk = false;
        bool busy = false;

        {
            SpoolerLockGuard guard(g_spooler_lock);
            have_chunk = g_spooler.DequeueNextChunkForSink(&ops, &printer_idx, &usb_slot_id, &epoch, &chunk, &busy);
        }

        if (!have_chunk)
        {
            if (delivered == 0u && busy)
            {
                final_status = SpoolerPumpStatus::Busy;
            }
            break;
        }

        // Fail closed when no transport sink is registered: never silently
        // discard chunks or fabricate JobState::Completed (triage-D:H10 BS37).
        bool accepted = false;
        if (ops.write_chunk != nullptr)
        {
            accepted = ops.write_chunk(ops.ctx, printer_idx, usb_slot_id, &chunk);
        }

        {
            SpoolerLockGuard guard(g_spooler_lock);
            g_spooler.CompleteSinkChunk(printer_idx, epoch, chunk, accepted);
        }

        if (!accepted)
        {
            final_status = SpoolerPumpStatus::Backpressure;
            break;
        }
        ++delivered;
        final_status = SpoolerPumpStatus::Ok;
    }
    if (out_status != nullptr)
    {
        *out_status = final_status;
    }
    return delivered;
}

bool SpoolerGetJobInfo(u32 job_id, SpoolJobInfo* out)
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.GetJobInfo(job_id, out);
}

SpoolerStats SpoolerGetStats()
{
    SpoolerLockGuard guard(g_spooler_lock);
    return g_spooler.GetStats();
}

void UvcRingReset()
{
    SpoolerLockGuard guard(g_uvc_ring_lock);
    g_uvc_ring.Reset();
}

bool UvcRingIngestPacket(const u8* pkt, usize pkt_len)
{
    SpoolerLockGuard guard(g_uvc_ring_lock);
    return g_uvc_ring.IngestPacket(pkt, pkt_len);
}

bool UvcRingPopFrame(u8* out_buf, usize out_cap, UvcFrameMeta* out_meta)
{
    SpoolerLockGuard guard(g_uvc_ring_lock);
    return g_uvc_ring.PopFrame(out_buf, out_cap, out_meta);
}

UvcRingStats UvcRingGetStats()
{
    SpoolerLockGuard guard(g_uvc_ring_lock);
    return g_uvc_ring.GetStats();
}

void PrintSpoolerSelfTest()
{
    if (!SelfTestSpoolerIppLifecycle())
    {
        arch::SerialWrite("[print-spooler-selftest] FAIL (spooler-ipp)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x210Au);
        return;
    }
    if (!SelfTestUvcFrameRing())
    {
        arch::SerialWrite("[print-spooler-selftest] FAIL (uvc-ring)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x210Au);
        return;
    }
    if (!SelfTestGlobalWrappers())
    {
        arch::SerialWrite("[print-spooler-selftest] FAIL (global-wrappers)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x210Au);
        return;
    }
    arch::SerialWrite("[print-spooler-selftest] PASS "
                      "(16-job IPP v1.1/2.0 spooler + USB printer pause/reset + 4-slot UVC frame ring)\n");
}

} // namespace duetos::net::spooler
