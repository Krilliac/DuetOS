#pragma once

#include "drivers/usb/usb_printer.h"
#include "drivers/usb/uvc.h"
#include "net/ipp.h"
#include "util/types.h"

/*
 * DuetOS — Multi-Job IPP/USB Print Spooler & UVC Frame-Buffer Ring Bridge.
 *
 * Bridges:
 *   - `duetos::net::ipp` (RFC 8010 / RFC 8011 binary wire codec)
 *   - `duetos::drivers::usb::printer` (USB Printer Class 0x07 session + queue)
 *   - `duetos::drivers::usb::uvc` (UVC 1.1/1.5 payload header + frame tracker)
 *
 * Memory / stack discipline:
 *   - Both `PrintSpooler` and `UvcFrameRing` are large fixed-capacity tables
 *     and MUST live in BSS / static / caller-owned storage — never on a kernel
 *     stack.
 *   - Freestanding C++23: no STL, no heap, no floating point.
 */

namespace duetos::net::spooler
{

// Spooler bounded capacities.
inline constexpr u32 kSpoolerMaxPrinters = 4u;
inline constexpr u32 kSpoolerMaxJobs = 16u;
inline constexpr usize kSpoolerJobPayloadCap = 2048u;
inline constexpr usize kSpoolerJobNameMax = 48u;
inline constexpr usize kSpoolerDocFormatMax = 48u;
inline constexpr usize kSpoolerPrinterUriMax = 68u;
inline constexpr usize kSpoolerPrinterNameMax = 64u;
inline constexpr usize kSpoolerMakeModelMax = 68u;

// UVC frame-buffer ring bounded capacities.
inline constexpr u32 kUvcRingSlots = 4u;
inline constexpr usize kUvcMaxFrameBytes = 4096u;

// Additional RFC 8011 status codes not enumerated in `ipp.h`.
inline constexpr u16 kStatusClientErrorNotPossible = 0x0404u;
inline constexpr u16 kStatusServerErrorOperationNotSupported = 0x0501u;
inline constexpr u16 kStatusServerErrorNotAcceptingJobs = 0x0506u;

// RFC 8011 §5.4.11 `printer-state` enum values.
inline constexpr i32 kPrinterStateIdle = 3;
inline constexpr i32 kPrinterStateProcessing = 4;
inline constexpr i32 kPrinterStateStopped = 5;

// RFC 8011 §5.3.7 `job-state` enum values.
enum class JobState : i32
{
    Pending = 3,
    PendingHeld = 4,
    Processing = 5,
    ProcessingStopped = 6,
    Canceled = 7,
    Aborted = 8,
    Completed = 9,
};

/// Outcome of a `PrintSpooler::Pump` / `SpoolerPump` invocation.
enum class SpoolerPumpStatus : u8
{
    Ok = 0,
    Idle = 1,
    Busy = 2,
    Backpressure = 3,
};

/// Transport sink invoked by `SpoolerPump` / `PrintSpooler::Pump` for each
/// dequeued USB Printer chunk. Always invoked OUTSIDE the global spooler lock.
/// Return `true` when the chunk was accepted by the USB Bulk OUT transport, or
/// `false` on transient backpressure so the spooler retains the chunk cleanly
/// without data loss. When `write_chunk == nullptr` (no sink registered),
/// `Pump` / `SpoolerPump` fail closed (`Backpressure`, 0 chunks delivered) and
/// retain the pending chunk rather than marking jobs Completed.
/// GAP: USB printer bulk-OUT transport sink is not wired yet in kernel boot;
/// callers must install a sink via `SetSinkOps` / `SpoolerSetSinkOps` before
/// queued jobs can complete.
using SpoolerChunkSinkFn = bool (*)(void* ctx, u32 printer_idx, u8 usb_slot_id,
                                    const drivers::usb::printer::UsbPrintChunk* chunk);

struct SpoolerSinkOps
{
    SpoolerChunkSinkFn write_chunk;
    void* ctx;
};

struct SpoolJobInfo
{
    bool active;
    u32 job_id;
    u32 printer_idx;
    JobState state;
    i32 copies;
    bool document_closed;
    u32 payload_len;
    u32 staged_offset;
    u32 delivered_bytes;
    u32 chunks_delivered;
    char job_name[kSpoolerJobNameMax];
    char document_format[kSpoolerDocFormatMax];
};

struct SpoolJob
{
    bool active;
    bool document_closed;
    bool usb_final_enqueued;
    u32 job_id;
    u32 printer_idx;
    u32 submit_order;
    JobState state;
    i32 copies;
    u32 payload_len;
    u32 staged_offset;
    u32 delivered_bytes;
    u32 chunks_delivered;
    char job_name[kSpoolerJobNameMax];
    char document_format[kSpoolerDocFormatMax];
    u8 payload[kSpoolerJobPayloadCap];
};

struct SpoolPrinterSlot
{
    bool attached;
    bool in_flight;
    u32 reset_epoch;
    u32 active_job_id;
    bool has_pending_chunk;
    drivers::usb::printer::UsbPrintChunk pending_chunk;
    drivers::usb::printer::UsbPrinterSession session;
    char uri[kSpoolerPrinterUriMax];
    char name[kSpoolerPrinterNameMax];
    char make_and_model[kSpoolerMakeModelMax];
};

struct SpoolerStats
{
    u32 printers_attached;
    u32 active_jobs;
    u32 ipp_requests_handled;
    u32 ipp_requests_rejected;
    u32 jobs_submitted;
    u32 jobs_completed;
    u32 jobs_canceled;
    u32 chunks_delivered;
    u32 bytes_delivered;
    u32 not_ready_pauses;
    u32 sink_backpressure_events;
    u32 pump_busy_rejects;
    u32 soft_resets;
};

/// Multi-job IPP v1.1/2.0 + USB Printer Class spooler.
/// Allocate in BSS or caller-owned storage (never on stack).
struct PrintSpooler
{
    u32 next_job_id_;
    u32 next_submit_order_;
    u32 rr_cursor_;
    SpoolerSinkOps sink_ops_;
    SpoolPrinterSlot printers_[kSpoolerMaxPrinters];
    SpoolJob jobs_[kSpoolerMaxJobs];
    SpoolerStats stats_;

    // Scratch IPP message buffers kept inside the BSS/caller-owned spooler
    // instance so `HandleIppRequest` never places ~3 KiB of `IppMessage`
    // structs on the kernel stack.
    ipp::IppMessage req_scratch_;
    ipp::IppMessage rsp_scratch_;

    void Reset();

    bool AttachPrinter(u32 printer_idx, u8 slot_id, const drivers::usb::printer::UsbPrinterDescriptorInfo& desc,
                       const drivers::usb::printer::Ieee1284DeviceId* dev_id = nullptr,
                       const char* printer_uri = nullptr);
    bool DetachPrinter(u32 printer_idx);
    bool UpdatePrinterPortStatus(u32 printer_idx, u8 status_byte);
    bool IngestPrinterBackchannel(u32 printer_idx, const u8* data, usize len);
    bool SoftResetPrinter(u32 printer_idx);
    void SetSinkOps(const SpoolerSinkOps& ops);

    /// Decode an RFC 8010/8011 IPP wire request, execute the operation
    /// (`Print-Job`, `Validate-Job`, `Create-Job`, `Send-Document`,
    /// `Cancel-Job`, `Get-Job-Attributes`, `Get-Jobs`, or
    /// `Get-Printer-Attributes`), and encode the wire response.
    /// Returns `false` if the request wire is structurally malformed or
    /// `rsp_wire` cannot hold the encoded response.
    bool HandleIppRequest(const u8* req_wire, usize req_len, u8* rsp_wire, usize rsp_cap, usize* out_rsp_len);

    /// Cancel an active non-terminal job and purge its queued USB chunks.
    bool CancelJob(u32 job_id);

    /// Pump up to `max_chunks` print chunks from queued jobs through
    /// `SessionEnqueueJobData` / `SessionDequeueChunk` into `sink_ops_`.
    /// When `out_status != nullptr`, reports `SpoolerPumpStatus::Busy` if all
    /// eligible printers already have a chunk transfer `in_flight`, preventing
    /// out-of-order dequeue or `pending_chunk` clobbering.
    u32 Pump(u32 max_chunks, SpoolerPumpStatus* out_status = nullptr);

    /// Low-level split helpers used by the spinlock-guarded global wrapper
    /// so `SpoolerSinkOps::write_chunk` executes strictly outside the lock
    /// while serialized per-printer via `SpoolPrinterSlot::in_flight`.
    bool DequeueNextChunkForSink(SpoolerSinkOps* out_ops, u32* out_printer_idx, u8* out_slot_id, u32* out_epoch,
                                 drivers::usb::printer::UsbPrintChunk* out_chunk, bool* out_busy = nullptr);
    void CompleteSinkChunk(u32 printer_idx, u32 epoch, const drivers::usb::printer::UsbPrintChunk& chunk,
                           bool accepted);

    bool GetJobInfo(u32 job_id, SpoolJobInfo* out) const;
    SpoolerStats GetStats() const;
    const SpoolPrinterSlot* GetPrinter(u32 printer_idx) const;
};

// ---------------------------------------------------------------------------
// UVC Frame-Buffer Ring Bridge
// ---------------------------------------------------------------------------

struct UvcFrameMeta
{
    bool fid;
    bool has_pts;
    bool has_scr;
    bool still_image;
    u32 frame_seq;
    u32 pts;
    u32 scr_stc;
    u16 scr_sof;
    u32 byte_length;
};

struct UvcFrameSlot
{
    bool valid;
    UvcFrameMeta meta;
    u8 data[kUvcMaxFrameBytes];
};

struct UvcRingStats
{
    u32 queued_frames;
    u32 frames_completed;
    u32 frames_popped;
    u32 frames_dropped_error;
    u32 frames_dropped_oversized;
    u32 frames_overwritten;
    u32 malformed_packets;
    u32 tracker_fid_toggles;
    u32 tracker_last_completed_bytes;
};

/// Bounded UVC stream reassembly ring bridging `uvc::ParsePayloadHeader` and
/// `uvc::FrameTrackerIngest` into completed frame slots.
/// Allocate in BSS or caller-owned storage (never on stack).
struct UvcFrameRing
{
    drivers::usb::uvc::UvcFrameTracker tracker_;
    bool staging_active_;
    bool staging_errored_;
    bool staging_oversized_;
    u32 next_frame_seq_;
    u32 read_head_;
    u32 write_head_;
    u32 count_;
    u32 frames_completed_;
    u32 frames_popped_;
    u32 frames_dropped_error_;
    u32 frames_dropped_oversized_;
    u32 frames_overwritten_;
    u32 malformed_packets_;
    UvcFrameSlot staging_;
    UvcFrameSlot slots_[kUvcRingSlots];

    void Reset();

    /// Parse one raw UVC stream payload packet, advance `UvcFrameTracker`,
    /// append payload bytes into the staging buffer, and commit clean frames
    /// to the completed ring. Errored or oversized (> `kUvcMaxFrameBytes`)
    /// frames are discarded cleanly without touching prior completed slots.
    bool IngestPacket(const u8* pkt, usize pkt_len);

    /// Pop the oldest completed frame into `out_buf[0..out_cap)` and populate
    /// `out_meta`. Returns `false` without mutating the ring if empty or if
    /// `out_buf != nullptr && out_cap < frame.byte_length`.
    bool PopFrame(u8* out_buf, usize out_cap, UvcFrameMeta* out_meta);

    /// Zero-copy peek at completed slot `index_from_oldest` (0 = oldest).
    const UvcFrameSlot* PeekFrame(u32 index_from_oldest) const;

    UvcRingStats GetStats() const;
};

// ---------------------------------------------------------------------------
// IPP Client Request Builders (complementing `duetos::net::ipp`)
// ---------------------------------------------------------------------------

bool BuildValidateJob(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                      const char* job_name, const char* document_format, i32 copies);

bool BuildCreateJob(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                    const char* job_name, const char* document_format, i32 copies);

bool BuildSendDocument(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                       i32 job_id, const char* document_format, bool last_document);

bool BuildGetJobs(ipp::IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                  const char* which_jobs, i32 limit);

// ---------------------------------------------------------------------------
// Spinlock-Guarded Global Kernel Wrappers (BSS-backed)
// ---------------------------------------------------------------------------

void SpoolerReset();
bool SpoolerAttachPrinter(u32 printer_idx, u8 slot_id, const drivers::usb::printer::UsbPrinterDescriptorInfo& desc,
                          const drivers::usb::printer::Ieee1284DeviceId* dev_id = nullptr,
                          const char* printer_uri = nullptr);
bool SpoolerDetachPrinter(u32 printer_idx);
bool SpoolerUpdatePortStatus(u32 printer_idx, u8 status_byte);
bool SpoolerIngestBackchannel(u32 printer_idx, const u8* data, usize len);
bool SpoolerSoftReset(u32 printer_idx);
void SpoolerSetSinkOps(const SpoolerSinkOps& ops);
bool SpoolerHandleIppRequest(const u8* req_wire, usize req_len, u8* rsp_wire, usize rsp_cap, usize* out_rsp_len);
bool SpoolerCancelJob(u32 job_id);
u32 SpoolerPump(u32 max_chunks, SpoolerPumpStatus* out_status = nullptr);
bool SpoolerGetJobInfo(u32 job_id, SpoolJobInfo* out);
SpoolerStats SpoolerGetStats();

void UvcRingReset();
bool UvcRingIngestPacket(const u8* pkt, usize pkt_len);
bool UvcRingPopFrame(u8* out_buf, usize out_cap, UvcFrameMeta* out_meta);
UvcRingStats UvcRingGetStats();

/// Boot-time and hosted self-test exercising multi-job IPP Print-Job /
/// Create-Job + Send-Document / Cancel-Job / Get-Printer-Attributes /
/// Get-Jobs, USB printer paper-empty pause/resume + SOFT_RESET recovery,
/// and UVC multi-packet frame ring reassembly + error/oversize drop.
/// Emits `[print-spooler-selftest] PASS (...)\n` or `FAIL` + probe `0x210Au`.
void PrintSpoolerSelfTest();

} // namespace duetos::net::spooler
