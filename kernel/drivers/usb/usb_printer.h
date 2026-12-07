#pragma once

#include "util/types.h"

/*
 * DuetOS — USB Printer Class (0x07) driver core:
 *   - IEEE 1284 Device ID parser (2-byte BE length + `KEY:VAL;` pairs)
 *   - GET_PORT_STATUS decoder (Paper Empty / Selected / Not Error)
 *   - USB Printer Configuration descriptor parser (Class 0x07 / Subclass 0x01)
 *   - Bidirectional bulk status tracker and bounded print-job chunk queue
 *
 * Freestanding: depends only on `util/types.h`.
 */

namespace duetos::drivers::usb::printer
{

// USB Printer Class 1.1 constants.
inline constexpr u8 kClassPrinter = 0x07u;
inline constexpr u8 kSubClassPrinter = 0x01u;
inline constexpr u8 kProtoUnidirectional = 0x01u;
inline constexpr u8 kProtoBidirectional = 0x02u;
inline constexpr u8 kProtoIeee1284_4 = 0x03u;

// Standard USB descriptor types (scoped inside printer namespace).
inline constexpr u8 kDescTypeConfig = 0x02u;
inline constexpr u8 kDescTypeInterface = 0x04u;
inline constexpr u8 kDescTypeEndpoint = 0x05u;

// Printer class-specific control requests (USB Printer Class 1.1 §4.2).
inline constexpr u8 kReqGetDeviceId = 0x00u;
inline constexpr u8 kReqGetPortStatus = 0x01u;
inline constexpr u8 kReqSoftReset = 0x02u;

// GET_PORT_STATUS bit masks (USB Printer Class 1.1 §4.2.2).
inline constexpr u8 kPortStatusNotError = 1u << 3;   // 0x08: 1 = no error
inline constexpr u8 kPortStatusSelected = 1u << 4;   // 0x10: 1 = selected / online
inline constexpr u8 kPortStatusPaperEmpty = 1u << 5; // 0x20: 1 = paper empty

// Bounded field & queue limits.
inline constexpr usize kMaxDeviceIdWireBytes = 4096u;
inline constexpr usize kDeviceIdFieldMax = 64u;
inline constexpr usize kDeviceIdCmdMax = 96u;
inline constexpr usize kDeviceIdShortMax = 32u;
inline constexpr usize kBackchannelMaxBytes = 64u;
inline constexpr u32 kPrintQueueSlots = 8u;
inline constexpr usize kPrintChunkMaxBytes = 64u;

struct UsbPrinterDescriptorInfo
{
    bool valid;
    u8 config_value;
    u8 interface_num;
    u8 alt_setting;
    u8 protocol;
    u8 ep_bulk_out;
    u16 ep_bulk_out_mps;
    u8 ep_bulk_in;
    u16 ep_bulk_in_mps;

    bool IsBidirectional() const
    {
        return (protocol == kProtoBidirectional || protocol == kProtoIeee1284_4) && ep_bulk_in != 0u;
    }
};

struct Ieee1284DeviceId
{
    bool valid;
    bool has_mfg;
    bool has_mdl;
    bool has_cmd;
    bool has_cls;
    bool has_des;
    bool truncated_field;
    u16 declared_length;
    u16 pair_count;
    char mfg[kDeviceIdFieldMax];
    char mdl[kDeviceIdFieldMax];
    char cmd[kDeviceIdCmdMax];
    char cls[kDeviceIdShortMax];
    char des[kDeviceIdFieldMax];
};

struct UsbPrinterPortStatus
{
    u8 raw;
    bool paper_empty;
    bool selected;
    bool not_error;

    bool IsReady() const { return selected && not_error && !paper_empty; }
};

struct UsbPrintChunk
{
    u32 job_id;
    u16 sequence;
    u16 length;
    bool final_chunk;
    u8 data[kPrintChunkMaxBytes];
};

enum class PrintDequeueResult : u8
{
    Ok = 0,
    Empty = 1,
    PrinterNotReady = 2,
    Detached = 3,
};

struct UsbPrinterSession
{
    bool attached;
    u8 slot_id;
    UsbPrinterDescriptorInfo desc;
    Ieee1284DeviceId device_id;
    UsbPrinterPortStatus port_status;

    // Bidirectional status tracking.
    u32 status_polls;
    u32 paper_empty_events;
    u32 error_events;
    u32 backchannel_messages;
    u32 backchannel_bytes_rx;
    u8 last_backchannel_len;
    char last_backchannel[kBackchannelMaxBytes];

    // Bounded FIFO print-job chunk queue.
    u32 queue_head;
    u32 queue_tail;
    u32 queue_count;
    u16 next_sequence;
    u32 chunks_enqueued_total;
    u32 chunks_dequeued_total;
    u32 bytes_enqueued_total;
    u32 bytes_dequeued_total;
    u32 jobs_cancelled;
    UsbPrintChunk queue[kPrintQueueSlots];
};

/// Parse a USB Configuration Descriptor tree for a USB Printer Class (0x07)
/// interface and its Bulk OUT (and optional bidirectional Bulk IN) endpoints.
bool ParseConfigDescriptor(const u8* buf, usize len, UsbPrinterDescriptorInfo* out);

/// Parse an IEEE 1284 Device ID response buffer (2-byte big-endian total
/// length prefix + semicolon-delimited `KEY:VAL;` pairs) into bounded,
/// NUL-terminated fixed char arrays. Rejects missing, truncated, or oversized
/// lengths cleanly.
bool ParseIeee1284DeviceId(const u8* buf, usize buf_len, Ieee1284DeviceId* out);

/// Decode a USB Printer Class `GET_PORT_STATUS` byte into structured flags.
UsbPrinterPortStatus DecodePortStatus(u8 status_byte);

/// Encode structured printer port status flags into a `GET_PORT_STATUS` byte.
u8 EncodePortStatus(const UsbPrinterPortStatus& st);

/// Reset a `UsbPrinterSession` to a clean detached state.
void SessionReset(UsbPrinterSession* session);

/// Attach `session` to xHCI `slot_id` using a parsed `UsbPrinterDescriptorInfo`.
/// Initializes `port_status` to Selected + Not Error (ready).
bool SessionAttach(UsbPrinterSession* session, u8 slot_id, const UsbPrinterDescriptorInfo& desc);

/// Detach `session`, flushing any queued print chunks cleanly.
void SessionDetach(UsbPrinterSession* session);

/// Update `session`'s port status from a raw `GET_PORT_STATUS` byte and
/// record poll / paper-empty / error transition counters.
bool SessionUpdatePortStatus(UsbPrinterSession* session, u8 status_byte);

/// Ingest a Bulk IN back-channel status message on a bidirectional printer.
/// Rejects when detached, unidirectional, or empty/null input.
bool SessionIngestBackchannel(UsbPrinterSession* session, const u8* data, usize len);

/// Atomically slice `data[0..len)` into bounded `<= kPrintChunkMaxBytes` chunks
/// and enqueue them for `job_id`. Returns false without mutating the queue if
/// detached, `job_id == 0`, invalid buffer, or insufficient free queue slots.
bool SessionEnqueueJobData(UsbPrinterSession* session, u32 job_id, const u8* data, usize len, bool final_chunk,
                           u32* out_chunks_enqueued);

/// Dequeue the next print chunk into `out`. Refuses with `PrinterNotReady`
/// when `port_status` indicates Paper Empty, Error, or Not Selected.
PrintDequeueResult SessionDequeueChunk(UsbPrinterSession* session, UsbPrintChunk* out);

/// Remove all queued chunks belonging to `job_id` while preserving chunks from
/// other jobs in FIFO order. Returns the number of chunks dropped.
u32 SessionCancelJob(UsbPrinterSession* session, u32 job_id);

/// Issue a USB Printer Class SOFT_RESET state transition: flushes the chunk
/// queue and clears the transient error latch in `port_status`.
void SessionSoftReset(UsbPrinterSession* session);

// ---------------------------------------------------------------------------
// Wave 23: Decoupled Bulk-Out/In & IEEE 1284 Status Polling Framing Hooks
// ---------------------------------------------------------------------------

// Class-specific USB request-type bytes (USB Printer Class 1.1 §4.2).
inline constexpr u8 kReqTypeClassInterfaceIn = 0xA1u;
inline constexpr u8 kReqTypeClassInterfaceOut = 0x21u;

/// Wire parameters for a USB Printer class-specific EP0 control setup packet.
struct UsbPrinterControlSetup
{
    u8 bm_request_type;
    u8 b_request;
    u16 w_value;
    u16 w_index;
    u16 w_length;
};

/// Decoupled USB transport callbacks (zero `xhci*` header coupling).
struct UsbPrinterTransportOps
{
    void* ctx;
    bool (*control_in)(void* ctx, u8 slot_id, const UsbPrinterControlSetup& setup, u8* out_buf, usize out_cap,
                       usize* actual_len);
    bool (*control_out)(void* ctx, u8 slot_id, const UsbPrinterControlSetup& setup);
    bool (*bulk_out)(void* ctx, u8 slot_id, u8 ep_addr, const u8* data, usize len, usize* transferred);
    bool (*bulk_in)(void* ctx, u8 slot_id, u8 ep_addr, u8* out_buf, usize out_cap, usize* received);
};

/// Framing host binding a `UsbPrinterSession` to registered USB transport hooks.
struct UsbPrinterPipeHost
{
    UsbPrinterSession* session;
    UsbPrinterTransportOps ops;
    u32 device_id_fetches_ok;
    u32 device_id_fetches_err;
    u32 status_polls_ok;
    u32 status_polls_err;
    u32 bulk_out_ok;
    u32 bulk_out_err;
    u32 bulk_in_ok;
    u32 bulk_in_err;
    u32 soft_resets_sent;
};

/// Build an IEEE 1284 `GET_DEVICE_ID` setup packet (USB Printer Class 1.1 §4.2.1).
UsbPrinterControlSetup BuildGetDeviceIdSetup(u8 config_index, u8 interface_num, u8 alt_setting, u16 max_len);

/// Build a `GET_PORT_STATUS` setup packet (USB Printer Class 1.1 §4.2.2).
UsbPrinterControlSetup BuildGetPortStatusSetup(u8 interface_num);

/// Build a `SOFT_RESET` setup packet (USB Printer Class 1.1 §4.2.3).
UsbPrinterControlSetup BuildSoftResetSetup(u8 interface_num);

/// Bind `host` to `session` and decoupled USB transport callbacks `ops`.
void PipeHostInit(UsbPrinterPipeHost* host, UsbPrinterSession* session, const UsbPrinterTransportOps& ops);

/// Issue `GET_DEVICE_ID` over `ops.control_in`, parse the IEEE 1284 Device ID,
/// and store the decoded identity in `host->session->device_id`.
bool PipeHostFetchDeviceId(UsbPrinterPipeHost* host, u8* scratch, usize scratch_cap);

/// Issue `GET_PORT_STATUS` over `ops.control_in` and update `session->port_status`.
bool PipeHostPollPortStatus(UsbPrinterPipeHost* host);

/// Pump up to `max_chunks` queued print chunks over `ops.bulk_out`. Retains the
/// head chunk intact on transport backpressure/failure without data loss.
PrintDequeueResult PipeHostPumpBulkOut(UsbPrinterPipeHost* host, u32 max_chunks, u32* out_sent = nullptr);

/// Poll one Bulk IN back-channel status frame on a bidirectional printer via
/// `ops.bulk_in` and feed it to `SessionIngestBackchannel`.
bool PipeHostPollBackchannel(UsbPrinterPipeHost* host, u8* scratch, usize scratch_cap);

/// Send `SOFT_RESET` over `ops.control_out` and reset the session queue/status.
bool PipeHostSoftReset(UsbPrinterPipeHost* host);

} // namespace duetos::drivers::usb::printer
