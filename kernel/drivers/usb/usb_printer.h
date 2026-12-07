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

} // namespace duetos::drivers::usb::printer
