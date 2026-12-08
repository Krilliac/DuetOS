#pragma once

#include "util/types.h"

/*
 * DuetOS — USB Attached SCSI (UAS, USB Class 0x08 / Subclass 0x06 / Protocol 0x62).
 *
 * Freestanding wire-level Information Unit (IU) encoders/decoders, 16-bit
 * stream tag validation, and Pipe Usage class-specific descriptor (0x24)
 * endpoint classification.
 *
 * Wire conventions (USB-IF UAS r1.0 / T10 UAS-2):
 *   - All multi-byte fields inside UAS Information Units are BIG-endian.
 *   - USB descriptors (Configuration / Interface / Endpoint / Pipe Usage /
 *     SuperSpeed Endpoint Companion) are LITTLE-endian.
 *   - Zero heap, zero STL, zero host-controller dependency.
 */

namespace duetos::drivers::usb::uas
{

// USB Mass Storage UAS interface identification.
inline constexpr u8 kUsbClassMsc = 0x08u;
inline constexpr u8 kUsbSubClassScsi = 0x06u;
inline constexpr u8 kUsbProtoBbb = 0x50u;
inline constexpr u8 kUsbProtoUas = 0x62u;

// Standard and UAS class-specific descriptor types.
inline constexpr u8 kDescTypeConfig = 0x02u;
inline constexpr u8 kDescTypeInterface = 0x04u;
inline constexpr u8 kDescTypeEndpoint = 0x05u;
inline constexpr u8 kDescTypePipeUsage = 0x24u;
inline constexpr u8 kDescTypeSsEpCompanion = 0x30u;

// UAS Pipe Usage descriptor bPipeID values (UAS r1.0 §5.2.3).
inline constexpr u8 kPipeIdCommand = 0x01u;
inline constexpr u8 kPipeIdStatus = 0x02u;
inline constexpr u8 kPipeIdDataIn = 0x03u;
inline constexpr u8 kPipeIdDataOut = 0x04u;

// UAS Information Unit IDs (UAS-2 §6.2).
inline constexpr u8 kIuIdCommand = 0x01u;
inline constexpr u8 kIuIdSense = 0x03u;
inline constexpr u8 kIuIdResponse = 0x04u;
inline constexpr u8 kIuIdTaskMgmt = 0x05u;
inline constexpr u8 kIuIdReadReady = 0x06u;
inline constexpr u8 kIuIdWriteReady = 0x07u;

// UAS 16-bit stream tag bounds (0x0000 and 0xFFFF are reserved).
inline constexpr u16 kTagReservedZero = 0x0000u;
inline constexpr u16 kTagUntagged = 0x0001u;
inline constexpr u16 kTagMinTagged = 0x0002u;
inline constexpr u16 kTagMaxValid = 0xFFFEu;
inline constexpr u16 kTagReservedMax = 0xFFFFu;

// Command IU task attributes (bits [2:0] of byte 4).
inline constexpr u8 kTaskAttrSimple = 0x00u;
inline constexpr u8 kTaskAttrHeadOfQueue = 0x01u;
inline constexpr u8 kTaskAttrOrdered = 0x02u;
inline constexpr u8 kTaskAttrAca = 0x04u;

// Task Management IU function codes (SAM-5 / UAS-2 §6.2.3).
inline constexpr u8 kTmfAbortTask = 0x01u;
inline constexpr u8 kTmfAbortTaskSet = 0x02u;
inline constexpr u8 kTmfClearTaskSet = 0x04u;
inline constexpr u8 kTmfLogicalUnitReset = 0x08u;
inline constexpr u8 kTmfITNexusReset = 0x10u;
inline constexpr u8 kTmfClearAca = 0x40u;
inline constexpr u8 kTmfQueryTask = 0x80u;
inline constexpr u8 kTmfQueryTaskSet = 0x81u;
inline constexpr u8 kTmfQueryAsyncEvent = 0x82u;

// Response IU response codes (UAS-2 §6.2.5).
inline constexpr u8 kRespTaskMgmtComplete = 0x00u;
inline constexpr u8 kRespInvalidIu = 0x02u;
inline constexpr u8 kRespTaskMgmtNotSupported = 0x04u;
inline constexpr u8 kRespTaskMgmtFailed = 0x05u;
inline constexpr u8 kRespTaskMgmtSucceeded = 0x08u;
inline constexpr u8 kRespIncorrectLun = 0x09u;
inline constexpr u8 kRespOverlappedTag = 0x0Au;

// IU wire-size constants.
inline constexpr usize kCommandIuMinBytes = 32u;
inline constexpr usize kCommandIuMaxCdbBytes = 32u;
inline constexpr usize kSenseIuHeaderBytes = 16u;
inline constexpr usize kSenseIuMaxSenseCopy = 64u;
inline constexpr usize kResponseIuBytes = 8u;
inline constexpr usize kTaskMgmtIuBytes = 16u;
inline constexpr usize kReadyIuBytes = 4u;

namespace detail
{

inline void ZeroMem(void* dst, usize count)
{
    auto* p = static_cast<u8*>(dst);
    for (usize i = 0u; i < count; ++i)
    {
        p[i] = 0u;
    }
}

inline u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

inline u16 ReadBe16(const u8* p)
{
    return static_cast<u16>((static_cast<u16>(p[0]) << 8u) | static_cast<u16>(p[1]));
}

inline u64 ReadBe64(const u8* p)
{
    u64 v = 0ULL;
    for (usize i = 0u; i < 8u; ++i)
    {
        v = (v << 8u) | static_cast<u64>(p[i]);
    }
    return v;
}

inline void WriteBe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[1] = static_cast<u8>(v & 0xFFu);
}

inline void WriteBe64(u8* p, u64 v)
{
    for (usize i = 0u; i < 8u; ++i)
    {
        p[i] = static_cast<u8>((v >> (56u - (i * 8u))) & 0xFFu);
    }
}

} // namespace detail

/// Validate a 16-bit UAS IU tag (`0x0001..0xFFFE`).
inline constexpr bool UasIsValidTag(u16 tag)
{
    return tag >= kTagUntagged && tag <= kTagMaxValid;
}

/// Validate a UAS stream tag against the negotiated xHCI bulk stream count.
/// When `max_streams == 0` (High-Speed UAS without SuperSpeed streams), any
/// valid UAS tag (`0x0001..0xFFFE`) is accepted.
inline constexpr bool UasIsValidStreamTag(u16 tag, u16 max_streams)
{
    if (!UasIsValidTag(tag))
    {
        return false;
    }
    if (max_streams == 0u)
    {
        return true;
    }
    return tag <= max_streams;
}

/// Encode a single-level SAM-5 peripheral device LUN (0..255) into the 8-byte
/// big-endian LUN field carried by UAS Command / Task Management IUs.
inline constexpr u64 UasEncodeSimpleLun(u8 lun)
{
    return static_cast<u64>(lun) << 48u;
}

/// Extract a single-level SAM-5 peripheral device LUN from an 8-byte UAS LUN.
inline constexpr u8 UasDecodeSimpleLun(u64 sam_lun)
{
    return static_cast<u8>((sam_lun >> 48u) & 0xFFu);
}

/// Mapped UAS bulk pipes parsed from a USB Configuration Descriptor.
struct UasPipeMap
{
    bool valid;
    u8 config_value;
    u8 interface_num;
    u8 alt_setting;

    u8 cmd_ep;
    u16 cmd_mps;

    u8 status_ep;
    u16 status_mps;
    u16 status_max_streams;

    u8 data_in_ep;
    u16 data_in_mps;
    u16 data_in_max_streams;

    u8 data_out_ep;
    u16 data_out_mps;
    u16 data_out_max_streams;

    bool HasAllPipes() const { return cmd_ep != 0u && status_ep != 0u && data_in_ep != 0u && data_out_ep != 0u; }
};

/// Decoded / encodable UAS Command IU (ID 0x01).
struct CommandIu
{
    u16 tag;
    u8 priority;  // 4-bit task priority (0..15)
    u8 task_attr; // 3-bit task attribute (kTaskAttrSimple, etc.)
    u64 lun;      // 8-byte SAM LUN
    u8 cdb_len;   // 1..32 bytes
    u8 cdb[kCommandIuMaxCdbBytes];
};

/// Decoded / encodable UAS Sense IU (ID 0x03).
struct SenseIu
{
    u16 tag;
    u16 status_qualifier;
    u8 scsi_status;
    u16 sense_len; // Total sense bytes declared on the wire
    u8 sense_copied;
    u8 sense_data[kSenseIuMaxSenseCopy];
};

/// Decoded / encodable UAS Response IU (ID 0x04).
struct ResponseIu
{
    u16 tag;
    u8 add_response_info[3];
    u8 response_code;
};

/// Decoded / encodable UAS Task Management IU (ID 0x05).
struct TaskMgmtIu
{
    u16 tag;
    u8 function;
    u16 task_tag;
    u64 lun;
};

/// Decoded / encodable UAS Read Ready (0x06) or Write Ready (0x07) IU.
struct ReadyIu
{
    u8 iu_id;
    u16 tag;
};

/// Walk a USB Configuration Descriptor tree for a UAS interface
/// (class 0x08, subclass 0x06, protocol 0x62) and map its 4 bulk endpoints
/// using their accompanying Pipe Usage (0x24) and optional SuperSpeed
/// Endpoint Companion (0x30) descriptors.
inline bool ParsePipeUsageConfig(const u8* buf, usize len, UasPipeMap* out)
{
    if (out == nullptr)
    {
        return false;
    }
    detail::ZeroMem(out, sizeof(*out));
    if (buf == nullptr || len < 9u)
    {
        return false;
    }

    const u8 cfg_len = buf[0];
    if (cfg_len < 9u || buf[1] != kDescTypeConfig)
    {
        return false;
    }
    const u16 w_total = detail::ReadLe16(buf + 2u);
    if (static_cast<usize>(w_total) < static_cast<usize>(cfg_len) || static_cast<usize>(w_total) > len)
    {
        return false;
    }

    const usize total = static_cast<usize>(w_total);
    usize off = static_cast<usize>(cfg_len);

    bool in_uas_iface = false;
    bool have_pending_ep = false;
    u8 pending_ep = 0u;
    u16 pending_mps = 0u;
    u16 pending_streams = 0u;
    UasPipeMap cur{};

    auto commit_if_complete = [&]() -> bool
    {
        if (in_uas_iface && cur.HasAllPipes())
        {
            *out = cur;
            out->valid = true;
            return true;
        }
        return false;
    };

    while (off < total)
    {
        if (off + 2u > total)
        {
            detail::ZeroMem(out, sizeof(*out));
            return false;
        }
        const u8 b_len = buf[off];
        const u8 b_type = buf[off + 1u];
        if (b_len < 2u || off + static_cast<usize>(b_len) > total)
        {
            detail::ZeroMem(out, sizeof(*out));
            return false;
        }
        const u8* d = buf + off;

        if (b_type == kDescTypeInterface)
        {
            if (b_len < 9u)
            {
                detail::ZeroMem(out, sizeof(*out));
                return false;
            }
            if (commit_if_complete())
            {
                return true;
            }
            have_pending_ep = false;
            if (d[5] == kUsbClassMsc && d[6] == kUsbSubClassScsi && d[7] == kUsbProtoUas)
            {
                detail::ZeroMem(&cur, sizeof(cur));
                cur.config_value = buf[5];
                cur.interface_num = d[2];
                cur.alt_setting = d[3];
                in_uas_iface = true;
            }
            else
            {
                in_uas_iface = false;
            }
        }
        else if (b_type == kDescTypeEndpoint)
        {
            if (b_len < 7u)
            {
                detail::ZeroMem(out, sizeof(*out));
                return false;
            }
            have_pending_ep = false;
            if (in_uas_iface)
            {
                const u8 attr = d[3] & 0x03u;
                if (attr == 0x02u) // Bulk endpoint
                {
                    pending_ep = d[2];
                    pending_mps = detail::ReadLe16(d + 4u);
                    pending_streams = 0u;
                    have_pending_ep = true;
                }
            }
        }
        else if (b_type == kDescTypeSsEpCompanion)
        {
            if (b_len < 6u)
            {
                detail::ZeroMem(out, sizeof(*out));
                return false;
            }
            if (in_uas_iface && have_pending_ep)
            {
                const u8 max_streams_exp = d[3] & 0x1Fu;
                if (max_streams_exp > 0u && max_streams_exp <= 15u)
                {
                    pending_streams = static_cast<u16>(1u << max_streams_exp);
                }
            }
        }
        else if (b_type == kDescTypePipeUsage)
        {
            if (b_len < 4u)
            {
                detail::ZeroMem(out, sizeof(*out));
                return false;
            }
            if (in_uas_iface && have_pending_ep)
            {
                const u8 pipe_id = d[2];
                const bool is_in = (pending_ep & 0x80u) != 0u;
                switch (pipe_id)
                {
                case kPipeIdCommand:
                    if (!is_in && cur.cmd_ep == 0u)
                    {
                        cur.cmd_ep = pending_ep;
                        cur.cmd_mps = pending_mps;
                    }
                    break;
                case kPipeIdStatus:
                    if (is_in && cur.status_ep == 0u)
                    {
                        cur.status_ep = pending_ep;
                        cur.status_mps = pending_mps;
                        cur.status_max_streams = pending_streams;
                    }
                    break;
                case kPipeIdDataIn:
                    if (is_in && cur.data_in_ep == 0u)
                    {
                        cur.data_in_ep = pending_ep;
                        cur.data_in_mps = pending_mps;
                        cur.data_in_max_streams = pending_streams;
                    }
                    break;
                case kPipeIdDataOut:
                    if (!is_in && cur.data_out_ep == 0u)
                    {
                        cur.data_out_ep = pending_ep;
                        cur.data_out_mps = pending_mps;
                        cur.data_out_max_streams = pending_streams;
                    }
                    break;
                default:
                    break;
                }
                have_pending_ep = false;
            }
        }

        off += static_cast<usize>(b_len);
    }

    if (commit_if_complete())
    {
        return true;
    }

    detail::ZeroMem(out, sizeof(*out));
    return false;
}

/// Encode a UAS Command IU into wire bytes (32..48 bytes).
inline bool EncodeCommandIu(const CommandIu& iu, u8* out, usize out_cap, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out == nullptr || !UasIsValidTag(iu.tag) || iu.cdb_len == 0u || iu.cdb_len > kCommandIuMaxCdbBytes)
    {
        return false;
    }
    if (iu.priority > 0x0Fu || (iu.task_attr & static_cast<u8>(~0x07u)) != 0u)
    {
        return false;
    }

    // Additional CDB length is expressed in 4-byte dwords beyond the base 16-byte CDB.
    usize extra_bytes = 0u;
    if (iu.cdb_len > 16u)
    {
        extra_bytes = ((static_cast<usize>(iu.cdb_len) - 16u) + 3u) & ~static_cast<usize>(3u);
    }
    const usize wire_len = kCommandIuMinBytes + extra_bytes;
    if (out_cap < wire_len)
    {
        return false;
    }

    detail::ZeroMem(out, wire_len);
    out[0] = kIuIdCommand;
    out[1] = 0u;
    detail::WriteBe16(out + 2u, iu.tag);
    out[4] = static_cast<u8>((static_cast<u32>(iu.priority) << 3u) | (static_cast<u32>(iu.task_attr) & 0x07u));
    out[5] = 0u;
    out[6] = static_cast<u8>(extra_bytes & 0xFCu); // bits [7:2] = additional CDB length in dwords
    out[7] = 0u;
    detail::WriteBe64(out + 8u, iu.lun);
    for (usize i = 0u; i < static_cast<usize>(iu.cdb_len); ++i)
    {
        out[16u + i] = iu.cdb[i];
    }

    if (out_len != nullptr)
    {
        *out_len = wire_len;
    }
    return true;
}

/// Decode a UAS Command IU from wire bytes.
inline bool DecodeCommandIu(const u8* buf, usize len, CommandIu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    detail::ZeroMem(out, sizeof(*out));
    if (buf == nullptr || len < kCommandIuMinBytes || buf[0] != kIuIdCommand)
    {
        return false;
    }

    const u16 tag = detail::ReadBe16(buf + 2u);
    if (!UasIsValidTag(tag))
    {
        return false;
    }
    const usize extra_bytes = static_cast<usize>(buf[6] & 0xFCu);
    const usize cdb_total = 16u + extra_bytes;
    if (cdb_total > kCommandIuMaxCdbBytes || len < (kCommandIuMinBytes + extra_bytes))
    {
        return false;
    }

    out->tag = tag;
    out->priority = static_cast<u8>((buf[4] >> 3u) & 0x0Fu);
    out->task_attr = static_cast<u8>(buf[4] & 0x07u);
    out->lun = detail::ReadBe64(buf + 8u);
    out->cdb_len = static_cast<u8>(cdb_total);
    for (usize i = 0u; i < cdb_total; ++i)
    {
        out->cdb[i] = buf[16u + i];
    }
    return true;
}

/// Encode a UAS Sense IU into wire bytes (`16 + sense_len`).
inline bool EncodeSenseIu(const SenseIu& iu, u8* out, usize out_cap, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out == nullptr || !UasIsValidTag(iu.tag) || iu.sense_copied > kSenseIuMaxSenseCopy)
    {
        return false;
    }
    const usize copy_len = static_cast<usize>(iu.sense_copied);
    const usize wire_len = kSenseIuHeaderBytes + copy_len;
    if (out_cap < wire_len)
    {
        return false;
    }

    detail::ZeroMem(out, wire_len);
    out[0] = kIuIdSense;
    out[1] = 0u;
    detail::WriteBe16(out + 2u, iu.tag);
    detail::WriteBe16(out + 4u, iu.status_qualifier);
    out[6] = iu.scsi_status;
    detail::WriteBe16(out + 14u, static_cast<u16>(copy_len));
    for (usize i = 0u; i < copy_len; ++i)
    {
        out[kSenseIuHeaderBytes + i] = iu.sense_data[i];
    }

    if (out_len != nullptr)
    {
        *out_len = wire_len;
    }
    return true;
}

/// Decode a UAS Sense IU from wire bytes.
inline bool DecodeSenseIu(const u8* buf, usize len, SenseIu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    detail::ZeroMem(out, sizeof(*out));
    if (buf == nullptr || len < kSenseIuHeaderBytes || buf[0] != kIuIdSense)
    {
        return false;
    }

    const u16 tag = detail::ReadBe16(buf + 2u);
    if (!UasIsValidTag(tag))
    {
        return false;
    }
    const u16 sense_len = detail::ReadBe16(buf + 14u);
    if (static_cast<usize>(sense_len) > (len - kSenseIuHeaderBytes))
    {
        return false;
    }

    out->tag = tag;
    out->status_qualifier = detail::ReadBe16(buf + 4u);
    out->scsi_status = buf[6];
    out->sense_len = sense_len;
    const usize copy_len =
        (static_cast<usize>(sense_len) < kSenseIuMaxSenseCopy) ? static_cast<usize>(sense_len) : kSenseIuMaxSenseCopy;
    out->sense_copied = static_cast<u8>(copy_len);
    for (usize i = 0u; i < copy_len; ++i)
    {
        out->sense_data[i] = buf[kSenseIuHeaderBytes + i];
    }
    return true;
}

/// Encode an 8-byte UAS Response IU.
inline bool EncodeResponseIu(const ResponseIu& iu, u8* out, usize out_cap, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out == nullptr || out_cap < kResponseIuBytes || !UasIsValidTag(iu.tag))
    {
        return false;
    }

    out[0] = kIuIdResponse;
    out[1] = 0u;
    detail::WriteBe16(out + 2u, iu.tag);
    out[4] = iu.add_response_info[0];
    out[5] = iu.add_response_info[1];
    out[6] = iu.add_response_info[2];
    out[7] = iu.response_code;
    if (out_len != nullptr)
    {
        *out_len = kResponseIuBytes;
    }
    return true;
}

/// Decode an 8-byte UAS Response IU.
inline bool DecodeResponseIu(const u8* buf, usize len, ResponseIu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    detail::ZeroMem(out, sizeof(*out));
    if (buf == nullptr || len < kResponseIuBytes || buf[0] != kIuIdResponse)
    {
        return false;
    }
    const u16 tag = detail::ReadBe16(buf + 2u);
    if (!UasIsValidTag(tag))
    {
        return false;
    }

    out->tag = tag;
    out->add_response_info[0] = buf[4];
    out->add_response_info[1] = buf[5];
    out->add_response_info[2] = buf[6];
    out->response_code = buf[7];
    return true;
}

/// Encode a 16-byte UAS Task Management IU.
inline bool EncodeTaskMgmtIu(const TaskMgmtIu& iu, u8* out, usize out_cap, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out == nullptr || out_cap < kTaskMgmtIuBytes || !UasIsValidTag(iu.tag) || iu.function == 0u)
    {
        return false;
    }
    if ((iu.function == kTmfAbortTask || iu.function == kTmfQueryTask) && !UasIsValidTag(iu.task_tag))
    {
        return false;
    }

    detail::ZeroMem(out, kTaskMgmtIuBytes);
    out[0] = kIuIdTaskMgmt;
    out[1] = 0u;
    detail::WriteBe16(out + 2u, iu.tag);
    out[4] = iu.function;
    out[5] = 0u;
    detail::WriteBe16(out + 6u, iu.task_tag);
    detail::WriteBe64(out + 8u, iu.lun);
    if (out_len != nullptr)
    {
        *out_len = kTaskMgmtIuBytes;
    }
    return true;
}

/// Decode a 16-byte UAS Task Management IU.
inline bool DecodeTaskMgmtIu(const u8* buf, usize len, TaskMgmtIu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    detail::ZeroMem(out, sizeof(*out));
    if (buf == nullptr || len < kTaskMgmtIuBytes || buf[0] != kIuIdTaskMgmt)
    {
        return false;
    }
    const u16 tag = detail::ReadBe16(buf + 2u);
    if (!UasIsValidTag(tag) || buf[4] == 0u)
    {
        return false;
    }

    out->tag = tag;
    out->function = buf[4];
    out->task_tag = detail::ReadBe16(buf + 6u);
    out->lun = detail::ReadBe64(buf + 8u);
    return true;
}

/// Encode a 4-byte UAS Read Ready (0x06) or Write Ready (0x07) IU.
inline bool EncodeReadyIu(u8 iu_id, u16 tag, u8* out, usize out_cap, usize* out_len)
{
    if (out_len != nullptr)
    {
        *out_len = 0u;
    }
    if (out == nullptr || out_cap < kReadyIuBytes || !UasIsValidTag(tag) ||
        (iu_id != kIuIdReadReady && iu_id != kIuIdWriteReady))
    {
        return false;
    }
    out[0] = iu_id;
    out[1] = 0u;
    detail::WriteBe16(out + 2u, tag);
    if (out_len != nullptr)
    {
        *out_len = kReadyIuBytes;
    }
    return true;
}

/// Decode a 4-byte UAS Read Ready / Write Ready IU.
inline bool DecodeReadyIu(const u8* buf, usize len, ReadyIu* out)
{
    if (out == nullptr)
    {
        return false;
    }
    detail::ZeroMem(out, sizeof(*out));
    if (buf == nullptr || len < kReadyIuBytes || (buf[0] != kIuIdReadReady && buf[0] != kIuIdWriteReady))
    {
        return false;
    }
    const u16 tag = detail::ReadBe16(buf + 2u);
    if (!UasIsValidTag(tag))
    {
        return false;
    }
    out->iu_id = buf[0];
    out->tag = tag;
    return true;
}

// ---------------------------------------------------------------------------
// Wave 25: Freestanding UAS Live Transport Queue (`UasTransportQueue`)
// ---------------------------------------------------------------------------

inline constexpr u32 kUasQueueMaxSlots = 32u;

enum class UasDataDir : u8
{
    None = 0,
    DataIn = 1,  // Device -> Host (ReadReady IU 0x06)
    DataOut = 2, // Host -> Device (WriteReady IU 0x07)
};

enum class UasSlotState : u8
{
    Free = 0,
    CommandQueued,
    DataPhaseReady,
    DataComplete,
    AbortPending,
    Completed,
    Aborted,
    ErrorOverlapped,
    ErrorProtocol,
};

enum class UasEnqueueStatus : u8
{
    Ok = 0,
    InvalidArgs,
    QueueFull,
    InvalidTag,
    OverlappedTag,
    EncodeFailed,
};

enum class UasMatchResult : u8
{
    UnknownTag = 0,
    SenseMatched,
    TaskMgmtCompleted,
    TaskMgmtFailed,
    OverlappedTag,
    ProtocolError,
};

struct UasQueueSlot
{
    bool occupied;
    bool is_tmf;
    u16 tag;
    u16 target_task_tag;
    u16 abort_tmf_tag;
    u8 tmf_function;
    u64 lun;
    UasDataDir dir;
    UasSlotState state;
    u8 cdb_len;
    u8 cdb[kCommandIuMaxCdbBytes];
    u32 expected_bytes;
    u32 transferred_bytes;
    u8 scsi_status;
    u16 status_qualifier;
    u8 response_code;
    bool has_sense;
    u16 sense_len;
    u8 sense_copied;
    u8 sense_data[kSenseIuMaxSenseCopy];
};

namespace detail
{

inline constexpr u32 UasPopcount32(u32 v)
{
    u32 count = 0u;
    while (v != 0u)
    {
        v &= (v - 1u);
        ++count;
    }
    return count;
}

inline constexpr bool UasStateIsTerminal(UasSlotState st)
{
    return st == UasSlotState::Completed || st == UasSlotState::Aborted || st == UasSlotState::ErrorOverlapped ||
           st == UasSlotState::ErrorProtocol;
}

} // namespace detail

/// Compute the negotiated UAS stream depth from a parsed `UasPipeMap` and the
/// host xHCI controller's stream ceiling. Returns 1 for High-Speed UAS
/// (pipes without SuperSpeed stream companions) and `min(dev_streams, host_cap,
/// kUasQueueMaxSlots)` for SuperSpeed UAS. Returns 0 if `pipes` is invalid.
inline constexpr u16 UasNegotiateStreamCount(const UasPipeMap& pipes, u16 host_max_streams = kUasQueueMaxSlots)
{
    if (!pipes.valid || !pipes.HasAllPipes())
    {
        return 0u;
    }
    u16 min_dev = pipes.status_max_streams;
    if (pipes.data_in_max_streams < min_dev)
    {
        min_dev = pipes.data_in_max_streams;
    }
    if (pipes.data_out_max_streams < min_dev)
    {
        min_dev = pipes.data_out_max_streams;
    }
    if (min_dev == 0u || host_max_streams == 0u)
    {
        return 1u;
    }
    u16 negotiated = (min_dev < host_max_streams) ? min_dev : host_max_streams;
    if (negotiated > static_cast<u16>(kUasQueueMaxSlots))
    {
        negotiated = static_cast<u16>(kUasQueueMaxSlots);
    }
    return (negotiated == 0u) ? 1u : negotiated;
}

/// Freestanding fixed-capacity UAS transport queue managing stream-tag
/// allocation (`1..max_streams`), Command IU enqueue, ReadReady/WriteReady
/// data-phase transitions, Sense IU & Response IU completion matching,
/// overlapped-tag detection (both host-side and device Response IU 0x0A),
/// and Task Management IU (`ABORT TASK`) lifecycle.
struct UasTransportQueue
{
    u16 max_streams;
    u16 next_tag_hint;
    u32 active_mask;
    UasQueueSlot slots[kUasQueueMaxSlots];

    u64 enqueued_count;
    u64 completed_count;
    u64 aborted_count;
    u64 overlapped_tag_count;
    u64 protocol_error_count;

    void Init(u16 negotiated_streams = static_cast<u16>(kUasQueueMaxSlots))
    {
        detail::ZeroMem(this, sizeof(*this));
        if (negotiated_streams == 0u)
        {
            max_streams = 1u;
        }
        else if (negotiated_streams > static_cast<u16>(kUasQueueMaxSlots))
        {
            max_streams = static_cast<u16>(kUasQueueMaxSlots);
        }
        else
        {
            max_streams = negotiated_streams;
        }
        next_tag_hint = kTagUntagged; // 1
    }

    bool InitFromPipeMap(const UasPipeMap& pipes, u16 host_max_streams = static_cast<u16>(kUasQueueMaxSlots))
    {
        const u16 streams = UasNegotiateStreamCount(pipes, host_max_streams);
        if (streams == 0u)
        {
            detail::ZeroMem(this, sizeof(*this));
            return false;
        }
        Init(streams);
        return true;
    }

    void Reset()
    {
        const u16 saved_max = (max_streams == 0u) ? 1u : max_streams;
        Init(saved_max);
    }

    u16 MaxStreams() const { return max_streams; }

    u32 ActiveCount() const { return detail::UasPopcount32(active_mask); }

    bool IsTagActive(u16 tag) const
    {
        if (tag < kTagUntagged || tag > max_streams || max_streams == 0u)
        {
            return false;
        }
        return (active_mask & (1u << static_cast<u32>(tag - 1u))) != 0u;
    }

    /// Allocate the next free stream tag in `1..max_streams` (does not mark it
    /// active until enqueued). Returns 0 when all `max_streams` tags are busy.
    u16 AllocateTag() const
    {
        if (max_streams == 0u || max_streams > static_cast<u16>(kUasQueueMaxSlots))
        {
            return 0u;
        }
        const u16 start =
            (next_tag_hint >= kTagUntagged && next_tag_hint <= max_streams) ? next_tag_hint : kTagUntagged;
        for (u16 step = 0u; step < max_streams; ++step)
        {
            const u16 cand = static_cast<u16>(
                ((static_cast<u32>(start - 1u) + static_cast<u32>(step)) % static_cast<u32>(max_streams)) + 1u);
            if ((active_mask & (1u << static_cast<u32>(cand - 1u))) == 0u)
            {
                return cand;
            }
        }
        return 0u;
    }

    /// Enqueue a SCSI command with an explicit stream `tag` (`1..max_streams`).
    /// Rejects an already-active `tag` with `UasEnqueueStatus::OverlappedTag`
    /// and increments `overlapped_tag_count`.
    UasEnqueueStatus EnqueueCommandWithTag(u16 tag, u64 lun, const u8* cdb, u8 cdb_len, UasDataDir dir,
                                           u32 expected_bytes, u8* out_wire, usize out_cap, usize* out_wire_len,
                                           u8 priority = 0u, u8 task_attr = kTaskAttrSimple)
    {
        if (out_wire_len != nullptr)
        {
            *out_wire_len = 0u;
        }
        if (max_streams == 0u || max_streams > static_cast<u16>(kUasQueueMaxSlots))
        {
            return UasEnqueueStatus::InvalidArgs;
        }
        if (tag < kTagUntagged || tag > max_streams)
        {
            return UasEnqueueStatus::InvalidTag;
        }
        if (cdb == nullptr || cdb_len == 0u || cdb_len > kCommandIuMaxCdbBytes || out_wire == nullptr)
        {
            return UasEnqueueStatus::InvalidArgs;
        }
        if (dir == UasDataDir::None && expected_bytes != 0u)
        {
            return UasEnqueueStatus::InvalidArgs;
        }
        if ((dir == UasDataDir::DataIn || dir == UasDataDir::DataOut) && expected_bytes == 0u)
        {
            return UasEnqueueStatus::InvalidArgs;
        }

        const u32 idx = static_cast<u32>(tag - 1u);
        const u32 bit = 1u << idx;
        if ((active_mask & bit) != 0u)
        {
            ++overlapped_tag_count;
            return UasEnqueueStatus::OverlappedTag;
        }

        CommandIu cmd{};
        cmd.tag = tag;
        cmd.priority = priority;
        cmd.task_attr = task_attr;
        cmd.lun = lun;
        cmd.cdb_len = cdb_len;
        for (u8 i = 0u; i < cdb_len; ++i)
        {
            cmd.cdb[i] = cdb[i];
        }

        usize wire_len = 0u;
        if (!EncodeCommandIu(cmd, out_wire, out_cap, &wire_len))
        {
            return UasEnqueueStatus::EncodeFailed;
        }

        UasQueueSlot& slot = slots[idx];
        detail::ZeroMem(&slot, sizeof(slot));
        slot.occupied = true;
        slot.is_tmf = false;
        slot.tag = tag;
        slot.lun = lun;
        slot.dir = dir;
        slot.state = UasSlotState::CommandQueued;
        slot.cdb_len = cdb_len;
        for (u8 i = 0u; i < cdb_len; ++i)
        {
            slot.cdb[i] = cdb[i];
        }
        slot.expected_bytes = expected_bytes;

        active_mask |= bit;
        next_tag_hint = static_cast<u16>((static_cast<u32>(tag) % static_cast<u32>(max_streams)) + 1u);
        ++enqueued_count;
        if (out_wire_len != nullptr)
        {
            *out_wire_len = wire_len;
        }
        return UasEnqueueStatus::Ok;
    }

    /// Allocate the next free stream tag (`1..max_streams`) and enqueue a
    /// Command IU into `out_wire`.
    UasEnqueueStatus EnqueueCommand(u64 lun, const u8* cdb, u8 cdb_len, UasDataDir dir, u32 expected_bytes,
                                    u8* out_wire, usize out_cap, usize* out_wire_len, u16* out_tag, u8 priority = 0u,
                                    u8 task_attr = kTaskAttrSimple)
    {
        if (out_tag != nullptr)
        {
            *out_tag = 0u;
        }
        if (out_tag == nullptr)
        {
            return UasEnqueueStatus::InvalidArgs;
        }
        const u16 tag = AllocateTag();
        if (tag == 0u)
        {
            return UasEnqueueStatus::QueueFull;
        }
        const UasEnqueueStatus st = EnqueueCommandWithTag(tag, lun, cdb, cdb_len, dir, expected_bytes, out_wire,
                                                          out_cap, out_wire_len, priority, task_attr);
        if (st == UasEnqueueStatus::Ok)
        {
            *out_tag = tag;
        }
        return st;
    }

    /// Process a decoded Read Ready (0x06) or Write Ready (0x07) IU, advancing
    /// the matching command slot from `CommandQueued` to `DataPhaseReady` and
    /// verifying data-direction agreement.
    bool OnReadyIu(const ReadyIu& ready)
    {
        if (!IsTagActive(ready.tag))
        {
            ++protocol_error_count;
            return false;
        }
        UasQueueSlot& slot = slots[static_cast<u32>(ready.tag - 1u)];
        if (slot.is_tmf || slot.state != UasSlotState::CommandQueued)
        {
            ++protocol_error_count;
            return false;
        }
        const bool want_in = (ready.iu_id == kIuIdReadReady);
        const bool want_out = (ready.iu_id == kIuIdWriteReady);
        if ((want_in && slot.dir != UasDataDir::DataIn) || (want_out && slot.dir != UasDataDir::DataOut) ||
            (!want_in && !want_out))
        {
            ++protocol_error_count;
            return false;
        }
        slot.state = UasSlotState::DataPhaseReady;
        return true;
    }

    bool OnReadyIuBytes(const u8* buf, usize len)
    {
        ReadyIu ready{};
        if (!DecodeReadyIu(buf, len, &ready))
        {
            ++protocol_error_count;
            return false;
        }
        return OnReadyIu(ready);
    }

    /// Record completion of the bulk Data-In or Data-Out transfer for `tag`.
    bool MarkDataTransferred(u16 tag, u32 bytes_transferred)
    {
        if (!IsTagActive(tag))
        {
            return false;
        }
        UasQueueSlot& slot = slots[static_cast<u32>(tag - 1u)];
        if (slot.is_tmf || slot.dir == UasDataDir::None)
        {
            return false;
        }
        if (slot.state != UasSlotState::DataPhaseReady && slot.state != UasSlotState::CommandQueued)
        {
            return false;
        }
        if (bytes_transferred > slot.expected_bytes)
        {
            ++protocol_error_count;
            return false;
        }
        slot.transferred_bytes = bytes_transferred;
        slot.state = UasSlotState::DataComplete;
        return true;
    }

    /// Match an incoming Sense IU (ID 0x03) against an active command slot.
    UasMatchResult OnSenseIu(const SenseIu& sense)
    {
        if (!IsTagActive(sense.tag))
        {
            return UasMatchResult::UnknownTag;
        }
        UasQueueSlot& slot = slots[static_cast<u32>(sense.tag - 1u)];
        if (slot.is_tmf || detail::UasStateIsTerminal(slot.state))
        {
            ++protocol_error_count;
            return UasMatchResult::ProtocolError;
        }

        slot.scsi_status = sense.scsi_status;
        slot.status_qualifier = sense.status_qualifier;
        slot.has_sense = true;
        slot.sense_len = sense.sense_len;
        const u8 copy_len =
            (sense.sense_copied <= kSenseIuMaxSenseCopy) ? sense.sense_copied : static_cast<u8>(kSenseIuMaxSenseCopy);
        slot.sense_copied = copy_len;
        for (u8 i = 0u; i < copy_len; ++i)
        {
            slot.sense_data[i] = sense.sense_data[i];
        }
        slot.state = UasSlotState::Completed;
        ++completed_count;
        return UasMatchResult::SenseMatched;
    }

    UasMatchResult OnSenseIuBytes(const u8* buf, usize len)
    {
        SenseIu sense{};
        if (!DecodeSenseIu(buf, len, &sense))
        {
            ++protocol_error_count;
            return UasMatchResult::ProtocolError;
        }
        return OnSenseIu(sense);
    }

    /// Allocate a fresh tag and encode a Task Management IU (`ABORT TASK`,
    /// function 0x01) targeting an active in-flight command `target_tag`.
    bool EnqueueAbortTask(u16 target_tag, u64 lun, u16* out_tmf_tag, u8* out_wire, usize out_cap, usize* out_wire_len)
    {
        if (out_tmf_tag != nullptr)
        {
            *out_tmf_tag = 0u;
        }
        if (out_wire_len != nullptr)
        {
            *out_wire_len = 0u;
        }
        if (out_tmf_tag == nullptr || out_wire == nullptr || !IsTagActive(target_tag))
        {
            return false;
        }
        UasQueueSlot& target = slots[static_cast<u32>(target_tag - 1u)];
        if (target.is_tmf || detail::UasStateIsTerminal(target.state) || target.abort_tmf_tag != 0u)
        {
            return false;
        }

        const u16 tmf_tag = AllocateTag();
        if (tmf_tag == 0u)
        {
            return false;
        }

        TaskMgmtIu tmf{};
        tmf.tag = tmf_tag;
        tmf.function = kTmfAbortTask;
        tmf.task_tag = target_tag;
        tmf.lun = lun;
        usize wire_len = 0u;
        if (!EncodeTaskMgmtIu(tmf, out_wire, out_cap, &wire_len))
        {
            return false;
        }

        const u32 tmf_idx = static_cast<u32>(tmf_tag - 1u);
        UasQueueSlot& tmf_slot = slots[tmf_idx];
        detail::ZeroMem(&tmf_slot, sizeof(tmf_slot));
        tmf_slot.occupied = true;
        tmf_slot.is_tmf = true;
        tmf_slot.tag = tmf_tag;
        tmf_slot.target_task_tag = target_tag;
        tmf_slot.tmf_function = kTmfAbortTask;
        tmf_slot.lun = lun;
        tmf_slot.state = UasSlotState::CommandQueued;

        target.state = UasSlotState::AbortPending;
        target.abort_tmf_tag = tmf_tag;

        active_mask |= (1u << tmf_idx);
        next_tag_hint = static_cast<u16>((static_cast<u32>(tmf_tag) % static_cast<u32>(max_streams)) + 1u);
        ++enqueued_count;
        *out_tmf_tag = tmf_tag;
        if (out_wire_len != nullptr)
        {
            *out_wire_len = wire_len;
        }
        return true;
    }

    /// Match an incoming Response IU (ID 0x04) against an active command or
    /// Task Management IU slot. Handles Overlapped Tag (0x0A), Task Management
    /// completion (0x00/0x08), and protocol/TMF failure codes cleanly.
    UasMatchResult OnResponseIu(const ResponseIu& rsp)
    {
        if (!IsTagActive(rsp.tag))
        {
            return UasMatchResult::UnknownTag;
        }
        UasQueueSlot& slot = slots[static_cast<u32>(rsp.tag - 1u)];
        slot.response_code = rsp.response_code;

        if (rsp.response_code == kRespOverlappedTag)
        {
            slot.state = UasSlotState::ErrorOverlapped;
            ++overlapped_tag_count;
            return UasMatchResult::OverlappedTag;
        }

        if (slot.is_tmf)
        {
            if (rsp.response_code == kRespTaskMgmtComplete || rsp.response_code == kRespTaskMgmtSucceeded)
            {
                slot.state = UasSlotState::Completed;
                ++completed_count;
                if (slot.tmf_function == kTmfAbortTask && IsTagActive(slot.target_task_tag))
                {
                    UasQueueSlot& target = slots[static_cast<u32>(slot.target_task_tag - 1u)];
                    if (!target.is_tmf && !detail::UasStateIsTerminal(target.state))
                    {
                        target.state = UasSlotState::Aborted;
                        target.abort_tmf_tag = 0u;
                        ++aborted_count;
                    }
                }
                return UasMatchResult::TaskMgmtCompleted;
            }
            slot.state = UasSlotState::ErrorProtocol;
            ++protocol_error_count;
            return UasMatchResult::TaskMgmtFailed;
        }

        slot.state = UasSlotState::ErrorProtocol;
        ++protocol_error_count;
        return UasMatchResult::ProtocolError;
    }

    UasMatchResult OnResponseIuBytes(const u8* buf, usize len)
    {
        ResponseIu rsp{};
        if (!DecodeResponseIu(buf, len, &rsp))
        {
            ++protocol_error_count;
            return UasMatchResult::ProtocolError;
        }
        return OnResponseIu(rsp);
    }

    /// Inspect an active slot without freeing its stream tag.
    bool GetSlot(u16 tag, UasQueueSlot* out_slot) const
    {
        if (out_slot == nullptr || !IsTagActive(tag))
        {
            return false;
        }
        *out_slot = slots[static_cast<u32>(tag - 1u)];
        return true;
    }

    /// Reap a terminal (`Completed` / `Aborted` / `ErrorOverlapped` /
    /// `ErrorProtocol`) slot into `*out_slot` and release its stream tag back
    /// to the pool.
    bool ReapCompleted(u16 tag, UasQueueSlot* out_slot = nullptr)
    {
        if (!IsTagActive(tag))
        {
            return false;
        }
        const u32 idx = static_cast<u32>(tag - 1u);
        UasQueueSlot& slot = slots[idx];
        if (!detail::UasStateIsTerminal(slot.state))
        {
            return false;
        }
        if (out_slot != nullptr)
        {
            *out_slot = slot;
        }
        detail::ZeroMem(&slot, sizeof(slot));
        active_mask &= ~(1u << idx);
        return true;
    }

    /// Force-release an active slot (e.g. after USB port reset or disconnect).
    bool ForceReleaseTag(u16 tag)
    {
        if (!IsTagActive(tag))
        {
            return false;
        }
        const u32 idx = static_cast<u32>(tag - 1u);
        detail::ZeroMem(&slots[idx], sizeof(slots[idx]));
        active_mask &= ~(1u << idx);
        return true;
    }
};

} // namespace duetos::drivers::usb::uas
