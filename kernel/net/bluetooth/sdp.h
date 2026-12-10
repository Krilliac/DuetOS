#pragma once

#include "util/types.h"

/*
 * DuetOS -- Bluetooth SDP client (Core 5.4 Vol 3 Part B), scoped to what
 * classic HID needs: one ServiceSearchAttribute transaction (with
 * continuation) against the HID service class (0x1124) and extraction of
 * the report descriptor from the HIDDescriptorList attribute (0x0206,
 * HID Profile 1.1.1 section 5.3.4.7).
 *
 * The data-element parser is bounds-checked at every level: the peer is
 * untrusted. Element sizes are validated against the enclosing buffer
 * before any byte is read, nesting is walked iteratively (two fixed
 * levels: record list -> attribute list), and continuation rounds and
 * accumulated bytes are capped.
 *
 * Threading: SdpClient has no lock. Start / HandlePdu must run on the one
 * task that owns the L2CAP channel (the Bluetooth host task); the tx and
 * completion callbacks run synchronously on it.
 */

namespace duetos::net::bluetooth
{

// PDU IDs.
inline constexpr u8 kSdpErrorRsp = 0x01u;
inline constexpr u8 kSdpServiceSearchAttributeReq = 0x06u;
inline constexpr u8 kSdpServiceSearchAttributeRsp = 0x07u;

// Data element types (5-bit type descriptor).
inline constexpr u8 kSdpTypeNil = 0u;
inline constexpr u8 kSdpTypeUint = 1u;
inline constexpr u8 kSdpTypeSint = 2u;
inline constexpr u8 kSdpTypeUuid = 3u;
inline constexpr u8 kSdpTypeText = 4u;
inline constexpr u8 kSdpTypeBool = 5u;
inline constexpr u8 kSdpTypeSeq = 6u;
inline constexpr u8 kSdpTypeAlt = 7u;
inline constexpr u8 kSdpTypeUrl = 8u;

inline constexpr u16 kSdpUuidHid = 0x1124u;
inline constexpr u16 kSdpAttrHidDescriptorList = 0x0206u;
inline constexpr u8 kSdpHidDescTypeReport = 0x22u;

inline constexpr u32 kSdpMaxContinuation = 16u;
inline constexpr u32 kSdpMaxAttrBytes = 5120u; // 4 KiB descriptor + wrappers
inline constexpr u32 kSdpMaxRounds = 64u;
inline constexpr u32 kSdpMaxPdu = 672u; // L2CAP default signalling MTU

struct SdpElement
{
    u8 type;
    u32 header_len; // descriptor byte + size bytes
    u32 data_len;
    const u8* data; // points into the parsed buffer
};

/// Parse one data element at `p[0..len)`. Fails on reserved size indices,
/// sizes that disagree with the type, or data running past `len`.
bool SdpParseElement(const u8* p, u32 len, SdpElement* out);

/// Read an unsigned integer element of 1/2/4 bytes.
bool SdpElementUint(const SdpElement& e, u32* out);

/// Build a ServiceSearchAttributeRequest for one 16-bit service UUID and
/// one attribute ID range. `cont`/`cont_len` is the continuation state
/// echoed from the previous response (0 length for the first request).
u32 SdpBuildServiceSearchAttributeReq(u8* out, u32 cap, u16 tid, u16 uuid16, u16 max_attr_bytes, u16 attr_lo,
                                      u16 attr_hi, const u8* cont, u32 cont_len);

/// Find attribute `attr_id` in an AttributeLists blob (a sequence of
/// per-record attribute lists, each a sequence of {uint16 id, value}).
/// Returns the first match across records.
bool SdpFindAttribute(const u8* lists, u32 len, u16 attr_id, SdpElement* out);

/// Extract the first Report descriptor (type 0x22) from a
/// HIDDescriptorList attribute value element.
bool SdpExtractHidReportDescriptor(const SdpElement& hid_desc_list, const u8** desc, u32* desc_len);

enum class SdpClientState : u8
{
    Idle = 0,
    WaitResponse,
    Done,
    Failed,
};

/// `ok` false = SDP error / hostile response / no HID descriptor; `desc`
/// valid only during the call.
using SdpHidCompleteCallback = void (*)(void* ctx, bool ok, const u8* desc, u32 desc_len);
using SdpTxCallback = bool (*)(void* ctx, const u8* pdu, u32 len);

class SdpClient
{
  public:
    void Reset();
    void SetTx(SdpTxCallback tx, void* ctx);
    void SetComplete(SdpHidCompleteCallback cb, void* ctx);

    /// Issue ServiceSearchAttribute(HID, 0x0206) on the SDP channel.
    bool StartHidQuery();
    /// Feed one SDP PDU received on the channel.
    bool HandlePdu(const u8* pdu, u32 len);

    SdpClientState State() const { return state_; }
    u16 LastErrorCode() const { return error_code_; }

  private:
    bool SendRequest();
    void Finish(bool ok);

    SdpTxCallback tx_ = nullptr;
    void* tx_ctx_ = nullptr;
    SdpHidCompleteCallback done_ = nullptr;
    void* done_ctx_ = nullptr;
    SdpClientState state_ = SdpClientState::Idle;
    u16 tid_ = 0u;
    u16 error_code_ = 0u;
    u32 rounds_ = 0u;
    u8 cont_len_ = 0u;
    u8 cont_[kSdpMaxContinuation] = {};
    u32 acc_len_ = 0u;
    u8 acc_[kSdpMaxAttrBytes] = {};
};

} // namespace duetos::net::bluetooth
