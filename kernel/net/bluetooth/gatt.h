#pragma once

#include "util/types.h"

/*
 * DuetOS — Bluetooth ATT Protocol Codec, Zero-Heap GATT Server Table,
 *          and GATT Discovery Client with HOGP Keyboard Auto-Binding
 *          (Bluetooth Core Specification 5.4 Vol 3 Parts F & G,
 *           Battery Service 1.0, HID-over-GATT Profile 1.0).
 *
 * Implements:
 *   - ATT PDU codecs: ERROR_RSP, EXCHANGE_MTU_REQ/RSP, FIND_INFO_REQ/RSP,
 *     READ_BY_GROUP_TYPE_REQ/RSP (16-bit & 128-bit UUIDs),
 *     READ_BY_TYPE_REQ/RSP, READ_REQ/RSP, WRITE_REQ/RSP, WRITE_CMD,
 *     HANDLE_VALUE_NTF / IND / CFM.
 *   - Zero-heap local GATT attribute database (`GattServerTable`).
 *   - Zero-heap GATT discovery client (`GattClientSession`):
 *     discovers Primary Services (0x2800), Characteristics (0x2803),
 *     CCCDs (0x2902), Battery Service (0x180F / 0x2A19), and
 *     HID-over-GATT Service (0x1812 / Report 0x2A4D / Boot Keyboard 0x2A22),
 *     subscribes to notifications, reads battery level, and auto-binds the
 *     discovered HOGP keyboard straight into `BtHidRegisterLeKeyboard(...)`.
 *   - HID-over-GATT: Report Reference descriptors (0x2908) map each HID
 *     Report characteristic to its Report ID / type; the Report Map
 *     (0x2A4B) is read with Read + Read Blob and handed to the HID layer's
 *     generic report-descriptor parser (BtHidAttachReportMap), so
 *     report-protocol keyboards, mice and gamepads decode, not only the
 *     8-byte boot keyboard report. Every Input report is subscribed.
 *   - Generic ReadCharacteristic (long values) / WriteCharacteristic once
 *     discovery is Ready.
 *
 * Context: freestanding kernel-safe (zero heap, no exceptions, no floats).
 */

namespace duetos::net::bluetooth
{

// ---------------------------------------------------------------------------
// ATT Constants (Vol 3 Part F §3.4)
// ---------------------------------------------------------------------------

inline constexpr u16 kAttDefaultMtu = 23u;
inline constexpr u16 kAttMaxMtu = 517u;

inline constexpr u8 kAttOpErrorRsp = 0x01u;
inline constexpr u8 kAttOpExchangeMtuReq = 0x02u;
inline constexpr u8 kAttOpExchangeMtuRsp = 0x03u;
inline constexpr u8 kAttOpFindInfoReq = 0x04u;
inline constexpr u8 kAttOpFindInfoRsp = 0x05u;
inline constexpr u8 kAttOpReadByTypeReq = 0x08u;
inline constexpr u8 kAttOpReadByTypeRsp = 0x09u;
inline constexpr u8 kAttOpReadReq = 0x0Au;
inline constexpr u8 kAttOpReadRsp = 0x0Bu;
inline constexpr u8 kAttOpReadBlobReq = 0x0Cu;
inline constexpr u8 kAttOpReadBlobRsp = 0x0Du;
inline constexpr u8 kAttOpReadByGroupTypeReq = 0x10u;
inline constexpr u8 kAttOpReadByGroupTypeRsp = 0x11u;
inline constexpr u8 kAttOpWriteReq = 0x12u;
inline constexpr u8 kAttOpWriteRsp = 0x13u;
inline constexpr u8 kAttOpHandleValueNtf = 0x1Bu;
inline constexpr u8 kAttOpHandleValueInd = 0x1Du;
inline constexpr u8 kAttOpHandleValueCfm = 0x1Eu;
inline constexpr u8 kAttOpWriteCmd = 0x52u;

// ATT Error Codes (Vol 3 Part F §3.4.1.1)
inline constexpr u8 kAttErrInvalidHandle = 0x01u;
inline constexpr u8 kAttErrReadNotPermitted = 0x02u;
inline constexpr u8 kAttErrWriteNotPermitted = 0x03u;
inline constexpr u8 kAttErrInvalidPdu = 0x04u;
inline constexpr u8 kAttErrRequestNotSupported = 0x06u;
inline constexpr u8 kAttErrInsufficientAuthentication = 0x05u;
inline constexpr u8 kAttErrInvalidOffset = 0x07u;
inline constexpr u8 kAttErrAttributeNotFound = 0x0Au;
inline constexpr u8 kAttErrAttributeNotLong = 0x0Bu;
inline constexpr u8 kAttErrInvalidAttrValueLen = 0x0Du;
inline constexpr u8 kAttErrUnlikelyError = 0x0Eu;
inline constexpr u8 kAttErrInsufficientEncryption = 0x0Fu;
inline constexpr u8 kAttErrUnsupportedGroupType = 0x10u;

// FIND_INFORMATION_RSP formats (§3.4.3.2)
inline constexpr u8 kAttFindInfoFmtUuid16 = 0x01u;
inline constexpr u8 kAttFindInfoFmtUuid128 = 0x02u;

// ---------------------------------------------------------------------------
// Standard GATT 16-bit UUIDs (Vol 3 Part G & Assigned Numbers)
// ---------------------------------------------------------------------------

inline constexpr u16 kGattUuidPrimaryService = 0x2800u;
inline constexpr u16 kGattUuidSecondaryService = 0x2801u;
inline constexpr u16 kGattUuidInclude = 0x2802u;
inline constexpr u16 kGattUuidCharacteristic = 0x2803u;
inline constexpr u16 kGattUuidCccd = 0x2902u;
inline constexpr u16 kGattUuidReportRef = 0x2908u;

inline constexpr u16 kGattUuidGenericAccess = 0x1800u;
inline constexpr u16 kGattUuidGenericAttribute = 0x1801u;
inline constexpr u16 kGattUuidDeviceInfo = 0x180Au;
inline constexpr u16 kGattUuidBatteryService = 0x180Fu;
inline constexpr u16 kGattUuidHidService = 0x1812u;

inline constexpr u16 kGattUuidDeviceName = 0x2A00u;
inline constexpr u16 kGattUuidAppearance = 0x2A01u;
inline constexpr u16 kGattUuidBatteryLevel = 0x2A19u;
inline constexpr u16 kGattUuidBootKeyboardInput = 0x2A22u;
inline constexpr u16 kGattUuidHidInfo = 0x2A4Au;
inline constexpr u16 kGattUuidHidReportMap = 0x2A4Bu;
inline constexpr u16 kGattUuidHidControlPoint = 0x2A4Cu;
inline constexpr u16 kGattUuidHidReport = 0x2A4Du;
inline constexpr u16 kGattUuidProtocolMode = 0x2A4Eu;

// Characteristic properties (Vol 3 Part G §3.3.1.1)
inline constexpr u8 kGattPropBroadcast = 0x01u;
inline constexpr u8 kGattPropRead = 0x02u;
inline constexpr u8 kGattPropWriteNoRsp = 0x04u;
inline constexpr u8 kGattPropWrite = 0x08u;
inline constexpr u8 kGattPropNotify = 0x10u;
inline constexpr u8 kGattPropIndicate = 0x20u;

// Attribute permissions (local GattServerTable)
inline constexpr u8 kGattPermRead = 0x01u;
inline constexpr u8 kGattPermWrite = 0x02u;

// CCCD bitfield values
inline constexpr u16 kGattCccdNotify = 0x0001u;
inline constexpr u16 kGattCccdIndicate = 0x0002u;

// ---------------------------------------------------------------------------
// GATT UUID (16-bit & 128-bit)
// ---------------------------------------------------------------------------

struct GattUuid
{
    bool is_128;
    u16 uuid16;
    u8 uuid128[16]; // little-endian wire order

    static constexpr GattUuid From16(u16 v)
    {
        GattUuid u{};
        u.is_128 = false;
        u.uuid16 = v;
        return u;
    }

    static GattUuid From128(const u8 bytes[16]);
    bool Equals(const GattUuid& other) const;
    bool Is16(u16 v) const { return !is_128 && uuid16 == v; }
};

// ---------------------------------------------------------------------------
// ATT PDU Structures & Codecs
// ---------------------------------------------------------------------------

inline constexpr u32 kAttMaxParsedEntries = 64u;
inline constexpr u32 kAttMaxEntryValueBytes = 32u;

struct AttErrorRsp
{
    u8 req_opcode;
    u16 handle;
    u8 error_code;
};

struct AttExchangeMtu
{
    u16 mtu;
};

struct AttHandleRange
{
    u16 start_handle;
    u16 end_handle;
};

struct AttFindInfoEntry
{
    u16 handle;
    GattUuid uuid;
};

struct AttFindInfoRsp
{
    u8 format; // kAttFindInfoFmtUuid16 or kAttFindInfoFmtUuid128
    u32 count;
    AttFindInfoEntry entries[kAttMaxParsedEntries];
};

struct AttReadByGroupTypeReq
{
    u16 start_handle;
    u16 end_handle;
    GattUuid group_uuid;
};

struct AttGroupDataEntry
{
    u16 attr_handle;
    u16 end_group_handle;
    u16 value_len;
    u8 value[kAttMaxEntryValueBytes];
};

struct AttReadByGroupTypeRsp
{
    u8 entry_length; // 4 + value_len
    u32 count;
    AttGroupDataEntry entries[kAttMaxParsedEntries];
};

struct AttReadByTypeReq
{
    u16 start_handle;
    u16 end_handle;
    GattUuid attr_uuid;
};

struct AttTypeDataEntry
{
    u16 attr_handle;
    u16 value_len;
    u8 value[kAttMaxEntryValueBytes];
};

struct AttReadByTypeRsp
{
    u8 entry_length; // 2 + value_len
    u32 count;
    AttTypeDataEntry entries[kAttMaxParsedEntries];
};

struct AttHandleValue
{
    u16 handle;
    const u8* value;
    u16 value_len;
};

bool AttEncodeErrorRsp(const AttErrorRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeErrorRsp(const u8* pdu, u32 len, AttErrorRsp* out);

bool AttEncodeExchangeMtuReq(u16 client_mtu, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeExchangeMtuReq(const u8* pdu, u32 len, u16* out_mtu);

bool AttEncodeExchangeMtuRsp(u16 server_mtu, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeExchangeMtuRsp(const u8* pdu, u32 len, u16* out_mtu);

bool AttEncodeFindInfoReq(u16 start_handle, u16 end_handle, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeFindInfoReq(const u8* pdu, u32 len, AttHandleRange* out);

bool AttEncodeFindInfoRsp(const AttFindInfoRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeFindInfoRsp(const u8* pdu, u32 len, AttFindInfoRsp* out);

bool AttEncodeReadByGroupTypeReq(const AttReadByGroupTypeReq& msg, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadByGroupTypeReq(const u8* pdu, u32 len, AttReadByGroupTypeReq* out);

bool AttEncodeReadByGroupTypeRsp(const AttReadByGroupTypeRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadByGroupTypeRsp(const u8* pdu, u32 len, AttReadByGroupTypeRsp* out);

bool AttEncodeReadByTypeReq(const AttReadByTypeReq& msg, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadByTypeReq(const u8* pdu, u32 len, AttReadByTypeReq* out);

bool AttEncodeReadByTypeRsp(const AttReadByTypeRsp& msg, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadByTypeRsp(const u8* pdu, u32 len, AttReadByTypeRsp* out);

bool AttEncodeReadReq(u16 handle, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadReq(const u8* pdu, u32 len, u16* out_handle);

bool AttEncodeReadRsp(const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadRsp(const u8* pdu, u32 len, const u8** out_value, u16* out_value_len);

/// READ_BLOB_REQ {0x0C, handle, value offset}. Long reads (HOGP Report
/// Map, any value longer than ATT_MTU - 1) continue with this request.
bool AttEncodeReadBlobReq(u16 handle, u16 offset, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadBlobReq(const u8* pdu, u32 len, u16* out_handle, u16* out_offset);
bool AttEncodeReadBlobRsp(const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeReadBlobRsp(const u8* pdu, u32 len, const u8** out_value, u16* out_value_len);

bool AttEncodeWriteReq(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeWriteReq(const u8* pdu, u32 len, AttHandleValue* out);

bool AttEncodeWriteRsp(u8* out, u32 out_cap, u32* out_len);
bool AttDecodeWriteRsp(const u8* pdu, u32 len);

bool AttEncodeWriteCmd(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeWriteCmd(const u8* pdu, u32 len, AttHandleValue* out);

bool AttEncodeHandleValueNtf(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeHandleValueNtf(const u8* pdu, u32 len, AttHandleValue* out);

bool AttEncodeHandleValueInd(u16 handle, const u8* value, u16 value_len, u8* out, u32 out_cap, u32* out_len);
bool AttDecodeHandleValueInd(const u8* pdu, u32 len, AttHandleValue* out);

bool AttEncodeHandleValueCfm(u8* out, u32 out_cap, u32* out_len);
bool AttDecodeHandleValueCfm(const u8* pdu, u32 len);

// ---------------------------------------------------------------------------
// Zero-Heap Local GATT Attribute Database (`GattServerTable`)
// ---------------------------------------------------------------------------

inline constexpr u32 kGattServerMaxAttrs = 32u;
inline constexpr u32 kGattAttrMaxValueBytes = 64u;

struct GattAttribute
{
    bool live;
    u16 handle;
    GattUuid type;
    u8 permissions; // kGattPermRead | kGattPermWrite
    u16 value_len;
    u8 value[kGattAttrMaxValueBytes];
};

class GattServerTable
{
  public:
    void Clear();

    void SetMtu(u16 mtu);
    u16 Mtu() const { return mtu_; }
    u32 Count() const { return count_; }

    /// Append a raw attribute with monotonically increasing handle (1..0xFFFF).
    bool AddAttribute(const GattUuid& type, u8 permissions, const u8* value, u16 value_len, u16* out_handle);

    bool AddPrimaryService16(u16 service_uuid, u16* out_handle);
    bool AddPrimaryService128(const u8 service_uuid128[16], u16* out_handle);

    /// Append a Characteristic declaration (0x2803) followed by its Value attribute.
    bool AddCharacteristic16(u8 properties, u16 char_uuid, u8 value_perms, const u8* initial_val, u16 initial_len,
                             u16* out_decl_handle, u16* out_val_handle);

    /// Append a CCCD (0x2902) descriptor initialized to 0x0000 (read/write).
    bool AddCccd(u16* out_cccd_handle);

    const GattAttribute* FindByHandle(u16 handle) const;
    bool WriteValue(u16 handle, const u8* value, u16 value_len);

    /// Process one incoming ATT request/command PDU and write the response
    /// into `rsp` (for WRITE_CMD, `*rsp_len = 0` and returns true).
    bool HandleAttRequest(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap, u32* rsp_len);

  private:
    u16 ComputeGroupEndHandle(u32 attr_idx) const;
    bool HandleReadByGroupTypeReq(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap, u32* rsp_len) const;
    bool HandleReadByTypeReq(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap, u32* rsp_len) const;
    bool HandleFindInfoReq(const u8* req, u32 req_len, u8* rsp, u32 rsp_cap, u32* rsp_len) const;

    u16 mtu_ = kAttDefaultMtu;
    u16 next_handle_ = 1u;
    u32 count_ = 0u;
    GattAttribute attrs_[kGattServerMaxAttrs] = {};
};

// ---------------------------------------------------------------------------
// GATT Discovery Client State Machine (`GattClientSession`)
// ---------------------------------------------------------------------------

inline constexpr u32 kGattMaxDiscoveredServices = 12u;
inline constexpr u32 kGattMaxDiscoveredChars = 24u;
/// Longest value the client reads with Read + Read Blob. 512 is the ATT
/// attribute value ceiling (Vol 3 Part F section 3.2.9) and therefore
/// also bounds the HOGP Report Map.
inline constexpr u32 kGattMaxLongValue = 512u;

// HID Report Reference report types (HOGP 1.0 section 2.6.3).
inline constexpr u8 kGattHidReportInput = 0x01u;
inline constexpr u8 kGattHidReportOutput = 0x02u;
inline constexpr u8 kGattHidReportFeature = 0x03u;

enum class GattClientState : u8
{
    Idle = 0,
    ExchangeMtu,
    DiscoverPrimaryServices,
    DiscoverCharacteristics,
    DiscoverDescriptors,
    ReadReportRefs, // HOGP: Report Reference descriptor per HID Report
    ReadReportMap,  // HOGP: Report Map (Read + Read Blob)
    SubscribeCccds,
    ReadBattery,
    Ready,
    Error,
};

struct GattDiscoveredService
{
    u16 start_handle;
    u16 end_handle;
    GattUuid uuid;
};

struct GattDiscoveredChar
{
    u16 decl_handle;
    u16 value_handle;
    u16 end_handle;
    u8 properties;
    u8 service_index;
    u16 cccd_handle;
    GattUuid uuid;
    u16 report_ref_handle; // 0x2908 descriptor (HID Report only)
    bool has_report_ref;
    u8 report_id;   // from the Report Reference value
    u8 report_type; // kGattHidReport*
};

/// Completion of a ReadCharacteristic: `att_error` 0 on success (value
/// valid for the duration of the call), else the ATT error code (or
/// kAttErrUnlikelyError for a local failure such as an over-long value).
using GattReadCallback = void (*)(void* ctx, u16 handle, u8 att_error, const u8* value, u32 len);
/// Completion of a WriteCharacteristic with response.
using GattWriteCallback = void (*)(void* ctx, u16 handle, u8 att_error);

using GattTxCallback = bool (*)(void* ctx, u16 acl_handle, const u8* att_pdu, u32 pdu_len);

class GattClientSession
{
  public:
    void Reset(u16 acl_handle);

    void SetTxCallback(GattTxCallback cb, void* ctx);
    void SetAutoBindHid(bool enable) { auto_bind_hid_ = enable; }

    /// Begin MTU exchange followed by Primary Services -> Characteristics ->
    /// CCCDs -> Subscribe -> Battery Read -> HOGP auto-bind.
    bool StartDiscovery(u16 desired_mtu = 247u);

    /// Feed an incoming ATT PDU (response, error, notification, or indication).
    bool HandleAttPdu(const u8* pdu, u32 pdu_len);

    GattClientState State() const { return state_; }
    u16 AclHandle() const { return acl_handle_; }
    u16 Mtu() const { return mtu_; }

    u32 ServiceCount() const { return service_count_; }
    const GattDiscoveredService* ServiceAt(u32 idx) const { return (idx < service_count_) ? &services_[idx] : nullptr; }

    u32 CharCount() const { return char_count_; }
    const GattDiscoveredChar* CharAt(u32 idx) const { return (idx < char_count_) ? &chars_[idx] : nullptr; }

    bool HasBatteryService() const { return battery_value_handle_ != 0u; }
    bool HasBatteryLevel() const { return has_battery_level_; }
    u8 BatteryLevel() const { return battery_level_; }
    u16 BatteryValueHandle() const { return battery_value_handle_; }
    u16 BatteryCccdHandle() const { return battery_cccd_handle_; }

    /// Read a characteristic value of any length up to kGattMaxLongValue
    /// (Read, then Read Blob while each chunk fills ATT_MTU - 1). Only in
    /// the Ready state with no other request outstanding.
    bool ReadCharacteristic(u16 handle, GattReadCallback cb, void* ctx);
    /// Write a value: Write Request (with_response, completion via `cb`)
    /// or Write Command (no response, `cb` ignored). Ready state only;
    /// `len` must fit in ATT_MTU - 3.
    bool WriteCharacteristic(u16 handle, const u8* value, u16 len, bool with_response, GattWriteCallback cb, void* ctx);
    bool RequestPending() const { return op_ != PendingOp::None; }

    bool HasHidService() const { return hid_service_found_; }
    /// HOGP Report Map bytes read during discovery (0 length if absent or
    /// unreadable).
    const u8* HidReportMap() const { return report_map_; }
    u32 HidReportMapLen() const { return report_map_len_; }
    /// True if `value_handle` is a subscribed HID Report / Boot Keyboard
    /// Input characteristic whose notifications feed the HID layer.
    bool IsHidInputHandle(u16 value_handle) const;
    u16 HidBootKeyboardHandle() const { return hid_boot_kbd_handle_; }
    u16 HidReportHandle() const { return hid_report_handle_; }
    u16 HidBoundHandle() const { return hid_bound_handle_; }
    bool HidAutoBound() const { return hid_auto_bound_; }

  private:
    enum class PendingOp : u8
    {
        None = 0,
        Read,
        Write,
    };

    bool SendPdu(const u8* pdu, u32 len);
    bool BeginLongRead(u16 handle);
    /// Append one Read/Read Blob response chunk; returns 1 = more to read
    /// (request sent), 0 = complete, -1 = failed (overflow / send error).
    int ContinueLongRead(const u8* chunk, u16 chunk_len);
    bool AdvanceToNextReportRef();
    bool StartReportMapRead();
    bool HandleReadyPdu(const u8* pdu, u32 pdu_len);
    void BindHidReports();
    bool IsHidReportChar(const GattDiscoveredChar& c) const;
    bool IsHidInputReportChar(const GattDiscoveredChar& c) const;
    bool HandlePrimaryServicesRsp(const u8* pdu, u32 pdu_len);
    bool HandleCharacteristicsRsp(const u8* pdu, u32 pdu_len);
    bool HandleDescriptorsRsp(const u8* pdu, u32 pdu_len);
    bool AdvanceToNextServiceChars();
    bool AdvanceToNextCharDescriptors();
    bool AdvanceToNextCccdSubscribe();
    bool FinishDiscovery();
    void FinalizeCharEndHandles();
    void ClassifyDiscoveredHandles();

    u16 acl_handle_ = 0u;
    u16 mtu_ = kAttDefaultMtu;
    GattClientState state_ = GattClientState::Idle;
    bool auto_bind_hid_ = true;

    GattTxCallback tx_cb_ = nullptr;
    void* tx_ctx_ = nullptr;

    u32 service_count_ = 0u;
    GattDiscoveredService services_[kGattMaxDiscoveredServices] = {};

    u32 char_count_ = 0u;
    GattDiscoveredChar chars_[kGattMaxDiscoveredChars] = {};

    u32 cursor_service_ = 0u;
    u32 cursor_char_ = 0u;
    u16 next_discover_handle_ = 1u;
    u16 last_req_start_handle_ = 0u;

    // Discovered well-known handles
    u16 battery_value_handle_ = 0u;
    u16 battery_cccd_handle_ = 0u;
    bool has_battery_level_ = false;
    u8 battery_level_ = 0u;

    bool hid_service_found_ = false;
    u16 hid_boot_kbd_handle_ = 0u;
    u16 hid_boot_kbd_cccd_ = 0u;
    u16 hid_report_handle_ = 0u;
    u16 hid_report_cccd_ = 0u;
    u16 hid_bound_handle_ = 0u;
    bool hid_auto_bound_ = false;
    bool hid_map_bound_ = false;

    // Long-read engine (Report Map and ReadCharacteristic).
    u16 long_handle_ = 0u;
    u32 long_len_ = 0u;
    u8 long_buf_[kGattMaxLongValue] = {};
    u32 report_map_len_ = 0u;
    u8 report_map_[kGattMaxLongValue] = {};

    PendingOp op_ = PendingOp::None;
    u16 op_handle_ = 0u;
    GattReadCallback read_cb_ = nullptr;
    GattWriteCallback write_cb_ = nullptr;
    void* op_ctx_ = nullptr;
};

} // namespace duetos::net::bluetooth
