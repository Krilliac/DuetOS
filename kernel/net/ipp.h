#pragma once

#include "util/types.h"

/*
 * DuetOS — RFC 8010 / RFC 8011 Internet Printing Protocol (IPP v1.1 / v2.0)
 * binary wire encoder/decoder, attribute helpers, document payload framing,
 * and integrated Wave 20 UVC + USB Printer + IPP self-test entry point.
 *
 * Freestanding: depends only on `util/types.h`.
 */

namespace duetos::net::ipp
{

// IPP version constants.
inline constexpr u8 kVersionMajor1 = 1u;
inline constexpr u8 kVersionMinor1 = 1u;
inline constexpr u8 kVersionMajor2 = 2u;
inline constexpr u8 kVersionMinor0 = 0u;

// RFC 8011 Operation IDs (requests).
inline constexpr u16 kOpPrintJob = 0x0002u;
inline constexpr u16 kOpValidateJob = 0x0004u;
inline constexpr u16 kOpCreateJob = 0x0005u;
inline constexpr u16 kOpSendDocument = 0x0006u;
inline constexpr u16 kOpCancelJob = 0x0008u;
inline constexpr u16 kOpGetJobAttributes = 0x0009u;
inline constexpr u16 kOpGetJobs = 0x000Au;
inline constexpr u16 kOpGetPrinterAttributes = 0x000Bu;

// RFC 8011 Status Codes (responses).
inline constexpr u16 kStatusSuccessfulOk = 0x0000u;
inline constexpr u16 kStatusSuccessfulOkIgnoredOrSubstituted = 0x0001u;
inline constexpr u16 kStatusClientErrorBadRequest = 0x0400u;
inline constexpr u16 kStatusClientErrorForbidden = 0x0401u;
inline constexpr u16 kStatusClientErrorNotFound = 0x0406u;
inline constexpr u16 kStatusClientErrorDocumentFormatNotSupported = 0x040Au;
inline constexpr u16 kStatusServerErrorInternalError = 0x0500u;
inline constexpr u16 kStatusServerErrorVersionNotSupported = 0x0503u;
inline constexpr u16 kStatusServerErrorBusy = 0x0507u;

// RFC 8010 §3.5.1 Delimiter Tags (attribute group tags).
inline constexpr u8 kTagOperationAttributes = 0x01u;
inline constexpr u8 kTagJobAttributes = 0x02u;
inline constexpr u8 kTagEndOfAttributes = 0x03u;
inline constexpr u8 kTagPrinterAttributes = 0x04u;
inline constexpr u8 kTagUnsupportedAttributes = 0x05u;

// RFC 8010 §3.5.2 Value Tags.
inline constexpr u8 kTagUnsupported = 0x10u;
inline constexpr u8 kTagUnknown = 0x12u;
inline constexpr u8 kTagNoValue = 0x13u;
inline constexpr u8 kTagInteger = 0x21u;
inline constexpr u8 kTagBoolean = 0x22u;
inline constexpr u8 kTagEnum = 0x23u;
inline constexpr u8 kTagOctetString = 0x30u;
inline constexpr u8 kTagTextWithoutLanguage = 0x41u;
inline constexpr u8 kTagNameWithoutLanguage = 0x42u;
inline constexpr u8 kTagKeyword = 0x44u;
inline constexpr u8 kTagUri = 0x45u;
inline constexpr u8 kTagUriScheme = 0x46u;
inline constexpr u8 kTagCharset = 0x47u;
inline constexpr u8 kTagNaturalLanguage = 0x48u;
inline constexpr u8 kTagMimeMediaType = 0x49u;

// Bounded wire / table limits (keeps `IppMessage` < 1.5 KiB).
inline constexpr usize kHeaderSize = 8u;
inline constexpr usize kMaxAttributes = 12u;
inline constexpr usize kMaxNameLen = 36u;
inline constexpr usize kMaxValueLen = 68u;

struct IppAttribute
{
    u8 group_tag;
    u8 value_tag;
    bool is_additional_value;
    u8 reserved;
    u16 name_len;
    u16 value_len;
    char name[kMaxNameLen + 1u];
    u8 value[kMaxValueLen + 1u];
};

struct IppMessage
{
    u8 version_major;
    u8 version_minor;
    u16 code; // Operation ID (request) or Status Code (response)
    u32 request_id;
    u8 attr_count;
    IppAttribute attrs[kMaxAttributes];
    usize document_offset; // Offset into decoded wire buffer where document bytes begin
    usize document_length; // Number of trailing document payload bytes after 0x03
};

/// Initialize `msg` with IPP version, operation/status code, and request ID.
void MessageInit(IppMessage* msg, u8 ver_major, u8 ver_minor, u16 code, u32 request_id);

/// Append a string-typed IPP attribute (`charset`, `naturalLanguage`, `uri`,
/// `keyword`, `textWithoutLanguage`, `nameWithoutLanguage`, `mimeMediaType`,
/// `octetString`, `uriScheme`). Pass `additional_value = true` to emit an
/// additional value (`name-length = 0`) for the immediately preceding attribute.
bool AddStringAttr(IppMessage* msg, u8 group_tag, u8 value_tag, const char* name, const char* val,
                   bool additional_value = false);

/// Append a 32-bit signed integer or enum IPP attribute (`kTagInteger` or `kTagEnum`).
bool AddIntAttr(IppMessage* msg, u8 group_tag, u8 value_tag, const char* name, i32 val, bool additional_value = false);

/// Append a boolean IPP attribute (`kTagBoolean`, 1-byte wire value `0x00`/`0x01`).
bool AddBoolAttr(IppMessage* msg, u8 group_tag, const char* name, bool val, bool additional_value = false);

/// Find the first attribute matching `group_tag` (or any group if `group_tag == 0`)
/// and exact `name`. Returns nullptr if not present.
const IppAttribute* FindAttr(const IppMessage& msg, u8 group_tag, const char* name);

/// Extract a signed 32-bit integer from a `kTagInteger` or `kTagEnum` attribute.
bool AttrAsInt(const IppAttribute& attr, i32* out);

/// Extract a boolean from a `kTagBoolean` attribute.
bool AttrAsBool(const IppAttribute& attr, bool* out);

/// Copy a string attribute value into `out` with guaranteed NUL termination.
bool AttrAsString(const IppAttribute& attr, char* out, usize out_cap);

/// Encode `msg` (and optional trailing `doc_payload[0..doc_len)` after
/// `end-of-attributes-tag`) into `out[0..out_cap)`.
bool Encode(const IppMessage& msg, const u8* doc_payload, usize doc_len, u8* out, usize out_cap, usize* out_written);

/// Decode an IPP binary message from `buf[0..len)` into `out`. Performs strict
/// bounds validation on header, group tags, name/value lengths, typed scalar
/// widths, and `end-of-attributes-tag`, and records any trailing document
/// payload slice in `out->document_offset` / `out->document_length`.
bool Decode(const u8* buf, usize len, IppMessage* out);

/// Build a `Get-Printer-Attributes` (0x000B) request with RFC 8011 mandatory
/// operation attributes (`attributes-charset`, `attributes-natural-language`,
/// `printer-uri`).
bool BuildGetPrinterAttributes(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri);

/// Build a `Print-Job` (0x0002) request with mandatory operation attributes,
/// optional `job-name` / `document-format`, and optional `copies` in the
/// `job-attributes-tag` group (when `copies > 0`).
bool BuildPrintJob(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                   const char* job_name, const char* document_format, i32 copies);

/// Build a `Get-Job-Attributes` (0x0009) request targeting `printer_uri` + `job_id`.
bool BuildGetJobAttributes(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri,
                           i32 job_id);

/// Build a `Cancel-Job` (0x0008) request targeting `printer_uri` + `job_id`.
bool BuildCancelJob(IppMessage* out, u8 ver_major, u8 ver_minor, u32 request_id, const char* printer_uri, i32 job_id);

/// Boot-time and hosted self-test exercising UVC 1.1/1.5 VC/VS descriptors,
/// Probe/Commit 26/34/48-byte codecs, payload headers, USB Printer IEEE 1284
/// Device ID / port status / chunk queue, and IPP v1.1/2.0 encode+decode.
/// Emits `[uvc-printer-ipp-selftest] PASS (...)\n` or `FAIL` + probe `0x200Au`.
void UvcPrinterIppSelfTest();

} // namespace duetos::net::ipp
