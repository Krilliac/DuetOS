#pragma once

#include "drivers/tpm/tpm_measure.h"
#include "util/types.h"

/*
 * DuetOS -- TCG2 crypto-agile firmware event log parser.
 *
 * Converts the firmware's TPM 2.0 event log (TCG PC Client Platform Firmware
 * Profile, "crypto agile" format, as published through the ACPI TPM2 table's
 * LAML/LASA log area) into `TpmEventLogEntry` records for the SHA-256 PCR
 * replay in `tpm_measure.h`. Pure logic: no TPM, no allocation, no globals.
 *
 * Wire format (all integers little-endian):
 *   - First event, legacy TCG_PCR_EVENT: pcrIndex u32 (0), eventType u32
 *     (EV_NO_ACTION = 3), digest[20] (zero), eventSize u32, event =
 *     TCG_EfiSpecIDEvent: signature[16] "Spec ID Event03\0", platformClass
 *     u32, specVersionMinor u8, specVersionMajor u8, specErrata u8,
 *     uintnSize u8, numberOfAlgorithms u32, {algorithmId u16, digestSize
 *     u16}[numberOfAlgorithms], vendorInfoSize u8, vendorInfo[].
 *   - Every later event, TCG_PCR_EVENT2: pcrIndex u32, eventType u32,
 *     TPML_DIGEST_VALUES {count u32, {hashAlg u16, digest[size]}[count]},
 *     eventSize u32, event[eventSize].
 *   - The log ends at the end of the area, or at a header that is all-zero
 *     or all-0xFF (the unused tail of the log area).
 *
 * EV_NO_ACTION events are not extended into any PCR. The "StartupLocality"
 * EV_NO_ACTION event (PCR 0) sets PCR 0's initial value (last byte =
 * locality) and is reported through `TcgLogParseInfo::startup_locality`.
 *
 * Fail-closed rules: every length is bounds-checked against the remaining
 * area without overflow; an unknown hash algorithm in an event (its digest
 * size cannot be known), a missing SHA-256 digest in an extend event, a
 * duplicated algorithm, a PCR index >= 24, a truncated event, or a malformed
 * Spec ID event rejects the whole log.
 *
 * Context: any; reentrant; caller owns all buffers.
 */

namespace duetos::drivers::tpm
{

inline constexpr u32 kTcgEvNoAction = 0x00000003u;
inline constexpr u16 kTcgAlgSha1 = 0x0004u;
inline constexpr u16 kTcgAlgSha256 = 0x000Bu;
inline constexpr u32 kTcgMaxSpecAlgorithms = 16u;
inline constexpr u32 kTcgSpecIdSignatureBytes = 16u;

enum class TcgLogStatus : u8
{
    Ok = 0,
    InvalidArgument = 1,
    NotCryptoAgile = 2,  // first event is not a valid Spec ID Event03
    NoSha256Bank = 3,    // the log does not carry SHA-256 digests
    Truncated = 4,       // an event runs past the end of the log area
    Malformed = 5,       // inconsistent sizes / unknown or duplicate algorithm
    TooManyEvents = 6,   // more extend events than the output capacity
    InvalidPcrIndex = 7, // pcrIndex >= 24
};

/// Human-readable form of `TcgLogStatus`.
const char* TcgLogStatusName(TcgLogStatus status);

struct TcgLogParseInfo
{
    u32 extend_events;    // entries written to the output array
    u32 no_action_events; // EV_NO_ACTION events seen (Spec ID included)
    u32 bytes_consumed;   // offset just past the last parsed event
    u32 algorithm_count;  // numberOfAlgorithms from the Spec ID event
    u8 startup_locality;  // PCR 0 initial locality (0 when absent)
    bool has_startup_locality;
};

/// Parse the crypto-agile log in `[log, log + len)` into `out[0 .. out_cap)`.
/// On any status other than Ok, `*out_info` and the written entries must not
/// be used (entries are zeroed). `out` may be null only when `out_cap` is 0.
TcgLogStatus TpmParseTcg2EventLog(const u8* log, u32 len, TpmEventLogEntry* out, u32 out_cap,
                                  TcgLogParseInfo* out_info);

} // namespace duetos::drivers::tpm
