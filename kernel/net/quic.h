#pragma once

#include "crypto/aes_gcm.h"
#include "crypto/sha256.h"
#include "util/types.h"

/*
 * DuetOS — QUIC v1 (RFC 9000 / RFC 9001) + HTTP/3 Framing (RFC 9114)
 *          + QPACK Static Table (RFC 9204 Appendix A).
 *
 * Freestanding C++23 wire codec and cryptographic QUIC v1 packet protection
 * (Initial, Handshake, and 1-RTT Short Header; consumed by kernel/net/doq.cpp):
 *   - RFC 9000 §16 variable-length integer codec (1/2/4/8-byte)
 *   - RFC 9000 §17 Long Header (Initial, 0-RTT, Handshake, Retry,
 *     VersionNegotiation) & Short Header (1-RTT) parse + build (CID <= 20B)
 *   - RFC 9000 Appendix A.3 packet number reconstruction
 *   - RFC 9000 §19 frame codec (PADDING, PING, ACK [+ECN], CRYPTO, STREAM,
 *     MAX_DATA, CONNECTION_CLOSE [transport/app], HANDSHAKE_DONE)
 *   - RFC 9000 §18 Transport Parameters TLV codec
 *   - RFC 9001 §5 Initial secret/key/iv/hp derivation via existing DuetOS
 *     HKDF-SHA-256, AES-128-GCM payload protect/unprotect, and AES-128-ECB
 *     header protection mask
 *   - RFC 9114 §7 HTTP/3 variable-int frame codec (DATA, HEADERS, CANCEL_PUSH,
 *     SETTINGS, GOAWAY) + RFC 9204 Appendix A QPACK static table lookup
 *
 * Memory/safety contract:
 *   - Zero dynamic allocation; all caller/stack structs use bounded arrays.
 *   - All untrusted wire lengths are checked against remaining buffer bounds.
 *   - Cryptographic key intermediates are scrubbed via ScopeWipe.
 */

namespace duetos::net::quic
{

// ---------------------------------------------------------------------------
// Protocol constants (RFC 9000 / RFC 9001 / RFC 9114)
// ---------------------------------------------------------------------------

inline constexpr u32 kQuicVersion1 = 0x00000001u;
inline constexpr u32 kQuicVersionNegotiation = 0x00000000u;

inline constexpr u64 kQuicMaxVarInt = (1ULL << 62) - 1ULL;
inline constexpr u32 kQuicMaxCidLen = 20u; // RFC 9000 §17.2
inline constexpr u32 kQuicMaxTokenLen = 256u;
inline constexpr u32 kQuicMaxVnVersions = 16u;
inline constexpr u32 kQuicRetryIntegrityTagLen = 16u;
inline constexpr u32 kQuicMaxAckRanges = 16u;
inline constexpr u32 kQuicStatelessResetTokenLen = 16u;

inline constexpr u32 kQuicInitialSaltLen = 20u;
inline constexpr u32 kQuicSecretLen = crypto::kSha256DigestBytes; // 32
inline constexpr u32 kQuicKeyLen = crypto::kAes128KeyBytes;       // 16
inline constexpr u32 kQuicIvLen = crypto::kGcmIvBytes;            // 12
inline constexpr u32 kQuicHpLen = crypto::kAes128KeyBytes;        // 16
inline constexpr u32 kQuicAeadTagLen = crypto::kGcmTagBytes;      // 16
inline constexpr u32 kQuicHpSampleLen = crypto::kAesBlockBytes;   // 16

// RFC 9001 §5.2 QUIC v1 Initial Salt.
inline constexpr u8 kQuicV1InitialSalt[kQuicInitialSaltLen] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

// RFC 9000 §19 frame type identifiers.
inline constexpr u64 kQuicFramePadding = 0x00u;
inline constexpr u64 kQuicFramePing = 0x01u;
inline constexpr u64 kQuicFrameAck = 0x02u;
inline constexpr u64 kQuicFrameAckEcn = 0x03u;
inline constexpr u64 kQuicFrameResetStream = 0x04u;
inline constexpr u64 kQuicFrameStopSending = 0x05u;
inline constexpr u64 kQuicFrameCrypto = 0x06u;
inline constexpr u64 kQuicFrameNewToken = 0x07u;
inline constexpr u64 kQuicFrameStreamBase = 0x08u;
inline constexpr u64 kQuicFrameStreamMax = 0x0fu;
inline constexpr u64 kQuicFrameMaxData = 0x10u;
inline constexpr u64 kQuicFrameMaxStreamData = 0x11u;
inline constexpr u64 kQuicFrameMaxStreamsBidi = 0x12u;
inline constexpr u64 kQuicFrameMaxStreamsUni = 0x13u;
inline constexpr u64 kQuicFrameDataBlocked = 0x14u;
inline constexpr u64 kQuicFrameStreamDataBlocked = 0x15u;
inline constexpr u64 kQuicFrameStreamsBlockedBidi = 0x16u;
inline constexpr u64 kQuicFrameStreamsBlockedUni = 0x17u;
inline constexpr u64 kQuicFrameNewConnectionId = 0x18u;
inline constexpr u64 kQuicFrameRetireConnectionId = 0x19u;
inline constexpr u64 kQuicFramePathChallenge = 0x1au;
inline constexpr u64 kQuicFramePathResponse = 0x1bu;
inline constexpr u64 kQuicFrameConnectionCloseTransport = 0x1cu;
inline constexpr u64 kQuicFrameConnectionCloseApp = 0x1du;
inline constexpr u64 kQuicFrameHandshakeDone = 0x1eu;

// RFC 9000 §18.2 transport parameter identifiers.
inline constexpr u64 kTpOriginalDestinationConnectionId = 0x00u;
inline constexpr u64 kTpMaxIdleTimeout = 0x01u;
inline constexpr u64 kTpStatelessResetToken = 0x02u;
inline constexpr u64 kTpMaxUdpPayloadSize = 0x03u;
inline constexpr u64 kTpInitialMaxData = 0x04u;
inline constexpr u64 kTpInitialMaxStreamDataBidiLocal = 0x05u;
inline constexpr u64 kTpInitialMaxStreamDataBidiRemote = 0x06u;
inline constexpr u64 kTpInitialMaxStreamDataUni = 0x07u;
inline constexpr u64 kTpInitialMaxStreamsBidi = 0x08u;
inline constexpr u64 kTpInitialMaxStreamsUni = 0x09u;
inline constexpr u64 kTpAckDelayExponent = 0x0au;
inline constexpr u64 kTpMaxAckDelay = 0x0bu;
inline constexpr u64 kTpDisableActiveMigration = 0x0cu;
inline constexpr u64 kTpActiveConnectionIdLimit = 0x0eu;
inline constexpr u64 kTpInitialSourceConnectionId = 0x0fu;
inline constexpr u64 kTpRetrySourceConnectionId = 0x10u;

// RFC 9114 §7.2 HTTP/3 frame types.
inline constexpr u64 kH3FrameData = 0x00u;
inline constexpr u64 kH3FrameHeaders = 0x01u;
inline constexpr u64 kH3FrameCancelPush = 0x03u;
inline constexpr u64 kH3FrameSettings = 0x04u;
inline constexpr u64 kH3FrameGoaway = 0x07u;

// RFC 9114 §7.2.4.1 HTTP/3 settings identifiers.
inline constexpr u64 kH3SettingQpackMaxTableCapacity = 0x01u;
inline constexpr u64 kH3SettingMaxFieldSectionSize = 0x06u;
inline constexpr u64 kH3SettingQpackBlockedStreams = 0x07u;
inline constexpr u32 kH3MaxSettings = 16u;

// ---------------------------------------------------------------------------
// RFC 9000 §16 Variable-Length Integers
// ---------------------------------------------------------------------------

/// Minimum encoded byte length (1, 2, 4, or 8) for `val`, or 0 if `val > kQuicMaxVarInt`.
constexpr usize QuicVarIntEncodedLen(u64 val)
{
    if (val <= 63ULL)
        return 1u;
    if (val <= 16383ULL)
        return 2u;
    if (val <= 1073741823ULL)
        return 4u;
    if (val <= kQuicMaxVarInt)
        return 8u;
    return 0u;
}

/// Decode a QUIC variable-length integer from `buf[0..len)`.
/// Rejects null inputs, empty buffers, and truncated multi-byte encodings.
bool QuicDecodeVarInt(const u8* buf, usize len, u64* out_val, usize* out_consumed);

/// Encode `val` (<= kQuicMaxVarInt) using its minimal 1/2/4/8-byte representation.
bool QuicEncodeVarInt(u64 val, u8* out, usize cap, usize* out_written);

// ---------------------------------------------------------------------------
// RFC 9000 §17 Packet Headers (Long & Short)
// ---------------------------------------------------------------------------

enum class QuicPacketType : u8
{
    Initial = 0,
    ZeroRtt = 1,
    Handshake = 2,
    Retry = 3,
    VersionNegotiation = 4,
    OneRtt = 5,
};

struct QuicConnectionId
{
    u8 bytes[kQuicMaxCidLen] = {};
    u8 len = 0;
};

struct QuicLongHeader
{
    QuicPacketType type = QuicPacketType::Initial;
    u8 first_byte = 0;
    u32 version = kQuicVersion1;
    QuicConnectionId dcid = {};
    QuicConnectionId scid = {};

    // Initial / Retry token (bounded).
    u8 token[kQuicMaxTokenLen] = {};
    u32 token_len = 0;

    // Initial / 0-RTT / Handshake: decoded Length varint (PN + payload + tag)
    // and byte offset where the Packet Number starts.
    u64 payload_length = 0;
    usize pn_offset = 0;

    // Retry integrity tag (valid when type == Retry).
    u8 retry_integrity_tag[kQuicRetryIntegrityTagLen] = {};

    // Version Negotiation supported versions (valid when type == VersionNegotiation).
    u32 supported_versions[kQuicMaxVnVersions] = {};
    u32 supported_version_count = 0;

    // Packet number length derived from unprotected first_byte (1..4).
    u8 pn_len = 0;
};

struct QuicShortHeader
{
    u8 first_byte = 0;
    bool spin_bit = false;
    bool key_phase = false;
    u8 pn_len = 0; // derived from unprotected first_byte (1..4)
    QuicConnectionId dcid = {};
    usize pn_offset = 0;
};

/// Parse a QUIC Long Header (Initial, 0-RTT, Handshake, Retry, VersionNegotiation).
/// Enforces DCID/SCID <= 20 bytes, fixed-bit check for QUIC v1, and payload length bounds.
/// `*out_header_len` receives the offset immediately after the header fields (for Initial/
/// 0-RTT/Handshake, this equals `out->pn_offset`, right before the protected Packet Number).
bool QuicParseLongHeader(const u8* buf, usize len, QuicLongHeader* out, usize* out_header_len);

/// Serialize a QUIC Long Header into `out[0..cap)`.
/// For Initial/0-RTT/Handshake, emits bytes up through the `Length` varint (before PN).
/// For Retry, emits the complete Retry packet including the 16-byte Retry Integrity Tag.
/// For VersionNegotiation, emits the complete Version Negotiation packet.
bool QuicBuildLongHeader(const QuicLongHeader& hdr, u8* out, usize cap, usize* out_written);

/// Parse a QUIC Short Header (1-RTT). Caller supplies known connection `dcid_len` (<= 20).
bool QuicParseShortHeader(const u8* buf, usize len, u8 dcid_len, QuicShortHeader* out, usize* out_header_len);

/// Build a QUIC Short Header (1-RTT) up through DCID (before Packet Number).
bool QuicBuildShortHeader(const QuicShortHeader& hdr, u8* out, usize cap, usize* out_written);

// ---------------------------------------------------------------------------
// RFC 9000 Appendix A.3 Packet Number Decoding
// ---------------------------------------------------------------------------

/// Reconstruct a full 62-bit packet number from `largest_pn`, `truncated_pn`,
/// and `pn_nbits` (8, 16, 24, or 32).
u64 QuicDecodePacketNumber(u64 largest_pn, u32 truncated_pn, u8 pn_nbits);

// ---------------------------------------------------------------------------
// RFC 9000 §19 Frame Codec
// ---------------------------------------------------------------------------

struct QuicAckRange
{
    u64 gap = 0;
    u64 ack_range_length = 0;
};

struct QuicFrame
{
    u64 type = 0;

    // PADDING (0x00)
    usize padding_len = 0;

    // ACK (0x02 / 0x03)
    u64 largest_acked = 0;
    u64 ack_delay = 0;
    u64 first_ack_range = 0;
    u32 ack_range_count = 0;
    QuicAckRange ack_ranges[kQuicMaxAckRanges] = {};
    bool has_ecn = false;
    u64 ect0_count = 0;
    u64 ect1_count = 0;
    u64 ecn_ce_count = 0;

    // CRYPTO (0x06) & STREAM (0x08..0x0f)
    u64 stream_id = 0;
    u64 offset = 0;
    const u8* data = nullptr; // zero-copy slice into caller buffer
    usize data_len = 0;
    bool stream_fin = false;
    bool stream_has_offset = false;
    bool stream_has_length = false;

    // MAX_DATA (0x10), MAX_STREAM_DATA (0x11), DATA_BLOCKED (0x14), STREAM_DATA_BLOCKED (0x15)
    u64 max_data = 0;

    // RESET_STREAM (0x04)
    u64 final_size = 0;

    // MAX_STREAMS (0x12 / 0x13) & STREAMS_BLOCKED (0x16 / 0x17)
    u64 max_streams = 0;

    // NEW_CONNECTION_ID (0x18) & RETIRE_CONNECTION_ID (0x19)
    u64 sequence_number = 0;
    u64 retire_prior_to = 0;
    QuicConnectionId new_cid = {};
    u8 stateless_reset_token[16] = {};

    // PATH_CHALLENGE (0x1a) & PATH_RESPONSE (0x1b)
    u8 path_data[8] = {};

    // CONNECTION_CLOSE (0x1c / 0x1d)
    bool is_app_close = false;
    u64 error_code = 0;
    u64 trigger_frame_type = 0;
    const u8* reason = nullptr;
    usize reason_len = 0;
};

/// Decode one QUIC frame from `buf[0..len)`. Zero heap allocation.
bool QuicDecodeFrame(const u8* buf, usize len, QuicFrame* out, usize* out_consumed);

/// Encode one QUIC frame into `out[0..cap)`. Zero heap allocation.
bool QuicEncodeFrame(const QuicFrame& frame, u8* out, usize cap, usize* out_written);

// ---------------------------------------------------------------------------
// RFC 9000 §18 Transport Parameters TLV Codec
// ---------------------------------------------------------------------------

struct QuicTransportParams
{
    bool has_original_dcid = false;
    QuicConnectionId original_dcid = {};

    bool has_max_idle_timeout = false;
    u64 max_idle_timeout = 0;

    bool has_stateless_reset_token = false;
    u8 stateless_reset_token[kQuicStatelessResetTokenLen] = {};

    bool has_max_udp_payload_size = false;
    u64 max_udp_payload_size = 65527u;

    bool has_initial_max_data = false;
    u64 initial_max_data = 0;

    bool has_initial_max_stream_data_bidi_local = false;
    u64 initial_max_stream_data_bidi_local = 0;

    bool has_initial_max_stream_data_bidi_remote = false;
    u64 initial_max_stream_data_bidi_remote = 0;

    bool has_initial_max_stream_data_uni = false;
    u64 initial_max_stream_data_uni = 0;

    bool has_initial_max_streams_bidi = false;
    u64 initial_max_streams_bidi = 0;

    bool has_initial_max_streams_uni = false;
    u64 initial_max_streams_uni = 0;

    bool has_ack_delay_exponent = false;
    u64 ack_delay_exponent = 3u;

    bool has_max_ack_delay = false;
    u64 max_ack_delay = 25u;

    bool disable_active_migration = false;

    bool has_active_connection_id_limit = false;
    u64 active_connection_id_limit = 2u;

    bool has_initial_scid = false;
    QuicConnectionId initial_scid = {};

    bool has_retry_scid = false;
    QuicConnectionId retry_scid = {};
};

/// Decode QUIC Transport Parameters TLV sequence. Unknown extension IDs are
/// safely skipped; malformed/duplicate/out-of-range parameters are rejected.
bool QuicDecodeTransportParams(const u8* buf, usize len, QuicTransportParams* out);

/// Encode QUIC Transport Parameters TLV sequence into `out[0..cap)`.
bool QuicEncodeTransportParams(const QuicTransportParams& params, u8* out, usize cap, usize* out_written);

// ---------------------------------------------------------------------------
// RFC 9001 §5 Initial Keys, Header Protection & Payload AEAD
// ---------------------------------------------------------------------------

struct QuicPacketKeys
{
    u8 key[kQuicKeyLen] = {};
    u8 iv[kQuicIvLen] = {};
    u8 hp[kQuicHpLen] = {};
};

struct QuicInitialSecrets
{
    u8 initial_secret[kQuicSecretLen] = {};
    u8 client_initial_secret[kQuicSecretLen] = {};
    u8 server_initial_secret[kQuicSecretLen] = {};
    QuicPacketKeys client = {};
    QuicPacketKeys server = {};
};

/// RFC 9001 §5.1 / RFC 8446 §7.1 HKDF-Expand-Label with empty context.
/// `label` is bare (without the "tls13 " prefix), e.g. "client in", "quic key".
bool QuicHkdfExpandLabel(const u8 secret[kQuicSecretLen], const char* label, u8* out, u32 out_len);

/// Derive packet protection keys (`quic key`, `quic iv`, `quic hp`) from a traffic secret.
bool QuicDerivePacketKeys(const u8 secret[kQuicSecretLen], QuicPacketKeys* out_keys);

/// Derive QUIC v1 Initial secrets and client/server packet keys from the client DCID.
bool QuicDeriveInitialSecrets(const u8* dcid, usize dcid_len, QuicInitialSecrets* out);

/// Scrub sensitive key material from `QuicPacketKeys` / `QuicInitialSecrets`.
void QuicWipePacketKeys(QuicPacketKeys* keys);
void QuicWipeInitialSecrets(QuicInitialSecrets* secrets);

/// Compute the 5-byte AES-128-ECB header protection mask from a 16-byte sample (RFC 9001 §5.4.3).
bool QuicComputeHeaderProtectionMask(const u8 hp_key[kQuicHpLen], const u8 sample[kQuicHpSampleLen], u8 out_mask[5]);

/// Remove header protection in-place on `packet[0..packet_len)` given `pn_offset`.
/// On success, writes the unmasked `pn_len` (1..4) and raw truncated `pn` value.
bool QuicUnprotectHeader(const QuicPacketKeys& keys, u8* packet, usize packet_len, usize pn_offset, u8* out_pn_len,
                         u32* out_truncated_pn);

/// Apply header protection in-place on `packet[0..packet_len)` given `pn_offset`.
bool QuicProtectHeader(const QuicPacketKeys& keys, u8* packet, usize packet_len, usize pn_offset);

/// Build a complete protected QUIC v1 Initial packet (AEAD encrypt + header protection).
/// `plaintext[0..plaintext_len)` contains encoded QUIC frames (e.g., CRYPTO + PADDING).
/// `pn_len` must be 1..4.
bool QuicProtectInitialPacket(const QuicPacketKeys& keys, const QuicLongHeader& hdr, u64 packet_number, u8 pn_len,
                              const u8* plaintext, usize plaintext_len, u8* out_packet, usize out_cap,
                              usize* out_packet_len);

/// Unprotect header + decrypt + authenticate a QUIC v1 Initial packet.
/// Copies header into scratch (does not require mutating `packet`), verifies AES-128-GCM
/// tag in constant time, and writes decrypted frames to `out_plaintext[0..out_cap)`.
/// If `out_protocol_violation` is non-null, sets it to `true` iff AEAD authenticated
/// the packet but RFC 9000 §17.2 reserved bits were non-zero (must abort, not discard).
bool QuicUnprotectInitialPacket(const QuicPacketKeys& keys, const u8* packet, usize packet_len, u64 largest_pn,
                                QuicLongHeader* out_hdr, u64* out_packet_number, u8* out_plaintext, usize out_cap,
                                usize* out_plaintext_len, bool* out_protocol_violation = nullptr);

/// Build a complete protected QUIC v1 Handshake packet (RFC 9000 §17.2.4 / RFC 9001 §5).
/// `hdr.type` must be `QuicPacketType::Handshake`, `hdr.version == kQuicVersion1`, `pn_len` in 1..4.
bool QuicProtectHandshakePacket(const QuicPacketKeys& keys, const QuicLongHeader& hdr, u64 packet_number, u8 pn_len,
                                const u8* plaintext, usize plaintext_len, u8* out_packet, usize out_cap,
                                usize* out_packet_len);

/// Unprotect header + decrypt + authenticate a QUIC v1 Handshake packet.
/// Verifies AES-128-GCM tag before checking reserved bits (RFC 9001 §5.4.1).
/// Sets `*out_protocol_violation = true` (when non-null) on authenticated non-zero reserved bits.
bool QuicUnprotectHandshakePacket(const QuicPacketKeys& keys, const u8* packet, usize packet_len, u64 largest_pn,
                                  QuicLongHeader* out_hdr, u64* out_packet_number, u8* out_plaintext, usize out_cap,
                                  usize* out_plaintext_len, bool* out_protocol_violation = nullptr);

/// Build a complete protected QUIC v1 1-RTT Short Header packet (RFC 9000 §17.3.1 / RFC 9001 §5).
/// `pn_len` must be 1..4; `pn_len + plaintext_len + 16` must be >= 20 for header protection sampling.
bool QuicProtectShortPacket(const QuicPacketKeys& keys, const QuicShortHeader& hdr, u64 packet_number, u8 pn_len,
                            const u8* plaintext, usize plaintext_len, u8* out_packet, usize out_cap,
                            usize* out_packet_len);

/// Unprotect header + decrypt + authenticate a QUIC v1 1-RTT Short Header packet.
/// Caller supplies the expected `dcid_len` (<= kQuicMaxCidLen). Verifies AES-128-GCM tag
/// before checking reserved bits (0x18); reports the authenticated `key_phase` in `out_hdr`.
/// Sets `*out_protocol_violation = true` (when non-null) on authenticated non-zero reserved bits.
bool QuicUnprotectShortPacket(const QuicPacketKeys& keys, u8 dcid_len, const u8* packet, usize packet_len,
                              u64 largest_pn, QuicShortHeader* out_hdr, u64* out_packet_number, u8* out_plaintext,
                              usize out_cap, usize* out_plaintext_len, bool* out_protocol_violation = nullptr);

// ---------------------------------------------------------------------------
// RFC 9114 HTTP/3 Framing & RFC 9204 QPACK Static Table
// ---------------------------------------------------------------------------

struct H3Frame
{
    u64 type = 0;
    u64 length = 0;
    const u8* payload = nullptr; // zero-copy slice into input buffer
};

struct H3Setting
{
    u64 id = 0;
    u64 value = 0;
};

struct H3Settings
{
    H3Setting entries[kH3MaxSettings] = {};
    u32 count = 0;
};

struct QpackHeaderEntry
{
    const char* name;
    const char* value;
};

/// Decode one HTTP/3 frame (varint type + varint length + payload slice).
/// Rejects HTTP/2-reserved frame types (0x02, 0x06, 0x08, 0x09) per RFC 9114 §7.2.8.
bool H3DecodeFrame(const u8* buf, usize len, H3Frame* out, usize* out_consumed);

/// Encode one HTTP/3 frame (varint type + varint length + payload bytes).
bool H3EncodeFrame(u64 type, const u8* payload, usize payload_len, u8* out, usize cap, usize* out_written);

/// Decode an HTTP/3 SETTINGS frame payload. Rejects reserved HTTP/2 settings
/// (0x02..0x05) and duplicate identifiers per RFC 9114 §7.2.4.1.
bool H3DecodeSettings(const u8* payload, usize len, H3Settings* out);

/// Encode an HTTP/3 SETTINGS frame payload (without outer frame header).
bool H3EncodeSettings(const H3Settings& settings, u8* out, usize cap, usize* out_written);

/// Look up an entry in the RFC 9204 Appendix A QPACK static table (indices 0..98).
bool QpackStaticTableLookup(u32 index, QpackHeaderEntry* out);

/// Encode a QPACK static-table-only indexed field line (`11xxxxxx`, 6-bit prefix integer).
bool QpackEncodeStaticIndexedField(u32 index, u8* out, usize cap, usize* out_written);

/// Decode a QPACK static-table-only indexed field line (`11xxxxxx`, 6-bit prefix integer).
bool QpackDecodeStaticIndexedField(const u8* buf, usize len, u32* out_index, usize* out_consumed);

} // namespace duetos::net::quic
