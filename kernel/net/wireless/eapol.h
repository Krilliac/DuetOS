#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — IEEE 802.1X / 802.11i / 802.11-2020 EAPOL key-frame parser,
 * builder, MIC engine (HMAC-SHA1 + RFC 4493 AES-128-CMAC), and AKM PMK
 * handoff (WPA2-PSK 00-0F-AC:2, PSK-SHA256 00-0F-AC:6, WPA3-SAE 00-0F-AC:8).
 *
 * EAPOL ("Extensible Authentication Protocol over LAN") is the
 * transport for the 4-way handshake's four key-descriptor frames.
 * Each EAPOL frame on top of the 802.11 data path:
 *
 *   Ethernet header (14 bytes, ethertype 0x888E)
 *   EAPOL header (4 bytes):
 *     u8  version       (1 = 802.1X-2001, 2 = 802.1X-2004,
 *                        3 = 802.1X-2010)
 *     u8  packet_type   (3 = EAPOL-Key)
 *     u16 body_length   (big-endian)
 *   EAPOL-Key body (95+ bytes for key descriptor type 2):
 *     u8  descriptor_type   (2 = RSN/802.11 NIST AES key wrap)
 *     u16 key_info          (big-endian; flag bits)
 *     u16 key_length        (big-endian; usually 16 for CCMP-128)
 *     u8  replay_counter[8]
 *     u8  key_nonce[32]     (ANonce in M1, SNonce in M2)
 *     u8  eapol_key_iv[16]
 *     u8  key_rsc[8]
 *     u8  reserved[8]
 *     u8  key_mic[16]       (HMAC-SHA1 truncated to 16 B for KDV=2,
 *                            or AES-128-CMAC for KDV=3 / SAE KDV=0)
 *     u16 key_data_len      (big-endian)
 *     u8  key_data[key_data_len]   (RSN IE / PMKID KDE / encrypted GTK)
 *
 * Reference: IEEE 802.11-2020 §12.7.2 & RFC 4493.
 */

namespace duetos::net::wireless
{

inline constexpr u16 kEapolEtherType = 0x888E;
inline constexpr u8 kEapolPacketTypeKey = 3;
inline constexpr u8 kEapolKeyDescriptorRsn = 2;
inline constexpr u8 kEapolKeyDescriptorWpa1 = 254;

inline constexpr u32 kEapolHdrBytes = 4;
inline constexpr u32 kEapolKeyFixedBytes = 1u + 2u + 2u + 8u + 32u + 16u + 8u + 8u + 16u + 2u; // = 95
inline constexpr u32 kEapolMicBytes = 16;
inline constexpr u32 kEapolNonceBytes = 32;
inline constexpr u32 kEapolReplayBytes = 8;
inline constexpr u32 kEapolRscBytes = 8;
inline constexpr u32 kEapolIvBytes = 16;
inline constexpr u32 kEapolPmkBytes = 32;
inline constexpr u32 kEapolPmkidBytes = 16;
inline constexpr u32 kEapolPmkidKdeBytes = 22; // 0xDD, 0x14, 00-0F-AC, 0x04, PMKID[16]
inline constexpr u32 kEapolKeyDataMaxBytes = 1024;

// Key Information bit positions (big-endian word in the wire
// frame; we expose host order after parse).
inline constexpr u16 kKiKeyDescriptorVersionMask = 0x0007;
inline constexpr u16 kKiKeyType = 1u << 3; // 1 = pairwise
inline constexpr u16 kKiKeyIndexMask = 0x0030;
inline constexpr u16 kKiKeyIndexShift = 4;
inline constexpr u16 kKiInstall = 1u << 6;
inline constexpr u16 kKiAck = 1u << 7;
inline constexpr u16 kKiMic = 1u << 8;
inline constexpr u16 kKiSecure = 1u << 9;
inline constexpr u16 kKiError = 1u << 10;
inline constexpr u16 kKiRequest = 1u << 11;
inline constexpr u16 kKiEncrypted = 1u << 12;
inline constexpr u16 kKiSmkMessage = 1u << 13;

// Key Descriptor Version values (KI bits 0..2):
//   0 = AKM-defined (WPA3-SAE 00-0F-AC:8 -> AES-128-CMAC per 802.11-2020 §12.7.2)
//   1 = HMAC-MD5 + RC4 (legacy WPA-1; rejected)
//   2 = HMAC-SHA1 + AES key wrap (WPA2-PSK 00-0F-AC:2)
//   3 = AES-128-CMAC + AES key wrap (PSK-SHA256 / FT / SAE)
inline constexpr u16 kKdvAkmDefined = 0;
inline constexpr u16 kKdvHmacSha1 = 2;
inline constexpr u16 kKdvAesCmac = 3;

/// Supported RSN AKM suites (IEEE 802.11-2020 Table 9-151, OUI 00-0F-AC).
enum class EapolAkmSuite : u8
{
    None = 0,
    Psk = 2,       // 00-0F-AC:2 (WPA2-Personal)
    PskSha256 = 6, // 00-0F-AC:6 (WPA2-PSK-SHA256)
    Sae = 8,       // 00-0F-AC:8 (WPA3-Personal SAE)
};

/// Pairwise Master Key handoff descriptor bridging WPA2-PSK or WPA3-SAE into
/// the 4-way handshake (`FourWayInit`) and EAPOL-Key MIC path.
struct EapolPmkHandoff
{
    EapolAkmSuite akm;
    u8 pmk[kEapolPmkBytes];
    u8 pmkid[kEapolPmkidBytes];
    bool pmkid_valid;
    u16 key_descriptor_version; // kKdvHmacSha1 (2) or kKdvAesCmac (3)
    bool use_kdf_sha256;        // false for PSK (PRF-SHA1), true for PSK-SHA256 / SAE
    bool use_aes_cmac_mic;      // false for PSK (HMAC-SHA1), true for PSK-SHA256 / SAE
    bool valid;
};

struct EapolKeyFrame
{
    u8 version;
    u8 packet_type;
    u16 body_length; // host order

    u8 descriptor_type;
    u16 key_info;   // host order
    u16 key_length; // host order
    u8 replay_counter[kEapolReplayBytes];
    u8 key_nonce[kEapolNonceBytes];
    u8 eapol_key_iv[kEapolIvBytes];
    u8 key_rsc[kEapolRscBytes];
    u8 reserved[8];
    u8 key_mic[kEapolMicBytes];
    u16 key_data_len; // host order

    // Pointer into the original buffer. Caller must keep it
    // alive for the lifetime of this struct.
    const u8* key_data;

    // Pointer to the BEGINNING of the EAPOL body.
    const u8* eapol_body;
    u32 eapol_body_len;

    // Offset of the MIC field WITHIN `eapol_body`.
    u32 mic_offset_in_body;
};

/// Parse a 4-byte RSN AKM Suite selector (`00-0F-AC:<suite>`).
EapolAkmSuite EapolParseAkmSuiteSelector(const u8 selector[4]);

/// Encode a 4-byte RSN AKM Suite selector (`00-0F-AC:<suite>`).
void EapolEncodeAkmSuiteSelector(EapolAkmSuite akm, u8 out_selector[4]);

/// Prepare a validated PMK handoff record for WPA2-PSK (`00-0F-AC:2`),
/// PSK-SHA256 (`00-0F-AC:6`), or WPA3-SAE (`00-0F-AC:8`).
/// Rejects unsupported AKMs, null/all-zero PMKs, or malformed PMKID lengths.
::duetos::core::Result<void> EapolPreparePmkHandoff(EapolAkmSuite akm, const u8 pmk[kEapolPmkBytes], const u8* pmkid,
                                                    u32 pmkid_len, EapolPmkHandoff* out);

/// Compute the RFC 4493 AES-128-CMAC 16-byte block count for a message of
/// `data_len` bytes without u32 addition wrap-around for `data_len >= 0xFFFFFFF1u`.
inline constexpr u32 EapolCmacBlockCount(u32 data_len)
{
    return (data_len == 0u) ? 1u : (((data_len - 1u) / 16u) + 1u);
}

/// Compute RFC 4493 AES-128-CMAC over `data[0..data_len)` with a 16-byte key.
::duetos::core::Result<void> EapolAes128Cmac(const u8 key[16], const u8* data, u32 data_len, u8 out[16]);

/// Encode an IEEE 802.11 PMKID KDE (22 bytes: `0xDD, 0x14, 00-0F-AC, 0x04, PMKID[16]`).
::duetos::core::Result<void> EapolBuildPmkidKde(const u8 pmkid[kEapolPmkidBytes], u8* out_buf, u32 cap, u32* out_len);

/// Extract an IEEE 802.11 PMKID KDE from an EAPOL-Key KeyData buffer.
::duetos::core::Result<void> EapolExtractPmkidKde(const u8* key_data, u32 key_data_len, u8 out_pmkid[kEapolPmkidBytes]);

::duetos::core::Result<void> EapolKeyParse(const u8* eapol_frame, u32 eapol_frame_len, EapolKeyFrame* out);

/// Build an EAPOL-Key frame in `out_buf` from `frame`. Returns the
/// number of bytes written via `out_len`. The MIC field is left
/// zero — the caller patches it via `EapolMicPatch` or `EapolMicPatchForAkm`.
::duetos::core::Result<void> EapolKeyBuild(const EapolKeyFrame& f, u8* out_buf, u32 cap, u32* out_len);

/// Compute and patch the MIC into a pre-built EAPOL-Key frame.
/// `kdv` selects the algorithm: `kKdvHmacSha1` (HMAC-SHA1-128),
/// `kKdvAesCmac` (RFC 4493 AES-128-CMAC), or `kKdvAkmDefined` (SAE AES-128-CMAC).
::duetos::core::Result<void> EapolMicPatch(u8* eapol_frame, u32 eapol_frame_len, const u8* kck, u32 kck_len, u16 kdv);

/// Verify the MIC on a received EAPOL-Key frame in constant time.
::duetos::core::Result<void> EapolMicVerify(const u8* eapol_frame, u32 eapol_frame_len, const u8* kck, u32 kck_len,
                                            u16 kdv);

/// AKM-aware wrappers selecting the exact MIC algorithm for WPA2-PSK vs WPA3-SAE.
::duetos::core::Result<void> EapolMicPatchForAkm(u8* eapol_frame, u32 eapol_frame_len, const u8* kck, u32 kck_len,
                                                 EapolAkmSuite akm);
::duetos::core::Result<void> EapolMicVerifyForAkm(const u8* eapol_frame, u32 eapol_frame_len, const u8* kck,
                                                  u32 kck_len, EapolAkmSuite akm);

void EapolSelfTest();

} // namespace duetos::net::wireless
