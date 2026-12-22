#pragma once

#include "net/wireless/ieee80211.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — IEEE 802.11 beacon / probe-response frame parser.
 *
 * Walks an on-air management frame (after the FCS has been
 * stripped), validates the MAC header, and parses the body's
 * Information Element stream. Captures everything an SSID picker
 * UI needs:
 *
 *   - SSID (id=0): up to 32 octets of any value, kept as sent, plus a
 *     printable form for logs and menus.
 *   - DS Parameter Set (id=3): channel number on 2.4 GHz.
 *   - HT Operation (id=61): primary channel for 5 GHz.
 *   - Supported Rates + Extended Supported Rates: max basic rate.
 *   - RSN (id=48): WPA2/WPA3 cipher + AKM lists.
 *   - Vendor Specific (id=221, OUI 00:50:F2 type 1): WPA-1 IE.
 *   - Capability Info: ESS / Privacy / Short Preamble / Short Slot.
 *
 * Threading: pure function. No allocation, no global state.
 * `BeaconParsed` views point back into the original frame bytes;
 * the caller must keep the frame alive for the lifetime of the
 * parsed struct.
 */

namespace duetos::net::wireless
{

enum class WirelessSecurity : u8
{
    Open = 0,
    Wep = 1,
    Wpa = 2,     // WPA-1 (TKIP-PSK)
    Wpa2 = 3,    // WPA2 (CCMP-PSK)
    Wpa3 = 4,    // WPA3-SAE
    Wpa2Ent = 5, // WPA2-Enterprise (802.1X)
    Wpa3Ent = 6, // WPA3-Enterprise
};

inline constexpr u32 kBeaconMaxCipherSuites = 4;
inline constexpr u32 kBeaconMaxAkmSuites = 4;
inline constexpr u32 kBeaconMaxRates = 16;

struct BeaconParsed
{
    bool valid;

    // Derived from the MAC header.
    u8 bssid[6];
    u8 source[6];
    u16 frame_control;
    MgmtSubtype subtype;

    // Fixed body prefix.
    u64 timestamp;
    u16 beacon_interval; // in TUs (1024 µs)
    u16 capability_info; // raw cap bits

    // SSID. The network's identity is `ssid_length` arbitrary octets
    // (IEEE 802.11-2020 9.4.2.2), NUL included: compare and hash `ssid` with
    // the length, and show people `ssid_display`, never `ssid`.
    char ssid[kSsidMaxBytes + 1];
    u8 ssid_length;
    char ssid_display[kSsidMaxBytes + 1]; // SsidToDisplay(ssid)
    bool hidden_ssid;                     // SSID IE was present but empty, or nothing but NULs

    // Channel: from DS Parameter Set on 2.4 GHz, or HT Operation
    // on 5 GHz. 0 if neither IE was present.
    u8 channel;

    // Rates.
    u8 supported_rates[kBeaconMaxRates];
    u8 supported_rates_count;
    u8 max_basic_rate_500kbps; // top "Basic Rate" bit, in 500 kbps units.

    // RSN (WPA2/WPA3) information.
    bool rsn_present;
    u16 rsn_version;
    u32 rsn_group_cipher; // packed (oui[0]<<24)|(oui[1]<<16)|(oui[2]<<8)|type
    u32 rsn_pairwise_ciphers[kBeaconMaxCipherSuites];
    u8 rsn_pairwise_count;
    u32 rsn_akm_suites[kBeaconMaxAkmSuites];
    u8 rsn_akm_count;
    // Bit n: AKM 00-0F-AC:n (n < 32) is in the element, wherever it stands.
    // The list above keeps only the first kBeaconMaxAkmSuites; ask
    // BeaconOffersAkm, so that a long list cannot hide SAE.
    u32 rsn_akm_types;
    u16 rsn_capabilities;
    // The RSN element exactly as advertised (ID + length + body), recorded
    // together with the fields above. The 4-way handshake requires message 3
    // to repeat it byte for byte, which is what detects a forged-beacon
    // downgrade. `rsn_ie_raw_overflow` is set (and the copy left empty) when
    // the element exceeds kRsnIeCaptureMaxBytes; MLME refuses such a BSS.
    u8 rsn_ie_raw[kRsnIeCaptureMaxBytes];
    u8 rsn_ie_raw_len;
    bool rsn_ie_raw_overflow;
    // RSN Extension element (ID 244), same rules as the RSN element copy.
    bool rsnxe_present;
    u8 rsnxe_raw[kRsnxeCaptureMaxBytes];
    u8 rsnxe_raw_len;
    bool rsnxe_raw_overflow;

    // WPA-1 (vendor IE 00:50:F2 type 1).
    bool wpa1_present;

    // Derived security taxonomy.
    WirelessSecurity security;

    // Receive metadata, filled by WirelessDeliverBeacon (BeaconParse sees the
    // frame bytes only and leaves both 0).
    i32 rssi_dbm;
    u64 last_seen_tick;

    // Bookkeeping.
    u32 ie_count;
    u32 unknown_ies;
    u32 walked_bytes;
    // Number of RSN IEs we started to parse but had to abandon
    // mid-walk because of a truncated length. When non-zero, the
    // beacon's RSN view is intentionally absent — callers should
    // treat the network as having WPA1/Privacy-only fallback
    // rather than incomplete WPA2.
    u8 rsn_truncated_ies;
};

/// Printable, NUL-terminated form of an SSID: every octet outside printable
/// ASCII becomes '?', so that a network name cannot put control sequences into
/// a log or a menu. Different SSIDs can have the same display form.
inline void SsidToDisplay(const char* ssid, u32 len, char (&out)[kSsidMaxBytes + 1])
{
    u32 i = 0;
    for (; i < len && i < kSsidMaxBytes; ++i)
    {
        const u8 c = static_cast<u8>(ssid[i]);
        out[i] = (c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '?';
    }
    out[i] = '\0';
}

/// Copy one element (`id`, `len`, `payload`) into `dst` as ID + length + body.
/// Returns false and sets `*dst_len = 0` when it does not fit in `cap`.
/// Shared by BeaconParse and the host-test parser stubs.
inline bool BeaconCaptureRawElement(u8 id, const u8* payload, u8 len, u8* dst, u32 cap, u8* dst_len)
{
    *dst_len = 0;
    if (2u + static_cast<u32>(len) > cap || (payload == nullptr && len != 0u))
        return false;
    dst[0] = id;
    dst[1] = len;
    for (u32 i = 0; i < len; ++i)
        dst[2u + i] = payload[i];
    *dst_len = static_cast<u8>(2u + static_cast<u32>(len));
    return true;
}

/// True if the parsed RSN element lists AKM suite 00-0F-AC:`type`.
inline bool BeaconOffersAkm(const BeaconParsed& b, u8 type)
{
    if (!b.rsn_present)
        return false;
    if (type < 32u && (b.rsn_akm_types & (1u << type)) != 0u)
        return true;
    const u32 want = (static_cast<u32>(kRsnOui[0]) << 24) | (static_cast<u32>(kRsnOui[1]) << 16) |
                     (static_cast<u32>(kRsnOui[2]) << 8) | static_cast<u32>(type);
    for (u32 i = 0; i < b.rsn_akm_count && i < kBeaconMaxAkmSuites; ++i)
        if (b.rsn_akm_suites[i] == want)
            return true;
    return false;
}

/// True if the RSN element belongs to a WPA3-Personal network, whether or not
/// this station can do the AKM it lists. MlmeSelectRsnAkm decides what we can.
inline bool BeaconOffersWpa3Personal(const BeaconParsed& b)
{
    return BeaconOffersAkm(b, kAkmSae) || BeaconOffersAkm(b, kAkmFtSae) || BeaconOffersAkm(b, kAkmSaeExtKey) ||
           BeaconOffersAkm(b, kAkmFtSaeExtKey);
}

::duetos::core::Result<void> BeaconParse(const u8* frame, u32 frame_size, BeaconParsed* parsed);

void BeaconLog(const BeaconParsed& parsed);

void BeaconSelfTest();

const char* WirelessSecurityName(WirelessSecurity s);

} // namespace duetos::net::wireless
