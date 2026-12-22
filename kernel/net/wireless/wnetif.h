#pragma once

#include "net/wireless/ccmp.h"
#include "net/wireless/gcmp.h"
#include "net/wireless/wdev.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS - wireless data-plane netif glue.
 *
 * Bridges the kernel IP stack's 802.3 (Ethernet II) frame seam
 * (`NetStackBindInterface` / `NetStackInjectRx`) to a CCMP-128 or
 * GCMP-128 encrypted 802.11 data link.
 *
 *   TX: stack hands an 802.3 frame -> strip the 14-byte Ethernet
 *       header -> build a 24-byte 3-address 802.11 data header ->
 *       MSDU = LLC/SNAP + EtherType + L3 -> CCMP/GCMP-encrypt the MSDU
 *       under TK -> [802.11 hdr][protected body].
 *   RX: reverse - verify+decrypt, strip LLC/SNAP, rebuild the
 *       802.3 frame, push to the stack.
 *
 * The encap/decap helpers are direction- and cipher-parameterised so
 * the supplicant (STA, ToDS) and the software AP (FromDS) share one
 * implementation. CCMP derives its masked AAD and nonce inside
 * `net/wireless/ccmp.cpp`; GCMP uses the 24-byte synthetic header.
 *
 * Group-addressed frames (IEEE 802.11-2020 12.5.3.4): the AP sends them
 * once, under the GTK. `WNetifCtx` holds one slot per group Key ID (1..3),
 * each with its own replay floor, because during a rekey the AP sends under
 * the new key while frames under the old one are still queued. A STA never
 * encrypts with the GTK: its broadcasts go to the AP as unicast.
 *
 * Threading: the TX trampoline runs on the stack's send path;
 * `WNetifInjectDecrypted` and `WNetifInstallGroupKey` run on the driver
 * RX path (the group key arrives there, in an EAPOL-Key frame) and must not
 * run concurrently for one context. The PN counters in `WNetifCtx` are
 * single-writer per direction.
 *
 * GAP: 3-address data frames only (no QoS, no A4 / WDS) - the
 * shape the software loopback uses; a real chip carrying QoS
 * data would extend the header + AAD.
 */

namespace duetos::net::wireless
{

inline constexpr u32 kWNetifMaxFrame = 1600;
inline constexpr u32 kWNetifEthHdr = 14;
inline constexpr u32 kWNetif80211Hdr = 24;
inline constexpr u32 kWNetifSnapBytes = 8; // AA AA 03 00 00 00 + EtherType(2)

/// Data-plane cipher for one wnetif binding: always the pairwise cipher of
/// the installed key (see WNetifCipherFromSuite). Zero-initialised WNetifCtx
/// means Ccmp128; WNetifBind always assigns it explicitly.
enum class WNetifCipher : u8
{
    Ccmp128 = 0, // 00-0F-AC:4 - WPA2 / WPA3-Personal default
    Gcmp128 = 1, // 00-0F-AC:8
};

/// Map a packed (OUI << 8 | type) suite (WirelessKeyInstallRequest::cipher)
/// to a WNetifCipher. Unsupported for TKIP / WEP / CCMP-256 / GCMP-256.
::duetos::core::Result<WNetifCipher> WNetifCipherFromSuite(u32 packed_suite);

/// One group key (GTK) and its receive state. Wiped by WNetifBind.
struct WNetifGroupKey
{
    bool valid;
    WNetifCipher cipher;
    u8 key[16];
    u64 pn_seen; // last accepted PN under this key (replay floor)
};

inline constexpr u32 kWNetifGroupKeySlots = 3; // Key ID 1..3; Key ID 0 is the pairwise key

struct WNetifCtx
{
    bool in_use;
    u32 iface_index;
    WirelessDevice* wdev;
    u8 tk[16];
    WNetifCipher cipher;
    u8 sta_mac[6];
    u8 ap_mac[6];
    u64 tx_pn;      // STA -> AP, monotonic
    u64 rx_pn_seen; // last accepted AP -> STA PN (replay floor)
    u64 tx_frames;
    u64 rx_frames;
    u64 rx_replays;
    u64 rx_auth_fail;                                // no usable key, wrong address or a failed MIC
    WNetifGroupKey group_keys[kWNetifGroupKeySlots]; // [Key ID - 1]
};

/// Encapsulate an 802.3 frame into an encrypted 802.11 frame.
/// `from_ds` selects the address mapping (false = STA->AP / ToDS;
/// true = AP->STA / FromDS). `pn` is the transmitter's next
/// packet number. A frame from the AP to a group address needs the GTK:
/// InvalidArgument here, use WNetifEncapGroup.
::duetos::core::Result<void> WNetifEncap(const u8 tk[16], WNetifCipher cipher, const u8 sta_mac[6], const u8 ap_mac[6],
                                         bool from_ds, u64 pn, const u8* eth, u32 eth_len, u8* out, u32 out_cap,
                                         u32* out_len);

/// AP side: encapsulate a group-addressed 802.3 frame under the GTK
/// `key_id` (1..3). A1 is the frame's own destination address.
::duetos::core::Result<void> WNetifEncapGroup(const u8 gtk[16], u8 key_id, WNetifCipher cipher, const u8 ap_mac[6],
                                              u64 pn, const u8* eth, u32 eth_len, u8* out, u32 out_cap, u32* out_len);

/// Decapsulate an encrypted, individually addressed 802.11 frame back to
/// 802.3. Verifies the MIC / tag and recovers the PN into `*out_pn`.
::duetos::core::Result<void> WNetifDecap(const u8 tk[16], WNetifCipher cipher, const u8 sta_mac[6], const u8 ap_mac[6],
                                         bool from_ds, const u8* in, u32 in_len, u64* out_pn, u8* eth_out, u32 eth_cap,
                                         u32* eth_len);

/// Bind a wireless device into the IP stack at `iface_index`.
/// Registers a TX trampoline that routes the stack's 802.3
/// frames through `wdev->ops.SendDataFrame`. Returns the context
/// (owned by an internal fixed table) or null on exhaustion.
WNetifCtx* WNetifBind(WirelessDevice* wdev, u32 iface_index, const u8 sta_mac[6], const u8 ap_mac[6], const u8 tk[16],
                      WNetifCipher cipher);

/// Install (or replace, on a rekey) the group key `key_id` (1..3) that
/// WNetifInjectDecrypted uses for group-addressed frames. `rsc` is the Key RSC
/// from the EAPOL-Key frame (PN0 first): frames up to it are replays. A key
/// that is already installed keeps the higher of its floor and `rsc`, so a
/// repeated handshake message cannot reopen the replay window; under a new
/// Key ID it moves there and the old ID stops working.
/// InvalidArgument for a null pointer or a Key ID outside 1..3.
::duetos::core::Result<void> WNetifInstallGroupKey(WNetifCtx* ctx, u8 key_id, const u8 gtk[16], WNetifCipher cipher,
                                                   const u8 rsc[8]);

/// Look up the context bound at `iface_index`, or null.
WNetifCtx* WNetifByIface(u32 iface_index);

/// Driver RX entry: decrypt an inbound 802.11 frame and inject
/// the recovered 802.3 frame into the stack. Individually addressed
/// frames use the TK (Key ID 0), group-addressed ones the GTK their
/// Key ID names; never the other way round. Drops + counts on
/// tag-verify failure or PN replay. Our own broadcasts, which the AP
/// relays to everyone, are accepted (Ok) but not injected.
::duetos::core::Result<void> WNetifInjectDecrypted(WNetifCtx* ctx, const u8* frame, u32 len);

/// Boot self-test: CCMP-128 and GCMP-128 encap/decap round trip + frame lengths.
void WNetifCipherSelfTest();

} // namespace duetos::net::wireless
