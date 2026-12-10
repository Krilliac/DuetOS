#pragma once

#include "net/wireless/eapol.h"
#include "net/wireless/fourway.h"
#include "net/wireless/wdev.h"
#include "net/wireless/wpa3_sae.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — live "mock ISP" Wi-Fi backend + optional WPA3-SAE AP peer mode.
 *
 * Promotes the fake-AP + GCMP data-plane loopback (used by the
 * boot self-test) into a real `WifiBackendOps` registered on the
 * live path, so an interactive `wifi scan` / `wifi connect <ssid>
 * <psk>` actually works on a normal boot — the SSID shows up, the
 * router's WPA2 password is required to join (a wrong password is
 * rejected), and a successful join runs DHCP over the encrypted
 * link so the station is genuinely online.
 *
 * Alongside the existing WPA2-PSK mock ISP backend, this module also
 * provides `MockSaeAp`: a live in-memory WPA3-SAE (IEEE 802.11-2020
 * Dragonfly Group 19 H&P / H2E + AES-128-CMAC 4-way handshake with
 * PMKID KDE) AP peer that attaches directly to any `WirelessDevice`
 * ops vtable for full STA <-> AP protocol execution.
 *
 * Call `MockIspInit()` once at boot, AFTER NetStackInit (it needs
 * WifiInit + the IP stack). It registers the loopback wdev and
 * the Wi-Fi backend; it does not associate until the user asks.
 */

namespace duetos::net::wireless
{

enum class MockSaeApState : u8
{
    Idle = 0,
    AntiClogSent = 1,
    Confirmed = 2,
    SaeAccepted = 3,
    Associated = 4,
    SentM1 = 5,
    SentM3 = 6,
    Established = 7,
    Failed = 8,
};

struct MockSaeAp
{
    // Configured AP identity and policy.
    char ssid[kSsidMaxBytes + 1];
    u8 ssid_len;
    char passphrase[64];
    u32 passphrase_len;
    u8 mac[6];
    u8 channel;
    SaePweMethod method;

    // Optional anti-clogging token challenge (Status=76).
    bool require_anti_clogging;
    u8 anti_clogging_token[32];
    u32 anti_clogging_token_len;

    // Test fault-injection switches (all false by default).
    bool tamper_confirm_mac;
    bool tamper_m1_pmkid;
    bool reject_assoc;
    // WPA3 transition mode: the beacon (and M3) RSN element lists AKMs PSK
    // and SAE with MFPC set and MFPR clear, instead of SAE-only MFPR|MFPC.
    bool transition_mode;
    // Put an RSN element in M3 that differs from the beacon's (the other
    // variant of the two above): the STA must abort the 4-way handshake.
    bool tamper_m3_rsn_ie;

    // Live per-station handshake state.
    SaeContext sae;
    u8 sta_mac[6];
    u8 pmk[kEapolPmkBytes];
    u8 pmkid[kEapolPmkidBytes];
    u8 anonce[32];
    u8 ptk[kPtkBytes];
    bool ptk_valid;
    u8 gtk[16];
    u8 gtk_index;
    u8 replay_counter[8];
    MockSaeApState state;

    // Captured last AP SAE Confirm frame (for replay testing).
    u8 last_ap_confirm[80];
    u32 last_ap_confirm_len;

    // Captured STA-side installed keys reported through ops.InstallKey.
    u8 sta_tk[32];
    u32 sta_tk_len;
    u8 sta_gtk[32];
    u32 sta_gtk_len;
    u8 sta_gtk_index;

    // Diagnostic counters.
    u32 beacons_tx;
    u32 commits_rx;
    u32 anti_clog_tx;
    u32 confirms_rx;
    u32 assoc_req_rx;
    u32 m1_tx;
    u32 m2_rx_ok;
    u32 m2_mic_fail;
    u32 m3_tx;
    u32 m4_rx_ok;
    u32 m4_mic_fail;
    u32 keys_installed;
    u32 disconnect_calls;
    u16 last_disconnect_reason;
};

/// Initialize a live in-memory WPA3-SAE mock AP peer.
::duetos::core::Result<void> MockSaeApInit(MockSaeAp* ap, const char* ssid, const char* passphrase, const u8 ap_mac[6],
                                           u8 channel, SaePweMethod method = SaePweMethod::HashToElement);

/// Reset per-handshake state & counters while retaining AP SSID/passphrase/config.
void MockSaeApReset(MockSaeAp* ap);

/// Scrub all secret state (passphrase, SAE context, PMK, PTK, GTK) from `ap`.
void MockSaeApWipe(MockSaeAp* ap);

/// Build a wire-format 802.11 Beacon advertising this AP's SSID, channel, and
/// WPA3-SAE RSN IE (CCMP-128, AKM 00-0F-AC:8, MFPR|MFPC; with
/// `transition_mode`, AKMs 00-0F-AC:2 + 00-0F-AC:8 and MFPC only). Returns
/// bytes written.
u32 MockSaeApBuildBeacon(MockSaeAp* ap, u8* out, u32 cap);

/// Attach `ap` as the backing driver on `wdev->ops` (`Scan`, `SendMgmtFrame`,
/// `SendEapolFrame`, `InstallKey`, `Disconnect`, `Up`, `Down`).
void MockSaeApAttachOps(MockSaeAp* ap, WirelessDevice* wdev);

/// Process an outgoing STA management frame (SAE Commit/Confirm, AssocReq) and
/// synchronously deliver the AP's response back into `wdev`.
::duetos::core::Result<void> MockSaeApHandleStaMgmt(MockSaeAp* ap, WirelessDevice* wdev, const u8* frame,
                                                    u32 frame_len);

/// Process an outgoing STA EAPOL frame (M2 or M4) under AES-128-CMAC / KDF-SHA256
/// and synchronously deliver M3 (or finalize Established) on `wdev`.
::duetos::core::Result<void> MockSaeApHandleStaEapol(MockSaeAp* ap, WirelessDevice* wdev, const u8* frame,
                                                     u32 frame_len);

const u8* MockSaeApInstalledTk(const MockSaeAp* ap);
const u8* MockSaeApInstalledGtk(const MockSaeAp* ap);

void MockIspInit();

/// Self-test the live backend through the public Wi-Fi API:
/// scan lists the SSID, the correct PSK joins + leases an IP, a
/// wrong PSK is rejected, disconnect tears down. Runs as a boot
/// self-test after MockIspInit (no-op if the backend is offline).
void MockIspSelfTest();

/// Self-test the live in-memory WPA3-SAE AP peer end-to-end through MLME
/// (SAE H2E Commit/Confirm -> Assoc -> AES-128-CMAC 4-way -> PTK/GTK -> Disconnect).
void MockIspWpa3SelfTest();

} // namespace duetos::net::wireless
