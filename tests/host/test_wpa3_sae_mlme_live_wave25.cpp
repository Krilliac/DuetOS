// test_wpa3_sae_mlme_live_wave25.cpp — Wave 25 Track 06 host unit tests:
//   - kernel/net/wireless/eapol.{h,cpp}:
//       * EapolCmacBlockCount u32 boundary wrap-freedom (0, 1, 16, 17, 0xFFFFFFF0..0xFFFFFFFF)
//       * RFC 4493 AES-128-CMAC vectors (0, 16, 40, 64 bytes) + EapolSelfTest()
//   - kernel/net/wireless/mlme.{h,cpp} + wdev.{h,cpp} + fourway.{h,cpp} + wpa3_sae.{h,cpp} + mock_isp.{h,cpp}:
//       * MlmeBuildSaeRsnIe (with & without PMKID, AKM 00-0F-AC:8, MFPR|MFPC)
//       * MlmeBuildAuthSaeCommitFrame / MlmeBuildAuthSaeConfirmFrame / MlmeParseAuthSaeFrame
//       * Live STA <-> MockSaeAp WPA3-SAE (Hunting-and-Pecking + H2E + Status=76 Anti-Clogging)
//         -> AssocReq/AssocResp -> AES-128-CMAC 4-way handshake (M1 PMKID KDE..M4)
//         -> PTK/GTK install -> Connected -> MlmeDisconnect key wipe
//       * Negative tests: wrong passphrase (Failed + keys wiped), tampered Confirm MAC,
//         replayed Confirm, tampered M1 PMKID KDE, Open/WPA2 downgrade refusal under require_wpa3=true
//       * Backward compatibility with WPA2-PSK (FakeAp + HMAC-SHA1 4-way handshake)

#include "host_test_helper.h"

#include "crypto/wipe.h"
#include "debug/probes.h"
#include "net/wireless/beacon.h"
#include "net/wireless/eapol.h"
#include "net/wireless/fourway.h"
#include "net/wireless/mlme.h"
#include "net/wireless/mock_isp.h"
#include "net/wireless/test/fake_ap.h"
#include "net/wireless/wdev.h"
#include "net/wireless/wpa3_sae.h"
#include "sched/sched.h"
#include "util/random.h"

#include <cstdint>
#include <cstring>

namespace
{

duetos::u64 g_rng_state = 0x517CC1B727220A95ULL;

duetos::u64 SplitMix64Next()
{
    g_rng_state += 0x9E3779B97F4A7C15ULL;
    duetos::u64 z = g_rng_state;
    z = (z ^ (z >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27u)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31u);
}

duetos::u16 ReadLe16(const duetos::u8* buf, duetos::u32 off)
{
    return static_cast<duetos::u16>(static_cast<duetos::u16>(buf[off]) |
                                    (static_cast<duetos::u16>(buf[off + 1u]) << 8u));
}

void WriteLe16(duetos::u8* buf, duetos::u32 off, duetos::u16 v)
{
    buf[off] = static_cast<duetos::u8>(v & 0xFFu);
    buf[off + 1u] = static_cast<duetos::u8>((v >> 8u) & 0xFFu);
}

} // namespace

// ---------------------------------------------------------------------------
// Hosted stubs for kernel CSPRNG, scheduler yield, and pure-C++ BeaconParse
// (avoids pulling the Rust wifi80211 staticlib into the portable MSVC/Clang lane).
// ---------------------------------------------------------------------------
namespace duetos::core
{

u64 RandomU64()
{
    return SplitMix64Next();
}

void RandomFillBytes(void* buf, u64 len)
{
    if (buf == nullptr || len == 0u)
        return;
    auto* p = static_cast<u8*>(buf);
    u64 i = 0;
    while (i < len)
    {
        const u64 r = SplitMix64Next();
        for (u32 b = 0; b < 8u && i < len; ++b, ++i)
            p[i] = static_cast<u8>((r >> (b * 8u)) & 0xFFu);
    }
}

} // namespace duetos::core

namespace duetos::sched
{
void SchedYield() {}
} // namespace duetos::sched

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::net::wireless
{

::duetos::core::Result<void> BeaconParse(const u8* frame, u32 frame_size, BeaconParsed* parsed)
{
    if (frame == nullptr || parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    *parsed = {};
    if (frame_size < kFrameMacHeaderBytes + kBeaconFixedBodyBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u16 fc = ReadLe16(frame, 0u);
    if (FcType(fc) != FrameType::Management)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    const MgmtSubtype st = static_cast<MgmtSubtype>(FcSubtype(fc));
    if (st != MgmtSubtype::Beacon && st != MgmtSubtype::ProbeResponse)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};

    parsed->frame_control = fc;
    parsed->subtype = st;
    for (u32 i = 0; i < 6u; ++i)
    {
        parsed->source[i] = frame[10u + i];
        parsed->bssid[i] = frame[16u + i];
    }
    parsed->beacon_interval = ReadLe16(frame, kFrameMacHeaderBytes + 8u);
    parsed->capability_info = ReadLe16(frame, kFrameMacHeaderBytes + 10u);

    u32 off = kFrameMacHeaderBytes + kBeaconFixedBodyBytes;
    while (off + 2u <= frame_size)
    {
        const u8 id = frame[off];
        const u8 len = frame[off + 1u];
        if (off + 2u + static_cast<u32>(len) > frame_size)
            break;
        const u8* p = frame + off + 2u;
        ++parsed->ie_count;
        if (id == kIeSsid)
        {
            const u8 n = (len <= kSsidMaxBytes) ? len : static_cast<u8>(kSsidMaxBytes);
            for (u8 i = 0; i < n; ++i)
                parsed->ssid[i] = static_cast<char>(p[i]);
            parsed->ssid[n] = '\0';
            parsed->ssid_length = n;
            parsed->hidden_ssid = (len == 0u);
        }
        else if (id == kIeDsParamSet && len >= 1u)
        {
            parsed->channel = p[0];
        }
        else if (id == kIeRsn && len >= 20u)
        {
            u32 ro = 0;
            const u16 ver = ReadLe16(p, ro);
            ro += 2u;
            const u32 grp = (static_cast<u32>(p[ro]) << 24u) | (static_cast<u32>(p[ro + 1u]) << 16u) |
                            (static_cast<u32>(p[ro + 2u]) << 8u) | static_cast<u32>(p[ro + 3u]);
            ro += 4u;
            const u16 pair_cnt = ReadLe16(p, ro);
            ro += 2u;
            if (ro + static_cast<u32>(pair_cnt) * 4u + 2u <= static_cast<u32>(len))
            {
                u8 p_rec = 0;
                for (u16 k = 0; k < pair_cnt; ++k)
                {
                    if (p_rec < kBeaconMaxCipherSuites)
                    {
                        parsed->rsn_pairwise_ciphers[p_rec++] =
                            (static_cast<u32>(p[ro]) << 24u) | (static_cast<u32>(p[ro + 1u]) << 16u) |
                            (static_cast<u32>(p[ro + 2u]) << 8u) | static_cast<u32>(p[ro + 3u]);
                    }
                    ro += 4u;
                }
                const u16 akm_cnt = ReadLe16(p, ro);
                ro += 2u;
                if (ro + static_cast<u32>(akm_cnt) * 4u <= static_cast<u32>(len))
                {
                    u8 a_rec = 0;
                    for (u16 k = 0; k < akm_cnt; ++k)
                    {
                        if (a_rec < kBeaconMaxAkmSuites)
                        {
                            parsed->rsn_akm_suites[a_rec++] =
                                (static_cast<u32>(p[ro]) << 24u) | (static_cast<u32>(p[ro + 1u]) << 16u) |
                                (static_cast<u32>(p[ro + 2u]) << 8u) | static_cast<u32>(p[ro + 3u]);
                        }
                        ro += 4u;
                    }
                    parsed->rsn_present = true;
                    parsed->rsn_version = ver;
                    parsed->rsn_group_cipher = grp;
                    parsed->rsn_pairwise_count = p_rec;
                    parsed->rsn_akm_count = a_rec;
                    if (ro + 2u <= static_cast<u32>(len))
                        parsed->rsn_capabilities = ReadLe16(p, ro);
                }
            }
        }
        off += 2u + static_cast<u32>(len);
    }

    if (!parsed->rsn_present)
    {
        parsed->security = (parsed->capability_info & kCapPrivacy) ? WirelessSecurity::Wep : WirelessSecurity::Open;
    }
    else
    {
        bool has_sae = false;
        for (u8 i = 0; i < parsed->rsn_akm_count; ++i)
        {
            const u8 t = static_cast<u8>(parsed->rsn_akm_suites[i] & 0xFFu);
            if (t == kAkmSae || t == kAkmFtSae || t == kAkmOwe)
                has_sae = true;
        }
        parsed->security = has_sae ? WirelessSecurity::Wpa3 : WirelessSecurity::Wpa2;
    }

    parsed->walked_bytes = off;
    parsed->valid = true;
    return ::duetos::core::Result<void>{};
}

} // namespace duetos::net::wireless

namespace
{

using namespace duetos;
using namespace duetos::net::wireless;

// Compile-time verification of EapolCmacBlockCount constexpr + u32 wrap-freedom.
static_assert(EapolCmacBlockCount(0u) == 1u);
static_assert(EapolCmacBlockCount(1u) == 1u);
static_assert(EapolCmacBlockCount(16u) == 1u);
static_assert(EapolCmacBlockCount(17u) == 2u);
static_assert(EapolCmacBlockCount(0xFFFFFFF0u) == 0x0FFFFFFFu);
static_assert(EapolCmacBlockCount(0xFFFFFFF1u) == 0x10000000u);
static_assert(EapolCmacBlockCount(0xFFFFFFFFu) == 0x10000000u);

// ===========================================================================
// 1. EapolCmacBlockCount boundary wrap-freedom + RFC 4493 AES-128-CMAC KATs
// ===========================================================================
void TestEapolCmacBlockCountAndRfc4493()
{
    EXPECT_EQ(EapolCmacBlockCount(0u), 1u);
    EXPECT_EQ(EapolCmacBlockCount(1u), 1u);
    EXPECT_EQ(EapolCmacBlockCount(15u), 1u);
    EXPECT_EQ(EapolCmacBlockCount(16u), 1u);
    EXPECT_EQ(EapolCmacBlockCount(17u), 2u);
    EXPECT_EQ(EapolCmacBlockCount(32u), 2u);
    EXPECT_EQ(EapolCmacBlockCount(33u), 3u);
    EXPECT_EQ(EapolCmacBlockCount(0xFFFFFFF0u), 0x0FFFFFFFu);
    EXPECT_EQ(EapolCmacBlockCount(0xFFFFFFF1u), 0x10000000u);
    EXPECT_EQ(EapolCmacBlockCount(0xFFFFFFFEu), 0x10000000u);
    EXPECT_EQ(EapolCmacBlockCount(0xFFFFFFFFu), 0x10000000u);

    // RFC 4493 §4 test vectors (0, 16, 40, 64 bytes).
    const u8 key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    const u8 msg64[64] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73,
                          0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7,
                          0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4,
                          0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45,
                          0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
    const u8 want0[16] = {0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                          0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46};
    const u8 want16[16] = {0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                           0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c};
    const u8 want40[16] = {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                           0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27};
    const u8 want64[16] = {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
                           0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe};

    u8 tag[16] = {};
    EXPECT_TRUE(EapolAes128Cmac(key, nullptr, 0u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want0, 16u), 0);
    EXPECT_TRUE(EapolAes128Cmac(key, msg64, 16u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want16, 16u), 0);
    EXPECT_TRUE(EapolAes128Cmac(key, msg64, 40u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want40, 16u), 0);
    EXPECT_TRUE(EapolAes128Cmac(key, msg64, 64u, tag).has_value());
    EXPECT_EQ(std::memcmp(tag, want64, 16u), 0);

    EapolSelfTest();
}

// ===========================================================================
// 2. MLME SAE RSN IE + Auth Commit/Confirm Builders & Parser
// ===========================================================================
void TestMlmeSaeFramesAndRsnIe()
{
    u8 rsn[64] = {};
    EXPECT_EQ(MlmeBuildSaeRsnIe(nullptr, rsn, 21u), 0u);
    const u32 rsn_no_pmkid = MlmeBuildSaeRsnIe(nullptr, rsn, static_cast<u32>(sizeof(rsn)));
    EXPECT_EQ(rsn_no_pmkid, 22u);
    EXPECT_EQ(static_cast<u32>(rsn[0]), static_cast<u32>(kIeRsn));
    EXPECT_EQ(static_cast<u32>(rsn[1]), 20u);
    EXPECT_EQ(static_cast<u32>(rsn[7]), static_cast<u32>(kCipherCcmp128));
    EXPECT_EQ(static_cast<u32>(rsn[13]), static_cast<u32>(kCipherCcmp128));
    EXPECT_EQ(static_cast<u32>(rsn[19]), static_cast<u32>(kAkmSae));
    EXPECT_EQ(ReadLe16(rsn, 20u), static_cast<u16>(kRsnCapMfpr | kRsnCapMfpc));

    const u8 pmkid[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                          0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    EXPECT_EQ(MlmeBuildSaeRsnIe(pmkid, rsn, 39u), 0u);
    const u32 rsn_with_pmkid = MlmeBuildSaeRsnIe(pmkid, rsn, static_cast<u32>(sizeof(rsn)));
    EXPECT_EQ(rsn_with_pmkid, 40u);
    EXPECT_EQ(static_cast<u32>(rsn[1]), 38u);
    EXPECT_EQ(ReadLe16(rsn, 22u), 1u);
    EXPECT_EQ(std::memcmp(rsn + 24u, pmkid, 16u), 0);

    // Round-trip 802.11 Auth SAE Commit (H2E) and Confirm frames.
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE};
    const u8 ssid[] = "FrameCheck";
    const u8 pass[] = "wpa3-frame-passphrase";

    SaeConfig scfg{};
    std::memcpy(scfg.own_mac, sta_mac, 6u);
    std::memcpy(scfg.peer_mac, ap_mac, 6u);
    scfg.ssid = ssid;
    scfg.ssid_len = 10u;
    scfg.password = pass;
    scfg.password_len = 21u;
    scfg.method = SaePweMethod::HashToElement;

    SaeConfig acfg = scfg;
    std::memcpy(acfg.own_mac, ap_mac, 6u);
    std::memcpy(acfg.peer_mac, sta_mac, 6u);

    SaeContext sta{};
    SaeContext ap{};
    EXPECT_TRUE(SaeInit(sta, scfg).has_value());
    EXPECT_TRUE(SaeInit(ap, acfg).has_value());

    u8 sta_commit[kMlmeSaeAuthFrameMaxBytes] = {};
    auto sc = MlmeBuildAuthSaeCommitFrame(sta, sta_mac, ap_mac, sta_commit, static_cast<u32>(sizeof(sta_commit)));
    EXPECT_TRUE(sc.has_value());
    EXPECT_EQ(sc.value(), kFrameMacHeaderBytes + kSaeCommitMinBytes);

    MlmeParsedSaeAuth parsed{};
    EXPECT_TRUE(MlmeParseAuthSaeFrame(sta_commit, sc.value(), &parsed).has_value());
    EXPECT_EQ(parsed.kind, MlmeSaeAuthKind::Commit);
    EXPECT_EQ(parsed.status_code, kSaeStatusH2e);
    EXPECT_EQ(parsed.commit.group_id, kSaeGroupP256);
    EXPECT_EQ(std::memcmp(parsed.sa, sta_mac, 6u), 0);
    EXPECT_EQ(std::memcmp(parsed.da, ap_mac, 6u), 0);

    u8 ap_commit[kMlmeSaeAuthFrameMaxBytes] = {};
    auto ac = MlmeBuildAuthSaeCommitFrame(ap, ap_mac, sta_mac, ap_commit, static_cast<u32>(sizeof(ap_commit)));
    EXPECT_TRUE(ac.has_value());
    MlmeParsedSaeAuth ap_parsed{};
    EXPECT_TRUE(MlmeParseAuthSaeFrame(ap_commit, ac.value(), &ap_parsed).has_value());

    SaeCommitAction act = SaeCommitAction::None;
    EXPECT_TRUE(SaeProcessCommit(sta, ap_parsed.auth_body, ap_parsed.auth_body_len, &act).has_value());
    EXPECT_EQ(act, SaeCommitAction::SendConfirm);

    u8 sta_confirm[80] = {};
    auto cf = MlmeBuildAuthSaeConfirmFrame(sta, sta_mac, ap_mac, sta_confirm, static_cast<u32>(sizeof(sta_confirm)));
    EXPECT_TRUE(cf.has_value());
    EXPECT_EQ(cf.value(), kFrameMacHeaderBytes + kSaeConfirmFrameBytes);

    MlmeParsedSaeAuth parsed_cf{};
    EXPECT_TRUE(MlmeParseAuthSaeFrame(sta_confirm, cf.value(), &parsed_cf).has_value());
    EXPECT_EQ(parsed_cf.kind, MlmeSaeAuthKind::Confirm);
    EXPECT_EQ(parsed_cf.status_code, kSaeStatusSuccess);
    EXPECT_EQ(parsed_cf.confirm.send_confirm, 1u);

    // Malformed Auth frame parse rejections.
    EXPECT_FALSE(MlmeParseAuthSaeFrame(sta_commit, 20u, &parsed).has_value());
    u8 bad_algo[kFrameMacHeaderBytes + kSaeConfirmFrameBytes] = {};
    std::memcpy(bad_algo, sta_confirm, cf.value());
    WriteLe16(bad_algo, kFrameMacHeaderBytes, 0u); // Open instead of SAE
    EXPECT_FALSE(MlmeParseAuthSaeFrame(bad_algo, cf.value(), &parsed).has_value());

    SaeWipe(sta);
    SaeWipe(ap);
    MlmeSelfTest();
    FourWaySelfTest();
}

// ===========================================================================
// 3. Live End-to-End WPA3-SAE (H&P + H2E + Anti-Clogging) via MockSaeAp
// ===========================================================================
void RunLiveWpa3Flow(SaePweMethod method, bool with_anti_clogging)
{
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, static_cast<u8>(with_anti_clogging ? 0x42u : 0x41u)};
    const u8 sta_mac[6] = {0x02, 0x11, 0x22,
                           0x33, 0x44, static_cast<u8>(method == SaePweMethod::HashToElement ? 0x22u : 0x11u)};
    const char ssid[] = "DuetOS-WPA3-Net";
    const char pass[] = "dragonfly-p256-live-secret";

    MockSaeAp ap{};
    EXPECT_TRUE(MockSaeApInit(&ap, ssid, pass, ap_mac, 36u, method).has_value());
    ap.require_anti_clogging = with_anti_clogging;

    WirelessDevice wdev{};
    std::memcpy(wdev.mac, sta_mac, 6u);
    wdev.if_type = WirelessIfType::Station;
    wdev.op_state = WirelessOpState::Idle;
    MockSaeApAttachOps(&ap, &wdev);

    // 1. Scan via MLME -> parses real wire beacon carrying SAE RSN IE.
    WirelessScanRequest sr{};
    sr.active = true;
    sr.dwell_ms_per_channel = 10u;
    EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());
    EXPECT_EQ(wdev.scan_result_count, 1u);
    EXPECT_EQ(wdev.scan_results[0].security, WirelessSecurity::Wpa3);
    EXPECT_EQ(ap.beacons_tx, 1u);

    // 2. Connect via MLME -> SAE Commit/Confirm -> AssocReq/Resp -> AES-128-CMAC 4-way -> Connected.
    MlmeConnectRequest req{};
    req.ssid_len = static_cast<u8>(std::strlen(ssid));
    std::memcpy(req.ssid, ssid, req.ssid_len);
    std::memcpy(req.passphrase, pass, std::strlen(pass));
    req.require_wpa3 = true;
    req.sae_method = method;

    EXPECT_TRUE(MlmeConnect(&wdev, req).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_EQ(ap.state, MockSaeApState::Established);
    EXPECT_EQ(wdev.active_akm, EapolAkmSuite::Sae);
    EXPECT_EQ(wdev.connected_security, WirelessSecurity::Wpa3);
    EXPECT_EQ(wdev.sae.state, SaeState::Accepted);
    EXPECT_TRUE(wdev.sae_active);
    EXPECT_TRUE(wdev.sae_pmkid_valid);
    EXPECT_EQ(wdev.fw.state, FourWayState::Established);
    EXPECT_TRUE(wdev.fw.sha256);
    EXPECT_TRUE(wdev.fw.aes_cmac);
    EXPECT_TRUE(wdev.fw.pmkid_verified);

    EXPECT_EQ(ap.commits_rx, with_anti_clogging ? 2u : 1u);
    EXPECT_EQ(ap.anti_clog_tx, with_anti_clogging ? 1u : 0u);
    EXPECT_EQ(ap.confirms_rx, 1u);
    EXPECT_EQ(ap.assoc_req_rx, 1u);
    EXPECT_EQ(ap.m1_tx, 1u);
    EXPECT_EQ(ap.m2_rx_ok, 1u);
    EXPECT_EQ(ap.m3_tx, 1u);
    EXPECT_EQ(ap.m4_rx_ok, 1u);
    EXPECT_EQ(ap.m2_mic_fail, 0u);
    EXPECT_EQ(ap.m4_mic_fail, 0u);
    EXPECT_EQ(ap.keys_installed, 2u);

    // Installed pairwise TK and group GTK MUST match byte-for-byte between STA and AP.
    EXPECT_EQ(ap.sta_tk_len, kTkBytes);
    EXPECT_FALSE(crypto::ConstTimeIsZero(ap.sta_tk, kTkBytes));
    EXPECT_EQ(std::memcmp(ap.sta_tk, MockSaeApInstalledTk(&ap), kTkBytes), 0);
    EXPECT_EQ(ap.sta_gtk_len, 16u);
    EXPECT_EQ(static_cast<u32>(ap.sta_gtk_index), 2u);
    EXPECT_EQ(std::memcmp(ap.sta_gtk, MockSaeApInstalledGtk(&ap), 16u), 0);

    // 3. Replaying the AP's SAE Confirm frame after completion MUST be rejected as Corrupt.
    EXPECT_TRUE(ap.last_ap_confirm_len > 0u);
    WirelessFrameRx replay_rx{};
    replay_rx.frame = ap.last_ap_confirm;
    replay_rx.frame_len = ap.last_ap_confirm_len;
    replay_rx.rssi_dbm = -42;
    replay_rx.channel = 36u;
    auto replay_res = WirelessDeliverMgmt(&wdev, replay_rx);
    EXPECT_FALSE(replay_res.has_value());
    EXPECT_EQ(replay_res.error(), core::ErrorCode::Corrupt);
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);

    // 4. MlmeDisconnect MUST wipe all sensitive SAE + 4-way key material cleanly.
    EXPECT_TRUE(MlmeDisconnect(&wdev, kReasonDeauthLeaving).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Idle);
    EXPECT_FALSE(wdev.sae_active);
    EXPECT_FALSE(wdev.sae_pmkid_valid);
    EXPECT_EQ(wdev.active_akm, EapolAkmSuite::None);
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.pmk, kSaePmkBytes));
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.kck, kSaeKckBytes));
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.own_rand, kSaeScalarBytes));
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae_pmkid, kSaePmkidBytes));
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.pmk, 32u));
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.gtk, kGtkMaxBytes));

    MockSaeApWipe(&ap);
}

void TestLiveWpa3SaeEndToEnd()
{
    RunLiveWpa3Flow(SaePweMethod::HuntingAndPecking, false);
    RunLiveWpa3Flow(SaePweMethod::HashToElement, false);
    RunLiveWpa3Flow(SaePweMethod::HuntingAndPecking, true);
    RunLiveWpa3Flow(SaePweMethod::HashToElement, true);
    MockIspWpa3SelfTest();
}

// ===========================================================================
// 4. Negative Security Tests: Wrong Passphrase, Tampered Confirm, Tampered
//    M1 PMKID KDE, and Open/WPA2 Downgrade Refusal under require_wpa3=true
// ===========================================================================
void TestWpa3SaeNegativesAndSecurity()
{
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x99};
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x99};
    const char ssid[] = "DuetOS-WPA3-Sec";
    const char good_pass[] = "super-secret-wpa3-pass";
    const char bad_pass[] = "definitely-wrong-pass!";

    // 4a. Wrong passphrase: Confirm fails -> state Failed, keys wiped, zero keys installed.
    {
        MockSaeAp ap{};
        EXPECT_TRUE(MockSaeApInit(&ap, ssid, good_pass, ap_mac, 44u, SaePweMethod::HashToElement).has_value());
        WirelessDevice wdev{};
        std::memcpy(wdev.mac, sta_mac, 6u);
        wdev.op_state = WirelessOpState::Idle;
        MockSaeApAttachOps(&ap, &wdev);

        WirelessScanRequest sr{};
        EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());

        MlmeConnectRequest req{};
        req.ssid_len = static_cast<u8>(std::strlen(ssid));
        std::memcpy(req.ssid, ssid, req.ssid_len);
        std::memcpy(req.passphrase, bad_pass, std::strlen(bad_pass));
        req.require_wpa3 = true;
        req.sae_method = SaePweMethod::HashToElement;

        auto res = MlmeConnect(&wdev, req);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(wdev.op_state, WirelessOpState::Failed);
        EXPECT_EQ(ap.state, MockSaeApState::Failed);
        EXPECT_EQ(ap.keys_installed, 0u);
        EXPECT_FALSE(wdev.sae_active);
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.pmk, kSaePmkBytes));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.kck, kSaeKckBytes));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.own_rand, kSaeScalarBytes));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae_pmkid, kSaePmkidBytes));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.pmk, 32u));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));
        MockSaeApWipe(&ap);
    }

    // 4b. Tampered AP Confirm MAC: STA rejects Confirm -> state Failed, keys wiped.
    {
        MockSaeAp ap{};
        EXPECT_TRUE(MockSaeApInit(&ap, ssid, good_pass, ap_mac, 44u, SaePweMethod::HashToElement).has_value());
        ap.tamper_confirm_mac = true;

        WirelessDevice wdev{};
        std::memcpy(wdev.mac, sta_mac, 6u);
        wdev.op_state = WirelessOpState::Idle;
        MockSaeApAttachOps(&ap, &wdev);

        WirelessScanRequest sr{};
        EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());

        MlmeConnectRequest req{};
        req.ssid_len = static_cast<u8>(std::strlen(ssid));
        std::memcpy(req.ssid, ssid, req.ssid_len);
        std::memcpy(req.passphrase, good_pass, std::strlen(good_pass));
        req.require_wpa3 = true;
        req.sae_method = SaePweMethod::HashToElement;

        auto res = MlmeConnect(&wdev, req);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), core::ErrorCode::Corrupt);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Failed);
        EXPECT_EQ(ap.keys_installed, 0u);
        EXPECT_FALSE(wdev.sae_active);
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.pmk, kSaePmkBytes));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.kck, kSaeKckBytes));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae_pmkid, kSaePmkidBytes));
        MockSaeApWipe(&ap);
    }

    // 4c. Tampered M1 PMKID KDE: STA rejects M1 -> FourWay Failed, op_state Failed, keys wiped.
    {
        MockSaeAp ap{};
        EXPECT_TRUE(MockSaeApInit(&ap, ssid, good_pass, ap_mac, 44u, SaePweMethod::HashToElement).has_value());
        ap.tamper_m1_pmkid = true;

        WirelessDevice wdev{};
        std::memcpy(wdev.mac, sta_mac, 6u);
        wdev.op_state = WirelessOpState::Idle;
        MockSaeApAttachOps(&ap, &wdev);

        WirelessScanRequest sr{};
        EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());

        MlmeConnectRequest req{};
        req.ssid_len = static_cast<u8>(std::strlen(ssid));
        std::memcpy(req.ssid, ssid, req.ssid_len);
        std::memcpy(req.passphrase, good_pass, std::strlen(good_pass));
        req.require_wpa3 = true;
        req.sae_method = SaePweMethod::HashToElement;

        auto res = MlmeConnect(&wdev, req);
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(res.error(), core::ErrorCode::Corrupt);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Failed);
        EXPECT_EQ(wdev.fw.state, FourWayState::Failed);
        EXPECT_TRUE(wdev.fw.mic_failures >= 1u);
        EXPECT_EQ(ap.keys_installed, 0u);
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.pmk, 32u));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));
        EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.sae.pmk, kSaePmkBytes));
        MockSaeApWipe(&ap);
    }

    // 4d. Open and WPA2 downgrade refusal when require_wpa3=true.
    {
        WirelessDevice wdev{};
        std::memcpy(wdev.mac, sta_mac, 6u);
        wdev.op_state = WirelessOpState::Idle;

        // Populate scan table with an Open evil twin and a WPA2-PSK downgrade twin.
        wdev.scan_result_count = 2u;
        std::memcpy(wdev.scan_results[0].ssid, ssid, std::strlen(ssid));
        wdev.scan_results[0].ssid_length = static_cast<u8>(std::strlen(ssid));
        wdev.scan_results[0].security = WirelessSecurity::Open;
        wdev.scan_results[0].bssid[0] = 0x02u;
        wdev.scan_results[0].bssid[5] = 0x01u;
        wdev.scan_results[0].channel = 6u;

        std::memcpy(wdev.scan_results[1].ssid, ssid, std::strlen(ssid));
        wdev.scan_results[1].ssid_length = static_cast<u8>(std::strlen(ssid));
        wdev.scan_results[1].security = WirelessSecurity::Wpa2;
        wdev.scan_results[1].bssid[0] = 0x02u;
        wdev.scan_results[1].bssid[5] = 0x02u;
        wdev.scan_results[1].channel = 6u;

        MlmeConnectRequest req{};
        req.ssid_len = static_cast<u8>(std::strlen(ssid));
        std::memcpy(req.ssid, ssid, req.ssid_len);
        std::memcpy(req.passphrase, good_pass, std::strlen(good_pass));
        req.require_wpa3 = true;
        req.sae_method = SaePweMethod::HashToElement;

        auto down = MlmeConnect(&wdev, req);
        EXPECT_FALSE(down.has_value());
        EXPECT_EQ(down.error(), core::ErrorCode::PermissionDenied);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Idle);

        // Now add a real WPA3 AP AFTER the Open and WPA2 evil twins; MLME must skip both
        // downgrades and connect exclusively to the WPA3 AP!
        MockSaeAp ap{};
        EXPECT_TRUE(MockSaeApInit(&ap, ssid, good_pass, ap_mac, 44u, SaePweMethod::HashToElement).has_value());
        MockSaeApAttachOps(&ap, &wdev);

        u8 beacon[256] = {};
        const u32 blen = MockSaeApBuildBeacon(&ap, beacon, static_cast<u32>(sizeof(beacon)));
        EXPECT_TRUE(blen > 0u);
        WirelessFrameRx brx{};
        brx.frame = beacon;
        brx.frame_len = blen;
        brx.channel = 44u;
        EXPECT_TRUE(WirelessDeliverBeacon(&wdev, brx).has_value());
        EXPECT_EQ(wdev.scan_result_count, 3u);

        EXPECT_TRUE(MlmeConnect(&wdev, req).has_value());
        EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
        EXPECT_EQ(wdev.connected_security, WirelessSecurity::Wpa3);
        EXPECT_EQ(std::memcmp(wdev.connected_bssid, ap_mac, 6u), 0);
        EXPECT_TRUE(MlmeDisconnect(&wdev, kReasonDeauthLeaving).has_value());
        MockSaeApWipe(&ap);
    }
}

// ===========================================================================
// 5. Backward Compatibility: Existing WPA2-PSK (FakeAp + HMAC-SHA1 4-Way)
// ===========================================================================
struct Wpa2TestCtx
{
    test::FakeAp ap;
    u8 sta_tk[32];
    u32 sta_tk_len;
    u8 sta_gtk[32];
    u32 sta_gtk_len;
    u8 sta_gtk_idx;
};

::duetos::core::Result<void> Wpa2OpSendEapol(WirelessDevice* wdev, const u8* frame, u32 frame_len)
{
    auto* ctx = static_cast<Wpa2TestCtx*>(wdev->ops.drv_ctx);
    if (ctx->ap.state == test::FakeApState::SentM1)
    {
        u8 m3[512] = {};
        auto pr = test::FakeApProcessM2BuildM3(&ctx->ap, frame, frame_len, m3, static_cast<u32>(sizeof(m3)));
        if (!pr.has_value())
            return ::duetos::core::Err{pr.error()};
        WirelessFrameRx rx{};
        rx.frame = m3;
        rx.frame_len = pr.value();
        rx.channel = ctx->ap.channel;
        return WirelessDeliverEapol(wdev, rx);
    }
    if (ctx->ap.state == test::FakeApState::GotM2_SentM3)
        return test::FakeApProcessM4(&ctx->ap, frame, frame_len);
    return ::duetos::core::Err{::duetos::core::ErrorCode::BadState};
}

::duetos::core::Result<void> Wpa2OpInstallKey(WirelessDevice* wdev, const WirelessKeyInstallRequest& req)
{
    auto* ctx = static_cast<Wpa2TestCtx*>(wdev->ops.drv_ctx);
    if (req.key_index == 0u)
    {
        std::memcpy(ctx->sta_tk, req.key, req.key_len);
        ctx->sta_tk_len = req.key_len;
    }
    else
    {
        std::memcpy(ctx->sta_gtk, req.key, req.key_len);
        ctx->sta_gtk_len = req.key_len;
        ctx->sta_gtk_idx = req.key_index;
    }
    return ::duetos::core::Result<void>{};
}

void TestWpa2PskBackwardCompatibility()
{
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x55};
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const char ssid[] = "DuetOS-WPA2-Compat";
    const char pass[] = "legacy-wpa2-passphrase";

    Wpa2TestCtx ctx{};
    EXPECT_TRUE(test::FakeApInit(&ctx.ap, ssid, pass, ap_mac, 6u).has_value());

    WirelessDevice wdev{};
    std::memcpy(wdev.mac, sta_mac, 6u);
    wdev.op_state = WirelessOpState::Idle;
    wdev.ops.drv_ctx = &ctx;
    wdev.ops.SendEapolFrame = Wpa2OpSendEapol;
    wdev.ops.InstallKey = Wpa2OpInstallKey;

    u8 beacon[256] = {};
    const u32 blen = test::FakeApBuildBeacon(&ctx.ap, beacon, static_cast<u32>(sizeof(beacon)));
    EXPECT_TRUE(blen > 0u);
    WirelessFrameRx brx{};
    brx.frame = beacon;
    brx.frame_len = blen;
    brx.channel = 6u;
    EXPECT_TRUE(WirelessDeliverBeacon(&wdev, brx).has_value());
    EXPECT_EQ(wdev.scan_result_count, 1u);
    EXPECT_EQ(wdev.scan_results[0].security, WirelessSecurity::Wpa2);

    MlmeConnectRequest req{};
    req.ssid_len = static_cast<u8>(std::strlen(ssid));
    std::memcpy(req.ssid, ssid, req.ssid_len);
    std::memcpy(req.passphrase, pass, std::strlen(pass));
    // require_wpa3 defaults to false -> WPA2-PSK connects cleanly.
    EXPECT_FALSE(req.require_wpa3);
    EXPECT_TRUE(MlmeConnect(&wdev, req).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Handshaking);
    EXPECT_EQ(wdev.active_akm, EapolAkmSuite::Psk);
    EXPECT_FALSE(wdev.sae_active);

    u8 m1[256] = {};
    auto m1r = test::FakeApBuildM1(&ctx.ap, sta_mac, m1, static_cast<u32>(sizeof(m1)));
    EXPECT_TRUE(m1r.has_value());
    WirelessFrameRx m1rx{};
    m1rx.frame = m1;
    m1rx.frame_len = m1r.value();
    m1rx.channel = 6u;
    EXPECT_TRUE(WirelessDeliverEapol(&wdev, m1rx).has_value());

    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_EQ(wdev.fw.state, FourWayState::Established);
    EXPECT_EQ(ctx.ap.state, test::FakeApState::GotM4_Done);
    EXPECT_EQ(ctx.sta_tk_len, kTkBytes);
    EXPECT_EQ(std::memcmp(ctx.sta_tk, test::FakeApInstalledTk(&ctx.ap), kTkBytes), 0);
    EXPECT_EQ(ctx.sta_gtk_len, 16u);
    EXPECT_EQ(std::memcmp(ctx.sta_gtk, test::FakeApInstalledGtk(&ctx.ap), 16u), 0);

    EXPECT_TRUE(MlmeDisconnect(&wdev, kReasonDeauthLeaving).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Idle);
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));
}

} // namespace

int main()
{
    TestEapolCmacBlockCountAndRfc4493();
    TestMlmeSaeFramesAndRsnIe();
    TestLiveWpa3SaeEndToEnd();
    TestWpa3SaeNegativesAndSecurity();
    TestWpa2PskBackwardCompatibility();
    return ::duetos_host_test::finish_main("test_wpa3_sae_mlme_live_wave25");
}
