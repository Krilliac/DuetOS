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
//       * Silent discard: forged/invalid/reflected SAE Commit and forged Confirm keep the SAE
//         instance and op_state; bad M1 (PMKID mismatch, KDV downgrade) and M3 with a bad MIC
//         keep the 4-way state machine; the PMKID KDE is optional in M1
//       * PMF: unprotected Deauth/Disassoc dropped + counted once keys are installed with
//         MFPC on both sides; Protected Deauth still tears down; WPA2 (no MFPC) unaffected
//       * Anti-clogging: H2E token container length byte honoured, retry cap (Overflow)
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
bool RandomIsSeeded()
{
    return true;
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
        else if (id == kIeRsnx)
        {
            parsed->rsnxe_present = true;
            parsed->rsnxe_raw_overflow = !BeaconCaptureRawElement(kIeRsnx, p, len, parsed->rsnxe_raw,
                                                                  kRsnxeCaptureMaxBytes, &parsed->rsnxe_raw_len);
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
                    parsed->rsn_ie_raw_overflow = !BeaconCaptureRawElement(
                        kIeRsn, p, len, parsed->rsn_ie_raw, kRsnIeCaptureMaxBytes, &parsed->rsn_ie_raw_len);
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
    EXPECT_TRUE(wdev.peer_mfpc);
    EXPECT_TRUE(wdev.pmf_active);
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
    EXPECT_FALSE(wdev.pmf_active);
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

    // 4c. Tampered M1 PMKID KDE: the STA discards that M1 (the 4-way itself does not fail;
    //     see TestSilentDiscardFourWay). The mock AP treats the refused delivery as fatal
    //     and reports it back through SendMgmtFrame, so the connect attempt fails, keys
    //     are wiped and nothing was installed.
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
        EXPECT_FALSE(wdev.pmf_active);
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
    // Captured by Wpa2OpAssociate / Wpa2OpDisconnect (section 6).
    u8 assoc_rsn_ie[64];
    u32 assoc_rsn_ie_len;
    u32 assoc_calls;
    u32 disconnect_calls;
    u16 last_disconnect_reason;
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

    // WPA2-PSK default RSN IE advertises no MFPC: PMF is off, so an
    // unprotected Deauth from the AP still tears the link down.
    EXPECT_FALSE(wdev.pmf_active);
    {
        u8 deauth[32] = {};
        auto db = MlmeBuildDeauthFrame(sta_mac, ap_mac, kReasonDeauthLeaving, deauth, static_cast<u32>(sizeof(deauth)));
        EXPECT_TRUE(db.has_value());
        WirelessFrameRx drx{};
        drx.frame = deauth;
        drx.frame_len = db.value();
        drx.channel = 6u;
        EXPECT_TRUE(WirelessDeliverMgmt(&wdev, drx).has_value());
        EXPECT_EQ(wdev.op_state, WirelessOpState::Idle);
        EXPECT_EQ(wdev.unprotected_mgmt_drops, 0u);
    }

    EXPECT_TRUE(MlmeDisconnect(&wdev, kReasonDeauthLeaving).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Idle);
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));
}

// ===========================================================================
// 6. Silent discard of unauthenticated SAE / EAPOL-Key frames
// ===========================================================================
struct MgmtCapture
{
    u8 last[kMlmeAssocReqFrameMaxBytes];
    u32 last_len;
    u32 sends;
};

MgmtCapture g_mgmt_capture{};

::duetos::core::Result<void> CaptureSendMgmt(WirelessDevice*, const u8* frame, u32 frame_len, u8)
{
    ++g_mgmt_capture.sends;
    g_mgmt_capture.last_len = (frame_len <= sizeof(g_mgmt_capture.last)) ? frame_len : 0u;
    if (g_mgmt_capture.last_len != 0u)
        std::memcpy(g_mgmt_capture.last, frame, frame_len);
    return ::duetos::core::Result<void>{};
}

// 802.11 Authentication frame header da <- sa (bssid = sa) followed by `body`.
u32 BuildAuthFrame(const u8 da[6], const u8 sa[6], const u8* body, u32 body_len, u8* out)
{
    const u16 fc = static_cast<u16>((static_cast<u16>(FrameType::Management) << kFcTypeShift) |
                                    (static_cast<u16>(MgmtSubtype::Authentication) << kFcSubtypeShift));
    std::memset(out, 0, kFrameMacHeaderBytes);
    WriteLe16(out, 0u, fc);
    std::memcpy(out + 4u, da, 6u);
    std::memcpy(out + 10u, sa, 6u);
    std::memcpy(out + 16u, sa, 6u);
    std::memcpy(out + kFrameMacHeaderBytes, body, body_len);
    return kFrameMacHeaderBytes + body_len;
}

::duetos::core::Result<void> DeliverMgmt(WirelessDevice* wdev, const u8* frame, u32 len)
{
    WirelessFrameRx rx{};
    rx.frame = frame;
    rx.frame_len = len;
    rx.channel = 36u;
    return WirelessDeliverMgmt(wdev, rx);
}

void TestSilentDiscardSae()
{
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x77};
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x77};
    const u8 ssid[] = "DiscardNet";
    const u8 pass[] = "discard-test-passphrase";

    SaeConfig scfg{};
    std::memcpy(scfg.own_mac, sta_mac, 6u);
    std::memcpy(scfg.peer_mac, ap_mac, 6u);
    scfg.ssid = ssid;
    scfg.ssid_len = 10u;
    scfg.password = pass;
    scfg.password_len = 23u;
    scfg.method = SaePweMethod::HuntingAndPecking;
    SaeConfig acfg = scfg;
    std::memcpy(acfg.own_mac, ap_mac, 6u);
    std::memcpy(acfg.peer_mac, sta_mac, 6u);

    g_mgmt_capture = MgmtCapture{};
    WirelessDevice wdev{};
    std::memcpy(wdev.mac, sta_mac, 6u);
    std::memcpy(wdev.connected_bssid, ap_mac, 6u);
    wdev.connected_ssid_len = 10u;
    std::memcpy(wdev.connected_ssid, ssid, 10u);
    wdev.connected_channel = 36u;
    wdev.ops.SendMgmtFrame = CaptureSendMgmt;
    EXPECT_TRUE(SaeInit(wdev.sae, scfg).has_value());
    wdev.sae_active = true;
    wdev.op_state = WirelessOpState::Authenticating;

    u8 sta_commit[kMlmeSaeAuthFrameMaxBytes] = {};
    auto sc = MlmeBuildAuthSaeCommitFrame(wdev.sae, sta_mac, ap_mac, sta_commit, static_cast<u32>(sizeof(sta_commit)));
    EXPECT_TRUE(sc.has_value());
    EXPECT_EQ(wdev.sae.state, SaeState::Committed);

    SaeContext ap{};
    EXPECT_TRUE(SaeInit(ap, acfg).has_value());
    u8 ap_body[kMlmeSaeAuthFrameMaxBytes] = {};
    u32 ap_body_len = 0u;
    EXPECT_TRUE(
        SaeBuildCommit(ap, nullptr, nullptr, ap_body, static_cast<u32>(sizeof(ap_body)), &ap_body_len).has_value());
    SaeCommitAction ap_act = SaeCommitAction::None;
    EXPECT_TRUE(SaeProcessCommit(ap, sta_commit + kFrameMacHeaderBytes, sc.value() - kFrameMacHeaderBytes, &ap_act)
                    .has_value());
    EXPECT_EQ(ap_act, SaeCommitAction::SendConfirm);

    u8 frame[kMlmeAssocReqFrameMaxBytes] = {};

    // (a) Forged Commit with scalar = 0 (fails SaeValidateScalar): discarded.
    {
        u8 forged[kMlmeSaeAuthFrameMaxBytes] = {};
        std::memcpy(forged, ap_body, ap_body_len);
        std::memset(forged + 8u, 0, kSaeScalarBytes);
        const u32 n = BuildAuthFrame(sta_mac, ap_mac, forged, ap_body_len, frame);
        auto r = DeliverMgmt(&wdev, frame, n);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(wdev.op_state, WirelessOpState::Authenticating);
        EXPECT_EQ(wdev.sae.state, SaeState::Committed);
        EXPECT_TRUE(wdev.sae_active);
        EXPECT_TRUE(wdev.sae.own_commit_ready);
        EXPECT_FALSE(crypto::ConstTimeIsZero(wdev.sae.own_rand, kSaeScalarBytes));
    }

    // (b) Reflected Commit (our own scalar/element sent back as the AP's): discarded.
    {
        const u32 n = BuildAuthFrame(sta_mac, ap_mac, sta_commit + kFrameMacHeaderBytes,
                                     sc.value() - kFrameMacHeaderBytes, frame);
        auto r = DeliverMgmt(&wdev, frame, n);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Corrupt);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Authenticating);
        EXPECT_EQ(wdev.sae.state, SaeState::Committed);
        EXPECT_EQ(wdev.sae.reflection_rejects, 1u);
        EXPECT_FALSE(wdev.sae.peer_commit_seen);
    }

    // (c) Genuine AP Commit: keys derived, STA transmits its Confirm.
    {
        const u32 sends_before = g_mgmt_capture.sends;
        const u32 n = BuildAuthFrame(sta_mac, ap_mac, ap_body, ap_body_len, frame);
        EXPECT_TRUE(DeliverMgmt(&wdev, frame, n).has_value());
        EXPECT_EQ(wdev.sae.state, SaeState::Confirmed);
        EXPECT_EQ(g_mgmt_capture.sends, sends_before + 1u);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Authenticating);
    }

    // (d) The peer's Commit repeated in Confirmed (IEEE 802.11-2020
    //     12.4.8.6.5): our Commit and Confirm are re-sent and Sync bumped; a
    //     Commit that differs from the peer's is still discarded.
    {
        const u32 sends_before = g_mgmt_capture.sends;
        const u32 n = BuildAuthFrame(sta_mac, ap_mac, ap_body, ap_body_len, frame);
        EXPECT_TRUE(DeliverMgmt(&wdev, frame, n).has_value());
        EXPECT_EQ(g_mgmt_capture.sends, sends_before + 2u);
        EXPECT_EQ(wdev.sae_sync, 1u);
        EXPECT_EQ(wdev.sae.state, SaeState::Confirmed);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Authenticating);

        frame[kFrameMacHeaderBytes + 8u] = static_cast<u8>(frame[kFrameMacHeaderBytes + 8u] ^ 0x01u);
        auto r = DeliverMgmt(&wdev, frame, n);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(g_mgmt_capture.sends, sends_before + 2u);
        EXPECT_EQ(wdev.sae_sync, 1u);
        EXPECT_EQ(wdev.sae.state, SaeState::Confirmed);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Authenticating);
    }

    u8 ap_confirm_body[64] = {};
    u32 ap_confirm_len = 0u;
    EXPECT_TRUE(
        SaeBuildConfirm(ap, ap_confirm_body, static_cast<u32>(sizeof(ap_confirm_body)), &ap_confirm_len).has_value());

    // (e) Forged Confirm (one MAC bit flipped): discarded, keys kept.
    {
        u8 forged[64] = {};
        std::memcpy(forged, ap_confirm_body, ap_confirm_len);
        forged[12] ^= 0x80u;
        const u32 n = BuildAuthFrame(sta_mac, ap_mac, forged, ap_confirm_len, frame);
        auto r = DeliverMgmt(&wdev, frame, n);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Corrupt);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Authenticating);
        EXPECT_EQ(wdev.sae.state, SaeState::Confirmed);
        EXPECT_TRUE(wdev.sae.keys_derived);
        EXPECT_FALSE(crypto::ConstTimeIsZero(wdev.sae.kck, kSaeKckBytes));
        EXPECT_EQ(wdev.sae.confirm_failures, 1u);
    }

    // (f) Truncated Confirm (fails to parse): discarded.
    {
        const u32 n = BuildAuthFrame(sta_mac, ap_mac, ap_confirm_body, ap_confirm_len - 1u, frame);
        EXPECT_FALSE(DeliverMgmt(&wdev, frame, n).has_value());
        EXPECT_EQ(wdev.op_state, WirelessOpState::Authenticating);
        EXPECT_EQ(wdev.sae.state, SaeState::Confirmed);
    }

    // (g) Genuine Confirm still completes the exchange afterwards.
    {
        const u32 n = BuildAuthFrame(sta_mac, ap_mac, ap_confirm_body, ap_confirm_len, frame);
        EXPECT_TRUE(DeliverMgmt(&wdev, frame, n).has_value());
        EXPECT_EQ(wdev.sae.state, SaeState::Accepted);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Associating);
        EXPECT_TRUE(wdev.sae_pmkid_valid);
    }

    WirelessWipeSecurityState(&wdev);
    SaeWipe(ap);
}

void TestSilentDiscardFourWay()
{
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x88};
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x88};
    u8 pmk[32];
    u8 pmkid[16];
    for (u32 i = 0u; i < 32u; ++i)
        pmk[i] = static_cast<u8>(0x40u + i);
    for (u32 i = 0u; i < 16u; ++i)
        pmkid[i] = static_cast<u8>(0x90u + i);

    auto build_m1 = [&](const u8* kde_pmkid, u16 kdv, u8 replay, u8* out, u32* out_len)
    {
        u8 kde[32] = {};
        u32 kde_len = 0u;
        if (kde_pmkid != nullptr)
            EXPECT_TRUE(EapolBuildPmkidKde(kde_pmkid, kde, static_cast<u32>(sizeof(kde)), &kde_len).has_value());
        EapolKeyFrame m1{};
        m1.version = 2u;
        m1.packet_type = kEapolPacketTypeKey;
        m1.descriptor_type = kEapolKeyDescriptorRsn;
        m1.key_info = static_cast<u16>(kKiKeyType | kKiAck | kdv);
        m1.key_length = 16u;
        m1.replay_counter[7] = replay;
        for (u32 i = 0u; i < 32u; ++i)
            m1.key_nonce[i] = static_cast<u8>(0xC0u ^ i);
        m1.key_data = (kde_len != 0u) ? kde : nullptr;
        m1.key_data_len = static_cast<u16>(kde_len);
        EXPECT_TRUE(EapolKeyBuild(m1, out, 256u, out_len).has_value());
    };

    FourWayContext fw{};
    FourWayInit(fw, pmk, sta_mac, ap_mac, /*sha256=*/true, /*aes_cmac=*/true);
    FourWaySetExpectedPmkid(fw, pmkid);

    u8 buf[256] = {};
    u32 len = 0u;

    // M1 with a mismatching PMKID KDE: discarded, still awaiting M1.
    u8 wrong_pmkid[16];
    std::memcpy(wrong_pmkid, pmkid, 16u);
    wrong_pmkid[0] ^= 0xFFu;
    build_m1(wrong_pmkid, kKdvAesCmac, 1u, buf, &len);
    EXPECT_FALSE(FourWayProcessIncoming(fw, buf, len).has_value());
    EXPECT_EQ(fw.state, FourWayState::AwaitingM1);
    EXPECT_EQ(fw.discarded_messages, 1u);
    EXPECT_EQ(fw.mic_failures, 0u);
    EXPECT_FALSE(fw.replay_seen);
    EXPECT_FALSE(fw.ptk_valid);

    // M1 with a KDV downgrade in AES-CMAC mode: discarded.
    build_m1(pmkid, kKdvHmacSha1, 1u, buf, &len);
    EXPECT_FALSE(FourWayProcessIncoming(fw, buf, len).has_value());
    EXPECT_EQ(fw.state, FourWayState::AwaitingM1);
    EXPECT_EQ(fw.discarded_messages, 2u);

    // M1 without a PMKID KDE is accepted (the KDE is optional in M1).
    build_m1(nullptr, kKdvAesCmac, 1u, buf, &len);
    EXPECT_TRUE(FourWayProcessIncoming(fw, buf, len).has_value());
    EXPECT_EQ(fw.state, FourWayState::AwaitingM3);
    EXPECT_FALSE(fw.pmkid_verified);

    // M3 whose MIC does not verify: discarded, the exchange is NOT failed.
    {
        EapolKeyFrame m3{};
        m3.version = 2u;
        m3.packet_type = kEapolPacketTypeKey;
        m3.descriptor_type = kEapolKeyDescriptorRsn;
        m3.key_info = static_cast<u16>(kKiKeyType | kKiAck | kKiMic | kKiInstall | kKiSecure | kKdvAesCmac);
        m3.key_length = 16u;
        m3.replay_counter[7] = 2u;
        std::memcpy(m3.key_nonce, fw.anonce, 32u);
        u8 m3_buf[256] = {};
        u32 m3_len = 0u;
        EXPECT_TRUE(EapolKeyBuild(m3, m3_buf, static_cast<u32>(sizeof(m3_buf)), &m3_len).has_value());
        u8 wrong_kck[kKckBytes];
        std::memcpy(wrong_kck, FourWayKck(fw), kKckBytes);
        wrong_kck[0] ^= 0x01u;
        EXPECT_TRUE(EapolMicPatch(m3_buf, m3_len, wrong_kck, kKckBytes, kKdvAesCmac).has_value());
        auto r = FourWayProcessIncoming(fw, m3_buf, m3_len);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(fw.state, FourWayState::AwaitingM3);
        EXPECT_EQ(fw.mic_failures, 1u);
        EXPECT_EQ(fw.discarded_messages, 3u);
        EXPECT_TRUE(fw.ptk_valid);
    }

    // A matching PMKID KDE is verified.
    FourWayContext fw2{};
    FourWayInit(fw2, pmk, sta_mac, ap_mac, true, true);
    FourWaySetExpectedPmkid(fw2, pmkid);
    build_m1(pmkid, kKdvAesCmac, 1u, buf, &len);
    EXPECT_TRUE(FourWayProcessIncoming(fw2, buf, len).has_value());
    EXPECT_EQ(fw2.state, FourWayState::AwaitingM3);
    EXPECT_TRUE(fw2.pmkid_verified);

    // wdev reaction: a discarded EAPOL frame leaves the link up.
    {
        WirelessDevice wdev{};
        std::memcpy(wdev.mac, sta_mac, 6u);
        std::memcpy(wdev.connected_bssid, ap_mac, 6u);
        wdev.op_state = WirelessOpState::Handshaking;
        FourWayInit(wdev.fw, pmk, sta_mac, ap_mac, true, true);
        FourWaySetExpectedPmkid(wdev.fw, pmkid);
        build_m1(wrong_pmkid, kKdvAesCmac, 1u, buf, &len);
        WirelessFrameRx rx{};
        rx.frame = buf;
        rx.frame_len = len;
        EXPECT_FALSE(WirelessDeliverEapol(&wdev, rx).has_value());
        EXPECT_EQ(wdev.op_state, WirelessOpState::Handshaking);
        EXPECT_EQ(wdev.fw.state, FourWayState::AwaitingM1);
        EXPECT_FALSE(crypto::ConstTimeIsZero(wdev.fw.pmk, 32u));
        WirelessWipeSecurityState(&wdev);
    }

    FourWayWipe(fw);
    FourWayWipe(fw2);
}

// ===========================================================================
// 7. PMF: unprotected Deauth/Disassoc dropped once keys are installed
// ===========================================================================
void TestPmfUnprotectedDeauthDropped()
{
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x66};
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x66};
    const char ssid[] = "DuetOS-WPA3-PMF";
    const char pass[] = "protected-mgmt-frames-pass";

    MockSaeAp ap{};
    EXPECT_TRUE(MockSaeApInit(&ap, ssid, pass, ap_mac, 36u, SaePweMethod::HashToElement).has_value());
    WirelessDevice wdev{};
    std::memcpy(wdev.mac, sta_mac, 6u);
    wdev.op_state = WirelessOpState::Idle;
    MockSaeApAttachOps(&ap, &wdev);

    WirelessScanRequest sr{};
    EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());
    MlmeConnectRequest req{};
    req.ssid_len = static_cast<u8>(std::strlen(ssid));
    std::memcpy(req.ssid, ssid, req.ssid_len);
    std::memcpy(req.passphrase, pass, std::strlen(pass));
    req.require_wpa3 = true;
    req.sae_method = SaePweMethod::HashToElement;
    EXPECT_TRUE(MlmeConnect(&wdev, req).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_TRUE(wdev.pmf_active);

    u8 deauth[32] = {};
    auto db = MlmeBuildDeauthFrame(sta_mac, ap_mac, kReasonUnspecified, deauth, static_cast<u32>(sizeof(deauth)));
    EXPECT_TRUE(db.has_value());

    // Unprotected Deauth: dropped and counted, link and keys stay up.
    auto r1 = DeliverMgmt(&wdev, deauth, db.value());
    EXPECT_FALSE(r1.has_value());
    EXPECT_EQ(r1.error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_EQ(wdev.unprotected_mgmt_drops, 1u);
    EXPECT_FALSE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));

    // Unprotected Disassociation: same.
    u8 disassoc[32] = {};
    std::memcpy(disassoc, deauth, db.value());
    const u16 fc_disassoc = static_cast<u16>((static_cast<u16>(FrameType::Management) << kFcTypeShift) |
                                             (static_cast<u16>(MgmtSubtype::Disassoc) << kFcSubtypeShift));
    WriteLe16(disassoc, 0u, fc_disassoc);
    auto r2 = DeliverMgmt(&wdev, disassoc, db.value());
    EXPECT_FALSE(r2.has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_EQ(wdev.unprotected_mgmt_drops, 2u);

    // Review S1: Protected bit set but NOT validated by the driver/crypto
    // path (forged): dropped, association and keys intact.
    WriteLe16(deauth, 0u, static_cast<u16>(ReadLe16(deauth, 0u) | kFcProtected));
    auto forged = DeliverMgmt(&wdev, deauth, db.value());
    EXPECT_FALSE(forged.has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_FALSE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));
    EXPECT_EQ(wdev.unverified_protected_mgmt_drops, 1u);

    // Protected Deauth the driver validated (decrypt + MIC OK): honoured, keys wiped.
    {
        WirelessFrameRx vrx{};
        vrx.frame = deauth;
        vrx.frame_len = db.value();
        vrx.channel = 36u;
        vrx.protection_verified = true;
        EXPECT_TRUE(WirelessDeliverMgmt(&wdev, vrx).has_value());
    }
    EXPECT_EQ(wdev.op_state, WirelessOpState::Idle);
    EXPECT_FALSE(wdev.pmf_active);
    EXPECT_TRUE(crypto::ConstTimeIsZero(wdev.fw.ptk, kPtkBytes));
    EXPECT_EQ(wdev.unprotected_mgmt_drops, 2u);

    MockSaeApWipe(&ap);
}

// ===========================================================================
// 8. Anti-clogging token container length + retry cap
// ===========================================================================
void TestAntiCloggingParsingAndRetryCap()
{
    u8 token[8];
    for (u32 i = 0u; i < 8u; ++i)
        token[i] = static_cast<u8>(0x70u + i);

    u8 rej[64] = {};
    u32 rej_len = 0u;
    EXPECT_TRUE(SaeEncodeAntiCloggingRejection(kSaeGroupP256, token, 8u, /*h2e_container=*/true, rej,
                                               static_cast<u32>(sizeof(rej)), &rej_len)
                    .has_value());
    EXPECT_EQ(rej_len, 8u + 3u + 8u);

    SaeCommitFrame cf{};
    EXPECT_TRUE(SaeDecodeCommit(rej, rej_len, &cf).has_value());
    EXPECT_EQ(cf.anti_clogging_token_len, 8u);

    // Trailing bytes after the container are not part of the token.
    {
        u8 trailing[64] = {};
        std::memcpy(trailing, rej, rej_len);
        trailing[rej_len + 0u] = 0xDDu;
        trailing[rej_len + 1u] = 0x02u;
        trailing[rej_len + 2u] = 0x01u;
        trailing[rej_len + 3u] = 0x02u;
        EXPECT_TRUE(SaeDecodeCommit(trailing, rej_len + 4u, &cf).has_value());
        EXPECT_EQ(cf.anti_clogging_token_len, 8u);
        EXPECT_EQ(std::memcmp(cf.anti_clogging_token, token, 8u), 0);
    }

    // Container length byte running past the frame, or leaving no token: Corrupt.
    {
        u8 bad[64] = {};
        std::memcpy(bad, rej, rej_len);
        bad[9] = static_cast<u8>(1u + 8u + 1u);
        auto r = SaeDecodeCommit(bad, rej_len, &cf);
        EXPECT_FALSE(r.has_value());
        EXPECT_EQ(r.error(), core::ErrorCode::Corrupt);
        bad[9] = 1u;
        EXPECT_FALSE(SaeDecodeCommit(bad, rej_len, &cf).has_value());
    }

    // Retry cap: kSaeAntiCloggingMaxRetries rejections honoured, then Overflow.
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x55};
    const u8 pass[] = "clog-cap-passphrase";
    SaeConfig scfg{};
    std::memcpy(scfg.own_mac, sta_mac, 6u);
    std::memcpy(scfg.peer_mac, ap_mac, 6u);
    scfg.password = pass;
    scfg.password_len = 19u;
    scfg.method = SaePweMethod::HuntingAndPecking;
    SaeContext sta{};
    EXPECT_TRUE(SaeInit(sta, scfg).has_value());
    u8 commit[kMlmeSaeAuthFrameMaxBytes] = {};
    u32 commit_len = 0u;
    EXPECT_TRUE(
        SaeBuildCommit(sta, nullptr, nullptr, commit, static_cast<u32>(sizeof(commit)), &commit_len).has_value());

    u8 raw_rej[64] = {};
    u32 raw_rej_len = 0u;
    EXPECT_TRUE(SaeEncodeAntiCloggingRejection(kSaeGroupP256, token, 8u, false, raw_rej,
                                               static_cast<u32>(sizeof(raw_rej)), &raw_rej_len)
                    .has_value());
    for (u32 i = 0u; i < kSaeAntiCloggingMaxRetries; ++i)
    {
        SaeCommitAction act = SaeCommitAction::None;
        EXPECT_TRUE(SaeProcessCommit(sta, raw_rej, raw_rej_len, &act).has_value());
        EXPECT_EQ(act, SaeCommitAction::RetryWithToken);
    }
    SaeCommitAction act = SaeCommitAction::None;
    auto over = SaeProcessCommit(sta, raw_rej, raw_rej_len, &act);
    EXPECT_FALSE(over.has_value());
    EXPECT_EQ(over.error(), core::ErrorCode::Overflow);
    EXPECT_EQ(act, SaeCommitAction::None);
    EXPECT_EQ(sta.anti_clogging_retries, kSaeAntiCloggingMaxRetries);
    EXPECT_EQ(sta.state, SaeState::Committed);
    SaeWipe(sta);
}


// ===========================================================================
// 6. WPA3 transition mode (SAE + PSK, MFPR=0) and the M3 RSN element check
// ===========================================================================
// RSN element of a WPA3 transition-mode BSS: CCMP-128, AKMs PSK + SAE,
// capabilities MFPC (plus MFPR when `mfpr`).
u32 BuildTransitionRsnIe(bool mfpr, u8* out)
{
    const u8 ie[26] = {kIeRsn, 24u,     0x01u, 0x00u, 0x00u,          0x0Fu,   0xACu, kCipherCcmp128, 0x01u,
                       0x00u,  0x00u,   0x0Fu, 0xACu, kCipherCcmp128, 0x02u,   0x00u, 0x00u,          0x0Fu,
                       0xACu,  kAkmPsk, 0x00u, 0x0Fu, 0xACu,          kAkmSae, 0x80u, 0x00u};
    std::memcpy(out, ie, sizeof(ie));
    if (mfpr)
        out[24] = static_cast<u8>(out[24] | 0x40u);
    return static_cast<u32>(sizeof(ie));
}

::duetos::core::Result<void> Wpa2OpAssociate(WirelessDevice* wdev, const WirelessAssocRequest& req)
{
    auto* ctx = static_cast<Wpa2TestCtx*>(wdev->ops.drv_ctx);
    ++ctx->assoc_calls;
    ctx->assoc_rsn_ie_len = req.rsn_ie_len <= sizeof(ctx->assoc_rsn_ie) ? req.rsn_ie_len : 0u;
    std::memcpy(ctx->assoc_rsn_ie, req.rsn_ie, ctx->assoc_rsn_ie_len);
    return ::duetos::core::Result<void>{};
}

::duetos::core::Result<void> Wpa2OpDisconnect(WirelessDevice* wdev, u16 reason)
{
    auto* ctx = static_cast<Wpa2TestCtx*>(wdev->ops.drv_ctx);
    ++ctx->disconnect_calls;
    ctx->last_disconnect_reason = reason;
    return ::duetos::core::Result<void>{};
}

// FakeAp-backed STA: beacon advertising `beacon_rsn_ie`, then the AP's M3
// carries `m3_rsn_ie` (they differ only in the forged-beacon test).
void TransitionRigInit(Wpa2TestCtx* ctx, WirelessDevice* wdev, const char* ssid, const char* pass, const u8 ap_mac[6],
                       const u8 sta_mac[6], bool driver_verifies_pmf)
{
    EXPECT_TRUE(test::FakeApInit(&ctx->ap, ssid, pass, ap_mac, 6u).has_value());
    std::memcpy(wdev->mac, sta_mac, 6u);
    wdev->op_state = WirelessOpState::Idle;
    wdev->ops.drv_ctx = ctx;
    wdev->ops.SendEapolFrame = Wpa2OpSendEapol;
    wdev->ops.InstallKey = Wpa2OpInstallKey;
    wdev->ops.Associate = Wpa2OpAssociate;
    wdev->ops.Disconnect = Wpa2OpDisconnect;
    wdev->ops.verifies_mgmt_protection = driver_verifies_pmf;
}

void DeliverFakeApBeacon(Wpa2TestCtx* ctx, WirelessDevice* wdev)
{
    u8 beacon[256] = {};
    const u32 blen = test::FakeApBuildBeacon(&ctx->ap, beacon, static_cast<u32>(sizeof(beacon)));
    EXPECT_TRUE(blen > 0u);
    WirelessFrameRx brx{};
    brx.frame = beacon;
    brx.frame_len = blen;
    brx.channel = 6u;
    EXPECT_TRUE(WirelessDeliverBeacon(wdev, brx).has_value());
}

MlmeConnectRequest MakeConnectRequest(const char* ssid, const char* pass, bool require_wpa3)
{
    MlmeConnectRequest req{};
    req.ssid_len = static_cast<u8>(std::strlen(ssid));
    std::memcpy(req.ssid, ssid, req.ssid_len);
    std::memcpy(req.passphrase, pass, std::strlen(pass));
    req.require_wpa3 = require_wpa3;
    req.sae_method = SaePweMethod::HashToElement;
    return req;
}

core::Result<void> DeliverFakeApM1(Wpa2TestCtx* ctx, WirelessDevice* wdev, const u8 sta_mac[6])
{
    u8 m1[256] = {};
    auto m1r = test::FakeApBuildM1(&ctx->ap, sta_mac, m1, static_cast<u32>(sizeof(m1)));
    EXPECT_TRUE(m1r.has_value());
    WirelessFrameRx m1rx{};
    m1rx.frame = m1;
    m1rx.frame_len = m1r.has_value() ? m1r.value() : 0u;
    m1rx.channel = 6u;
    return WirelessDeliverEapol(wdev, m1rx);
}

// A transition-mode BSS and a driver that cannot verify protected management
// frames: no SAE, but WPA2-PSK with MFP off, advertising exactly AKM PSK.
void TestTransitionModeIncapableDriverUsesPsk()
{
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0x7E, 0x01};
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x7E, 0x01};
    const char ssid[] = "DuetOS-Transition";
    const char pass[] = "transition-mode-passphrase";
    static Wpa2TestCtx ctx;
    ctx = {};
    static WirelessDevice wdev;
    wdev = {};
    TransitionRigInit(&ctx, &wdev, ssid, pass, ap_mac, sta_mac, /*driver_verifies_pmf=*/false);
    ctx.ap.rsn_ie_len = BuildTransitionRsnIe(/*mfpr=*/false, ctx.ap.rsn_ie);
    DeliverFakeApBeacon(&ctx, &wdev);
    EXPECT_EQ(wdev.scan_result_count, 1u);

    auto r = MlmeConnect(&wdev, MakeConnectRequest(ssid, pass, false));
    EXPECT_TRUE(r.has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Handshaking);
    EXPECT_EQ(wdev.active_akm, EapolAkmSuite::Psk);
    EXPECT_EQ(wdev.connected_security, WirelessSecurity::Wpa2);
    EXPECT_FALSE(wdev.sae_active);
    // Association RSN IE: exactly one AKM (PSK) and RSN capabilities 0.
    EXPECT_EQ(ctx.assoc_calls, 1u);
    EXPECT_EQ(ctx.assoc_rsn_ie_len, 22u);
    EXPECT_EQ(ReadLe16(ctx.assoc_rsn_ie, 14u), 1u);
    EXPECT_EQ(ctx.assoc_rsn_ie[19], kAkmPsk);
    EXPECT_EQ(ReadLe16(ctx.assoc_rsn_ie, 20u), 0u);
    EXPECT_EQ(wdev.active_rsn_ie_len, 22u);
    EXPECT_EQ(std::memcmp(wdev.active_rsn_ie, ctx.assoc_rsn_ie, 22u), 0);

    EXPECT_TRUE(DeliverFakeApM1(&ctx, &wdev, sta_mac).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_EQ(wdev.fw.state, FourWayState::Established);
    EXPECT_EQ(wdev.fw.ie_mismatches, 0u);
    EXPECT_EQ(ctx.ap.state, test::FakeApState::GotM4_Done);
    EXPECT_EQ(ctx.sta_tk_len, kTkBytes);
    EXPECT_EQ(std::memcmp(ctx.sta_tk, test::FakeApInstalledTk(&ctx.ap), kTkBytes), 0);
    EXPECT_FALSE(wdev.pmf_active);
    EXPECT_TRUE(MlmeDisconnect(&wdev, kReasonDeauthLeaving).has_value());
}

// The same transition-mode BSS with a PMF-verifying driver: SAE, never PSK.
void TestTransitionModeCapableDriverUsesSae()
{
    const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0x7E, 0x02};
    const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x7E, 0x02};
    const char ssid[] = "DuetOS-Transition-SAE";
    const char pass[] = "transition-mode-passphrase";
    static MockSaeAp ap;
    ap = {};
    EXPECT_TRUE(MockSaeApInit(&ap, ssid, pass, ap_mac, 36u, SaePweMethod::HashToElement).has_value());
    ap.transition_mode = true;
    static WirelessDevice wdev;
    wdev = {};
    std::memcpy(wdev.mac, sta_mac, 6u);
    wdev.op_state = WirelessOpState::Idle;
    MockSaeApAttachOps(&ap, &wdev);
    EXPECT_TRUE(wdev.ops.verifies_mgmt_protection);

    WirelessScanRequest sr{};
    sr.active = true;
    sr.dwell_ms_per_channel = 10u;
    EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());
    EXPECT_EQ(wdev.scan_result_count, 1u);
    EXPECT_TRUE(BeaconOffersAkm(wdev.scan_results[0], kAkmPsk));
    EXPECT_TRUE(BeaconOffersAkm(wdev.scan_results[0], kAkmSae));

    EXPECT_TRUE(MlmeConnect(&wdev, MakeConnectRequest(ssid, pass, false)).has_value());
    EXPECT_EQ(wdev.op_state, WirelessOpState::Connected);
    EXPECT_EQ(ap.state, MockSaeApState::Established);
    EXPECT_EQ(wdev.active_akm, EapolAkmSuite::Sae);
    EXPECT_EQ(wdev.connected_security, WirelessSecurity::Wpa3);
    EXPECT_EQ(ap.commits_rx, 1u);
    EXPECT_EQ(wdev.active_rsn_ie[19], kAkmSae);
    EXPECT_EQ(wdev.fw.state, FourWayState::Established);
    EXPECT_EQ(wdev.fw.ie_mismatches, 0u);
    EXPECT_TRUE(wdev.pmf_active);
    EXPECT_TRUE(MlmeDisconnect(&wdev, kReasonDeauthLeaving).has_value());
    MockSaeApWipe(&ap);
}

// WPA3-only BSSes stay refused (Unsupported) on a driver that cannot verify
// protected management frames: SAE-only, transition AKMs with MFPR=1, and a
// transition BSS when the caller requires WPA3.
void TestWpa3OnlyRefusedOnIncapableDriver()
{
    const char ssid[] = "DuetOS-WPA3-Only";
    const char pass[] = "wpa3-only-passphrase";
    {
        const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0x7E, 0x03};
        const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x7E, 0x03};
        static MockSaeAp ap;
        ap = {};
        EXPECT_TRUE(MockSaeApInit(&ap, ssid, pass, ap_mac, 36u, SaePweMethod::HashToElement).has_value());
        static WirelessDevice wdev;
        wdev = {};
        std::memcpy(wdev.mac, sta_mac, 6u);
        wdev.op_state = WirelessOpState::Idle;
        MockSaeApAttachOps(&ap, &wdev);
        wdev.ops.verifies_mgmt_protection = false;
        WirelessScanRequest sr{};
        sr.active = true;
        EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());
        auto r = MlmeConnect(&wdev, MakeConnectRequest(ssid, pass, false));
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(ap.commits_rx, 0u);
        EXPECT_TRUE(wdev.op_state != WirelessOpState::Connected);
        MockSaeApWipe(&ap);
    }
    for (u32 variant = 0; variant < 2u; ++variant)
    {
        const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0x7E, static_cast<u8>(0x04u + variant)};
        const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x7E, static_cast<u8>(0x04u + variant)};
        static Wpa2TestCtx ctx;
        ctx = {};
        static WirelessDevice wdev;
        wdev = {};
        TransitionRigInit(&ctx, &wdev, ssid, pass, ap_mac, sta_mac, /*driver_verifies_pmf=*/false);
        // variant 0: PSK + SAE with MFPR=1. variant 1: MFPR=0 but require_wpa3.
        ctx.ap.rsn_ie_len = BuildTransitionRsnIe(/*mfpr=*/variant == 0u, ctx.ap.rsn_ie);
        DeliverFakeApBeacon(&ctx, &wdev);
        auto r = MlmeConnect(&wdev, MakeConnectRequest(ssid, pass, /*require_wpa3=*/variant == 1u));
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), core::ErrorCode::Unsupported);
        EXPECT_EQ(ctx.assoc_calls, 0u);
        EXPECT_EQ(wdev.active_akm, EapolAkmSuite::None);
    }
}

// A MIC-verified M3 whose RSN element differs from the beacon aborts the
// handshake (deauth reason 17, no keys installed): the AP itself changing
// its RSN element (SAE), and a forged PSK-only beacon that hid a real
// transition-mode AP's SAE AKM from a capable driver (PSK).
void TestM3RsnIeMismatchAborts()
{
    const char ssid[] = "DuetOS-M3-Check";
    const char pass[] = "m3-rsn-element-check";
    {
        const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0x7E, 0x10};
        const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x7E, 0x10};
        static MockSaeAp ap;
        ap = {};
        EXPECT_TRUE(MockSaeApInit(&ap, ssid, pass, ap_mac, 36u, SaePweMethod::HashToElement).has_value());
        ap.transition_mode = true;
        ap.tamper_m3_rsn_ie = true;
        static WirelessDevice wdev;
        wdev = {};
        std::memcpy(wdev.mac, sta_mac, 6u);
        wdev.op_state = WirelessOpState::Idle;
        MockSaeApAttachOps(&ap, &wdev);
        WirelessScanRequest sr{};
        sr.active = true;
        EXPECT_TRUE(MlmeScanAndWait(&wdev, sr, 2u).has_value());
        (void)MlmeConnect(&wdev, MakeConnectRequest(ssid, pass, false));
        EXPECT_EQ(ap.m3_tx, 1u);
        EXPECT_TRUE(wdev.op_state != WirelessOpState::Connected);
        EXPECT_EQ(wdev.fw.state, FourWayState::Failed);
        EXPECT_EQ(wdev.fw.ie_mismatches, 1u);
        EXPECT_EQ(ap.m4_rx_ok, 0u);
        EXPECT_EQ(ap.keys_installed, 0u);
        EXPECT_TRUE(ap.disconnect_calls >= 1u);
        EXPECT_EQ(ap.last_disconnect_reason, kReasonIeMismatch);
        MockSaeApWipe(&ap);
    }
    {
        const u8 ap_mac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0x7E, 0x11};
        const u8 sta_mac[6] = {0x02, 0x11, 0x22, 0x33, 0x7E, 0x11};
        static Wpa2TestCtx ctx;
        ctx = {};
        static WirelessDevice wdev;
        wdev = {};
        TransitionRigInit(&ctx, &wdev, ssid, pass, ap_mac, sta_mac, /*driver_verifies_pmf=*/true);
        // Forged beacon: the default FakeAp RSN element, PSK only.
        DeliverFakeApBeacon(&ctx, &wdev);
        EXPECT_FALSE(BeaconOffersAkm(wdev.scan_results[0], kAkmSae));
        auto r = MlmeConnect(&wdev, MakeConnectRequest(ssid, pass, false));
        EXPECT_TRUE(r.has_value());
        EXPECT_EQ(wdev.active_akm, EapolAkmSuite::Psk);
        // The real AP is transition mode and says so in M3.
        ctx.ap.rsn_ie_len = BuildTransitionRsnIe(/*mfpr=*/false, ctx.ap.rsn_ie);
        auto m1 = DeliverFakeApM1(&ctx, &wdev, sta_mac);
        EXPECT_FALSE(m1.has_value());
        EXPECT_EQ(ctx.ap.m3_sent, 1u);
        EXPECT_EQ(wdev.fw.state, FourWayState::Failed);
        EXPECT_EQ(wdev.fw.ie_mismatches, 1u);
        EXPECT_EQ(wdev.op_state, WirelessOpState::Failed);
        EXPECT_EQ(ctx.ap.m4_received_ok, 0u);
        EXPECT_EQ(ctx.sta_tk_len, 0u);
        EXPECT_EQ(ctx.disconnect_calls, 1u);
        EXPECT_EQ(ctx.last_disconnect_reason, kReasonIeMismatch);
    }
}

// Direct checks of the selection and binding helpers added with section 6.
void TestAkmSelectionAndIeBinding()
{
    BeaconParsed b{};
    b.rsn_present = true;
    auto add_akm = [&b](u8 type) { b.rsn_akm_suites[b.rsn_akm_count++] = 0x000FAC00u | type; };
    add_akm(kAkmPskSha256);
    // Cycle-3 F9: PSK-SHA256 (AKM 6) is used only with PMF; a BSS offering
    // only AKM 6 is refused when PMF cannot be negotiated (MFPC=0 here).
    auto r = MlmeSelectRsnAkm(b, false, false);
    EXPECT_TRUE(!r.has_value() && r.error() == core::ErrorCode::Unsupported);
    r = MlmeSelectRsnAkm(b, true, false);
    EXPECT_TRUE(!r.has_value() && r.error() == core::ErrorCode::Unsupported);
    add_akm(kAkmPsk);
    r = MlmeSelectRsnAkm(b, true, false);
    EXPECT_TRUE(r.has_value() && r.value() == EapolAkmSuite::Psk);
    r = MlmeSelectRsnAkm(b, false, false);
    EXPECT_TRUE(r.has_value() && r.value() == EapolAkmSuite::Psk);
    // AP PMF-capable (MFPC) but optional: a PMF-capable driver negotiates PMF
    // and takes AKM 6; an incapable one joins with AKM 2, MFP off.
    b.rsn_capabilities = kRsnCapMfpc;
    r = MlmeSelectRsnAkm(b, true, false);
    EXPECT_TRUE(r.has_value() && r.value() == EapolAkmSuite::PskSha256);
    r = MlmeSelectRsnAkm(b, false, false);
    EXPECT_TRUE(r.has_value() && r.value() == EapolAkmSuite::Psk);
    // AP requires PMF (MFPR=1): a PMF-capable driver joins (regression: it was
    // refused), an incapable one is refused.
    b.rsn_capabilities = kRsnCapMfpr | kRsnCapMfpc;
    r = MlmeSelectRsnAkm(b, true, false);
    EXPECT_TRUE(r.has_value() && r.value() == EapolAkmSuite::PskSha256);
    r = MlmeSelectRsnAkm(b, false, false);
    EXPECT_TRUE(!r.has_value() && r.error() == core::ErrorCode::Unsupported);
    {
        // MFPR=1 with only AKM 2 offered: PMF with AKM 2.
        BeaconParsed psk_only{};
        psk_only.rsn_present = true;
        psk_only.rsn_akm_suites[psk_only.rsn_akm_count++] = 0x000FAC00u | kAkmPsk;
        psk_only.rsn_capabilities = kRsnCapMfpr | kRsnCapMfpc;
        auto rp = MlmeSelectRsnAkm(psk_only, true, false);
        EXPECT_TRUE(rp.has_value() && rp.value() == EapolAkmSuite::Psk);
    }
    r = MlmeSelectRsnAkm(b, true, true);
    EXPECT_TRUE(!r.has_value() && r.error() == core::ErrorCode::PermissionDenied);
    add_akm(kAkmSae);
    r = MlmeSelectRsnAkm(b, true, false);
    EXPECT_TRUE(r.has_value() && r.value() == EapolAkmSuite::Sae);
    // A suite with the right type byte but a vendor OUI is not SAE.
    BeaconParsed v{};
    v.rsn_present = true;
    v.rsn_akm_suites[0] = 0x00506F08u;
    v.rsn_akm_count = 1;
    EXPECT_FALSE(BeaconOffersAkm(v, kAkmSae));
    BeaconParsed none{};
    r = MlmeSelectRsnAkm(none, true, false);
    EXPECT_TRUE(!r.has_value() && r.error() == core::ErrorCode::InvalidArgument);

    u8 ie[kRsnIeCaptureMaxBytes + 1u] = {};
    // F9: a PMF-capable STA advertises MFPC (never MFPR) in its PSK RSN IE.
    EXPECT_EQ(MlmeBuildPskRsnIe(EapolAkmSuite::Psk, ie, sizeof(ie), true), 22u);
    u16 own_caps = 0;
    EXPECT_TRUE(MlmeRsnIeCapabilities(ie, 22u, &own_caps));
    EXPECT_EQ(own_caps, kRsnCapMfpc);
    EXPECT_EQ(MlmeBuildPskRsnIe(EapolAkmSuite::Psk, ie, sizeof(ie), false), 22u);
    EXPECT_TRUE(MlmeRsnIeCapabilities(ie, 22u, &own_caps));
    EXPECT_EQ(own_caps, 0u);
    EXPECT_EQ(MlmeBuildPskRsnIe(EapolAkmSuite::PskSha256, ie, sizeof(ie), false), 22u);
    EXPECT_EQ(ie[19], kAkmPskSha256);
    EXPECT_EQ(MlmeBuildPskRsnIe(EapolAkmSuite::Sae, ie, sizeof(ie), true), 0u);
    FourWayContext fw{};
    EXPECT_FALSE(FourWaySetExpectedApIes(fw, ie, kRsnIeCaptureMaxBytes + 1u, nullptr, 0u));
    EXPECT_FALSE(FourWaySetExpectedApIes(fw, nullptr, 4u, nullptr, 0u));
    EXPECT_FALSE(fw.ap_ies_bound);
    EXPECT_TRUE(FourWaySetExpectedApIes(fw, ie, 22u, nullptr, 0u));
    EXPECT_TRUE(fw.ap_ies_bound && fw.ap_rsn_ie_len == 22u && fw.ap_rsnxe_len == 0u);
}
} // namespace

int main()
{
    TestEapolCmacBlockCountAndRfc4493();
    TestMlmeSaeFramesAndRsnIe();
    TestLiveWpa3SaeEndToEnd();
    TestWpa3SaeNegativesAndSecurity();
    TestWpa2PskBackwardCompatibility();
    TestSilentDiscardSae();
    TestSilentDiscardFourWay();
    TestPmfUnprotectedDeauthDropped();
    TestAntiCloggingParsingAndRetryCap();
    TestTransitionModeIncapableDriverUsesPsk();
    TestTransitionModeCapableDriverUsesSae();
    TestWpa3OnlyRefusedOnIncapableDriver();
    TestM3RsnIeMismatchAborts();
    TestAkmSelectionAndIeBinding();
    return ::duetos_host_test::finish_main("test_wpa3_sae_mlme_live_wave25");
}
