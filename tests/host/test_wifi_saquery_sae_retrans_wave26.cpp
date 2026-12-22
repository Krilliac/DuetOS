// test_wifi_saquery_sae_retrans_wave26.cpp -- host tests for the MLME timers:
//   - SAE retransmission timer t0 (IEEE 802.11-2020 12.4.8.6): Commit re-sent in
//     Committed, Confirm re-sent (send-confirm incremented) in Confirmed, a
//     repeated peer Commit in Confirmed answered with Commit + Confirm, Sync
//     bounded by dot11RSNASAESync (then the attempt fails, keys wiped).
//   - SA Query (IEEE 802.11-2020 11.13): an unprotected Deauth/Disassoc with
//     reason 6/7 while PMF is active starts the procedure (protected SA Query
//     Requests with random transaction ids, retried every 201 TU); a matching
//     protected Response keeps the association, no Response within 1000 TU
//     tears it down; protected Requests from the AP are answered; unprotected
//     SA Query frames are dropped.
//   - Association comeback (status 30 + Timeout Interval type 3), bounded.
// Drives the real mlme/wdev/wpa3_sae/fourway code against MockSaeAp with an
// injected MLME clock and a SendMgmtFrame tap that simulates frame loss.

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

constexpr u8 kApMac[6] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x77};
constexpr u8 kStaMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x77};
constexpr char kSsid[] = "DuetOS-WPA3-Timers";
constexpr char kPass[] = "sa-query-and-sae-retransmit";

u64 g_now_ms = 5000u;
u64 FakeNow()
{
    return g_now_ms;
}

// SendMgmtFrame interposer: records every STA frame and either forwards it to
// the mock AP or drops it (simulated loss), per frame kind.
struct TxFrame
{
    u8 bytes[400];
    u32 len;
};

struct TxTap
{
    ::duetos::core::Result<void> (*forward)(WirelessDevice*, const u8*, u32, u8);
    bool drop_commit;
    bool drop_confirm;
    bool drop_assoc;
    bool drop_action;
    TxFrame frames[32];
    u32 count;
};

TxTap g_tap{};

u8 FrameSubtype(const u8* f)
{
    return static_cast<u8>((f[0] >> 4u) & 0x0Fu);
}

u16 AuthSeq(const u8* f)
{
    return ReadLe16(f, 26u);
}

::duetos::core::Result<void> TapSendMgmt(WirelessDevice* wdev, const u8* frame, u32 len, u8 channel)
{
    if (g_tap.count < 32u && len <= sizeof(g_tap.frames[0].bytes))
    {
        std::memcpy(g_tap.frames[g_tap.count].bytes, frame, len);
        g_tap.frames[g_tap.count].len = len;
        ++g_tap.count;
    }
    const u8 st = FrameSubtype(frame);
    bool drop = false;
    if (st == static_cast<u8>(MgmtSubtype::Authentication) && len >= 28u)
        drop = (AuthSeq(frame) == kSaeAuthSeqCommit) ? g_tap.drop_commit : g_tap.drop_confirm;
    else if (st == static_cast<u8>(MgmtSubtype::AssocRequest))
        drop = g_tap.drop_assoc;
    else if (st == static_cast<u8>(MgmtSubtype::Action))
        drop = true; // the mock AP has no SA Query responder
    if (drop)
        return ::duetos::core::Result<void>{};
    return g_tap.forward(wdev, frame, len, channel);
}

struct Rig
{
    MockSaeAp ap;
    WirelessDevice wdev;
};

// Mock AP + STA, scanned, with the tap installed (nothing sent yet).
void RigInit(Rig* rig)
{
    *rig = Rig{};
    EXPECT_TRUE(MockSaeApInit(&rig->ap, kSsid, kPass, kApMac, 36u, SaePweMethod::HashToElement).has_value());
    std::memcpy(rig->wdev.mac, kStaMac, 6u);
    rig->wdev.op_state = WirelessOpState::Idle;
    MockSaeApAttachOps(&rig->ap, &rig->wdev);
    WirelessScanRequest sr{};
    EXPECT_TRUE(MlmeScanAndWait(&rig->wdev, sr, 2u).has_value());
    g_tap = TxTap{};
    g_tap.forward = rig->wdev.ops.SendMgmtFrame;
    rig->wdev.ops.SendMgmtFrame = TapSendMgmt;
}

::duetos::core::Result<void> Connect(Rig* rig)
{
    MlmeConnectRequest req{};
    req.ssid_len = static_cast<u8>(std::strlen(kSsid));
    std::memcpy(req.ssid, kSsid, req.ssid_len);
    std::memcpy(req.passphrase, kPass, std::strlen(kPass));
    req.require_wpa3 = true;
    req.sae_method = SaePweMethod::HashToElement;
    return MlmeConnect(&rig->wdev, req);
}

// Simulates the driver RX path: a frame with FC.Protected is reported as
// protection-verified (decrypted + MIC OK) unless `forged` (attacker set the
// Protected bit; the driver's crypto check did not pass / never ran).
::duetos::core::Result<void> DeliverMgmt(WirelessDevice* wdev, const u8* frame, u32 len, bool forged = false)
{
    WirelessFrameRx rx{};
    rx.frame = frame;
    rx.frame_len = len;
    rx.channel = 36u;
    rx.protection_verified = !forged && (ReadLe16(frame, 0u) & kFcProtected) != 0u;
    return WirelessDeliverMgmt(wdev, rx);
}

u32 WriteHeader(u8 subtype, bool protect, u8* out)
{
    u16 fc = static_cast<u16>(static_cast<u16>(static_cast<u16>(FrameType::Management) << kFcTypeShift) |
                              static_cast<u16>(static_cast<u16>(subtype) << kFcSubtypeShift));
    if (protect)
        fc = static_cast<u16>(fc | kFcProtected);
    std::memset(out, 0, 24u);
    WriteLe16(out, 0u, fc);
    std::memcpy(out + 4u, kStaMac, 6u);
    std::memcpy(out + 10u, kApMac, 6u);
    std::memcpy(out + 16u, kApMac, 6u);
    return 24u;
}

u32 BuildAction(u8 action, u16 trans_id, bool protect, u8* out)
{
    u32 o = WriteHeader(static_cast<u8>(MgmtSubtype::Action), protect, out);
    out[o++] = kActionCategorySaQuery;
    out[o++] = action;
    WriteLe16(out, o, trans_id);
    return o + 2u;
}

u32 BuildDeauth(u16 reason, bool protect, u8* out)
{
    const u32 o = WriteHeader(static_cast<u8>(MgmtSubtype::Deauthentication), protect, out);
    WriteLe16(out, o, reason);
    return o + 2u;
}

// ===========================================================================
// 1. SAE t0: Commit retransmitted every dot11RSNASAERetransPeriod until Sync
//    exceeds dot11RSNASAESync, then the attempt fails.
// ===========================================================================
void TestSaeCommitRetransmitAndSyncExhaustion()
{
    static Rig rig;
    RigInit(&rig);
    g_tap.drop_commit = true;
    g_now_ms = 10000u;
    EXPECT_TRUE(Connect(&rig).has_value());
    WirelessDevice& w = rig.wdev;
    EXPECT_EQ(w.op_state, WirelessOpState::Authenticating);
    EXPECT_EQ(w.sae.state, SaeState::Committed);
    EXPECT_TRUE(w.sae_t0_armed);
    EXPECT_EQ(w.sae_t0_deadline_ms, 10000u + kMlmeSaeRetransPeriodMs);
    EXPECT_EQ(g_tap.count, 1u);
    const TxFrame first = g_tap.frames[0];

    // Not yet due.
    MlmeServiceTimers(&w, 10000u + kMlmeSaeRetransPeriodMs - 1u);
    EXPECT_EQ(g_tap.count, 1u);
    EXPECT_EQ(w.sae_sync, 0u);

    u64 now = 10000u;
    for (u32 i = 1u; i <= kMlmeSaeMaxSync; ++i)
    {
        now += kMlmeSaeRetransPeriodMs;
        MlmeServiceTimers(&w, now);
        EXPECT_EQ(w.sae_sync, i);
        EXPECT_EQ(g_tap.count, 1u + i);
        // Identical Commit: same scalar, element and (absent) token.
        EXPECT_EQ(g_tap.frames[i].len, first.len);
        EXPECT_EQ(std::memcmp(g_tap.frames[i].bytes, first.bytes, first.len), 0);
        EXPECT_EQ(w.op_state, WirelessOpState::Authenticating);
        EXPECT_TRUE(w.sae_t0_armed);
    }
    EXPECT_EQ(w.sae_retransmits, kMlmeSaeMaxSync);

    // Sync would exceed dot11RSNASAESync: fail, keys and timers wiped.
    now += kMlmeSaeRetransPeriodMs;
    MlmeServiceTimers(&w, now);
    EXPECT_EQ(w.op_state, WirelessOpState::Failed);
    EXPECT_FALSE(w.sae_active);
    EXPECT_FALSE(w.sae_t0_armed);
    EXPECT_EQ(g_tap.count, 1u + kMlmeSaeMaxSync);
    MockSaeApWipe(&rig.ap);
}

// ===========================================================================
// 2. SAE in Confirmed: t0 re-sends Confirm (send-confirm incremented), a
//    repeated peer Commit re-sends Commit + Confirm, a different Commit is
//    discarded, and the exchange then completes.
// ===========================================================================
void TestSaeConfirmRetransmitAndDuplicateCommit()
{
    static Rig rig;
    RigInit(&rig);
    g_tap.drop_confirm = true;
    g_now_ms = 20000u;
    EXPECT_TRUE(Connect(&rig).has_value());
    WirelessDevice& w = rig.wdev;
    EXPECT_EQ(w.op_state, WirelessOpState::Authenticating);
    EXPECT_EQ(w.sae.state, SaeState::Confirmed);
    EXPECT_TRUE(w.sae_t0_armed);
    EXPECT_EQ(w.sae.send_confirm, 1u);
    EXPECT_EQ(g_tap.count, 2u); // Commit + (dropped) Confirm

    // Repeated AP Commit (re-encoded from the AP's own instance).
    u8 dup[400] = {};
    u32 hdr = WriteHeader(static_cast<u8>(MgmtSubtype::Authentication), false, dup);
    u32 body = 0u;
    EXPECT_TRUE(SaeRebuildCommit(rig.ap.sae, dup + hdr, static_cast<u32>(sizeof(dup)) - hdr, &body).has_value());
    g_tap.drop_commit = true;
    EXPECT_TRUE(DeliverMgmt(&w, dup, hdr + body).has_value());
    EXPECT_EQ(w.sae_sync, 1u);
    EXPECT_EQ(g_tap.count, 4u);
    EXPECT_EQ(AuthSeq(g_tap.frames[2].bytes), kSaeAuthSeqCommit);
    EXPECT_EQ(std::memcmp(g_tap.frames[2].bytes, g_tap.frames[0].bytes, g_tap.frames[0].len), 0);
    EXPECT_EQ(AuthSeq(g_tap.frames[3].bytes), kSaeAuthSeqConfirm);
    EXPECT_EQ(w.sae.send_confirm, 2u);
    EXPECT_EQ(w.sae.state, SaeState::Confirmed);

    // A different Commit in Confirmed is discarded: nothing sent, Sync kept.
    dup[hdr + 8u] = static_cast<u8>(dup[hdr + 8u] ^ 0x01u);
    EXPECT_FALSE(DeliverMgmt(&w, dup, hdr + body).has_value());
    EXPECT_EQ(g_tap.count, 4u);
    EXPECT_EQ(w.sae_sync, 1u);
    EXPECT_EQ(w.op_state, WirelessOpState::Authenticating);

    // t0 expiry in Confirmed: Confirm re-sent (send-confirm 3), now delivered.
    g_tap.drop_confirm = false;
    g_tap.drop_commit = false;
    MlmeServiceTimers(&w, w.sae_t0_deadline_ms);
    EXPECT_EQ(w.sae_sync, 2u);
    EXPECT_EQ(AuthSeq(g_tap.frames[4].bytes), kSaeAuthSeqConfirm);
    EXPECT_EQ(ReadLe16(g_tap.frames[4].bytes, 30u), 3u);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    EXPECT_FALSE(w.sae_t0_armed);
    EXPECT_TRUE(w.pmf_active);
    MockSaeApWipe(&rig.ap);
}

// ===========================================================================
// 3. Association comeback (status 30 + Timeout Interval type 3).
// ===========================================================================
u32 BuildAssocResp(u16 status, bool with_tie, u32 tu, u8* out)
{
    u32 o = WriteHeader(static_cast<u8>(MgmtSubtype::AssocResponse), false, out);
    WriteLe16(out, o, 0x0011u);
    WriteLe16(out, o + 2u, status);
    WriteLe16(out, o + 4u, 0u);
    o += 6u;
    if (with_tie)
    {
        out[o++] = kIeTimeoutInterval;
        out[o++] = kIeTimeoutIntervalLen;
        out[o++] = kTimeoutIntervalAssocComeback;
        out[o++] = static_cast<u8>(tu & 0xFFu);
        out[o++] = static_cast<u8>((tu >> 8u) & 0xFFu);
        out[o++] = static_cast<u8>((tu >> 16u) & 0xFFu);
        out[o++] = static_cast<u8>((tu >> 24u) & 0xFFu);
    }
    return o;
}

void TestAssocComeback()
{
    static Rig rig;
    RigInit(&rig);
    g_tap.drop_assoc = true;
    g_now_ms = 30000u;
    EXPECT_TRUE(Connect(&rig).has_value());
    WirelessDevice& w = rig.wdev;
    EXPECT_EQ(w.op_state, WirelessOpState::Associating);
    EXPECT_EQ(w.sae.state, SaeState::Accepted);
    EXPECT_FALSE(w.sae_t0_armed);
    const u32 sent_before = g_tap.count;

    u8 resp[64] = {};
    u32 len = BuildAssocResp(kStatusAssocRejectedTemporarily, true, 100u, resp);
    EXPECT_TRUE(DeliverMgmt(&w, resp, len).has_value());
    EXPECT_TRUE(w.assoc_comeback_pending);
    EXPECT_EQ(w.assoc_comeback_deadline_ms, 30000u + 103u); // 100 TU = 102.4 ms, rounded up
    EXPECT_EQ(w.op_state, WirelessOpState::Associating);

    MlmeServiceTimers(&w, 30000u + 102u);
    EXPECT_EQ(g_tap.count, sent_before);
    // Comeback elapsed: Association Request re-sent, now answered by the AP.
    g_tap.drop_assoc = false;
    MlmeServiceTimers(&w, 30000u + 103u);
    EXPECT_EQ(g_tap.count, sent_before + 1u);
    EXPECT_EQ(FrameSubtype(g_tap.frames[sent_before].bytes), static_cast<u8>(MgmtSubtype::AssocRequest));
    EXPECT_FALSE(w.assoc_comeback_pending);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    MockSaeApWipe(&rig.ap);

    // Fail closed: no Timeout Interval, excessive comeback, too many deferrals.
    struct Case
    {
        bool tie;
        u32 tu;
        u32 repeats;
    };
    const Case cases[3] = {{false, 0u, 1u}, {true, 20000u, 1u}, {true, 10u, kMlmeAssocComebackMaxCount + 1u}};
    for (const Case& c : cases)
    {
        RigInit(&rig);
        g_tap.drop_assoc = true;
        EXPECT_TRUE(Connect(&rig).has_value());
        EXPECT_EQ(rig.wdev.op_state, WirelessOpState::Associating);
        len = BuildAssocResp(kStatusAssocRejectedTemporarily, c.tie, c.tu, resp);
        for (u32 i = 0u; i + 1u < c.repeats; ++i)
        {
            EXPECT_TRUE(DeliverMgmt(&rig.wdev, resp, len).has_value());
            MlmeServiceTimers(&rig.wdev, rig.wdev.assoc_comeback_deadline_ms);
        }
        EXPECT_FALSE(DeliverMgmt(&rig.wdev, resp, len).has_value());
        EXPECT_EQ(rig.wdev.op_state, WirelessOpState::Failed);
        EXPECT_FALSE(rig.wdev.assoc_comeback_pending);
        MockSaeApWipe(&rig.ap);
    }
}

// ===========================================================================
// 4. SA Query (IEEE 802.11-2020 11.13) with PMF active.
// ===========================================================================
void TestSaQuery()
{
    static Rig rig;
    RigInit(&rig);
    g_now_ms = 40000u;
    EXPECT_TRUE(Connect(&rig).has_value());
    WirelessDevice& w = rig.wdev;
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    EXPECT_TRUE(w.pmf_active);
    u32 sent = g_tap.count;

    u8 f[64] = {};
    // Reason 1: dropped, no SA Query (unchanged behaviour).
    u32 len = BuildDeauth(kReasonUnspecified, false, f);
    EXPECT_FALSE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_FALSE(w.sa_query_active);
    EXPECT_EQ(g_tap.count, sent);

    // Reason 7 unprotected: dropped AND SA Query started with a protected Request.
    len = BuildDeauth(kReasonClass3FromNonAssoc, false, f);
    auto r = DeliverMgmt(&w, f, len);
    EXPECT_FALSE(r.has_value());
    EXPECT_EQ(r.error(), core::ErrorCode::PermissionDenied);
    EXPECT_TRUE(w.sa_query_active);
    EXPECT_EQ(w.sa_query_started, 1u);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    EXPECT_EQ(g_tap.count, sent + 1u);
    const u8* req = g_tap.frames[sent].bytes;
    EXPECT_EQ(g_tap.frames[sent].len, kMlmeSaQueryFrameBytes);
    EXPECT_EQ(FrameSubtype(req), static_cast<u8>(MgmtSubtype::Action));
    EXPECT_TRUE((ReadLe16(req, 0u) & kFcProtected) != 0u);
    EXPECT_EQ(std::memcmp(req + 4u, kApMac, 6u), 0);
    EXPECT_EQ(req[24], kActionCategorySaQuery);
    EXPECT_EQ(req[25], kSaQueryActionRequest);
    const u16 tid = ReadLe16(req, 26u);
    EXPECT_EQ(w.sa_query_trans_ids[0], tid);

    // A second reason-6 frame does not restart the procedure.
    len = BuildDeauth(kReasonClass2FromNonAuth, false, f);
    EXPECT_FALSE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_EQ(w.sa_query_started, 1u);
    EXPECT_EQ(g_tap.count, sent + 1u);

    // Unprotected Response: dropped and counted. Wrong id: discarded.
    const u32 drops = w.unprotected_mgmt_drops;
    len = BuildAction(kSaQueryActionResponse, tid, false, f);
    EXPECT_FALSE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_EQ(w.unprotected_mgmt_drops, drops + 1u);
    EXPECT_TRUE(w.sa_query_active);
    len = BuildAction(kSaQueryActionResponse, static_cast<u16>(tid ^ 0x5A5Au), true, f);
    EXPECT_FALSE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_TRUE(w.sa_query_active);

    // Review S1: a forged Response (Protected bit set, but the driver did not
    // validate CCMP/BIP) must not confirm the association.
    const u32 unverified = w.unverified_protected_mgmt_drops;
    len = BuildAction(kSaQueryActionResponse, tid, true, f);
    auto fr = DeliverMgmt(&w, f, len, /*forged=*/true);
    EXPECT_FALSE(fr.has_value());
    EXPECT_EQ(fr.error(), core::ErrorCode::PermissionDenied);
    EXPECT_TRUE(w.sa_query_active);
    EXPECT_EQ(w.sa_query_confirmed, 0u);
    EXPECT_EQ(w.unverified_protected_mgmt_drops, unverified + 1u);

    // Matching protected Response: association kept, procedure over.
    len = BuildAction(kSaQueryActionResponse, tid, true, f);
    EXPECT_TRUE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_FALSE(w.sa_query_active);
    EXPECT_EQ(w.sa_query_confirmed, 1u);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    MlmeServiceTimers(&w, 40000u + kMlmeSaQueryMaxTimeoutMs + 1u);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);

    // Protected SA Query Request from the AP is answered with the same id.
    sent = g_tap.count;
    len = BuildAction(kSaQueryActionRequest, 0xBEEFu, true, f);
    EXPECT_TRUE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_EQ(g_tap.count, sent + 1u);
    EXPECT_EQ(g_tap.frames[sent].bytes[25], kSaQueryActionResponse);
    EXPECT_EQ(ReadLe16(g_tap.frames[sent].bytes, 26u), 0xBEEFu);
    EXPECT_TRUE((ReadLe16(g_tap.frames[sent].bytes, 0u) & kFcProtected) != 0u);
    // ... but an unprotected one is not.
    len = BuildAction(kSaQueryActionRequest, 0xBEEFu, false, f);
    EXPECT_FALSE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_EQ(g_tap.count, sent + 1u);
    // ... nor a forged "protected" one.
    len = BuildAction(kSaQueryActionRequest, 0xBEEFu, true, f);
    EXPECT_FALSE(DeliverMgmt(&w, f, len, /*forged=*/true).has_value());
    EXPECT_EQ(g_tap.count, sent + 1u);

    // Review S1: a forged protected Deauth (any reason) is dropped without
    // touching the association or starting SA Query.
    len = BuildDeauth(kReasonUnspecified, true, f);
    auto fd = DeliverMgmt(&w, f, len, /*forged=*/true);
    EXPECT_FALSE(fd.has_value());
    EXPECT_EQ(fd.error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    EXPECT_TRUE(w.pmf_active);
    EXPECT_FALSE(crypto::ConstTimeIsZero(w.fw.ptk, kPtkBytes));
    EXPECT_EQ(w.unverified_protected_mgmt_drops, unverified + 3u);

    // No answer: retries every dot11AssociationSAQueryRetryTimeout, then the
    // association is torn down at dot11AssociationSAQueryMaximumTimeout.
    g_now_ms = 50000u;
    sent = g_tap.count;
    len = BuildDeauth(kReasonClass2FromNonAuth, false, f);
    EXPECT_FALSE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_TRUE(w.sa_query_active);
    EXPECT_EQ(g_tap.count, sent + 1u);
    MlmeServiceTimers(&w, 50000u + kMlmeSaQueryRetryTimeoutMs - 1u);
    EXPECT_EQ(g_tap.count, sent + 1u);
    MlmeServiceTimers(&w, 50000u + kMlmeSaQueryRetryTimeoutMs);
    EXPECT_EQ(g_tap.count, sent + 2u);
    EXPECT_EQ(w.sa_query_trans_count, 2u);
    MlmeServiceTimers(&w, 50000u + kMlmeSaQueryMaxTimeoutMs - 1u);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    MlmeServiceTimers(&w, 50000u + kMlmeSaQueryMaxTimeoutMs);
    EXPECT_EQ(w.sa_query_timeouts, 1u);
    EXPECT_FALSE(w.sa_query_active);
    EXPECT_EQ(w.op_state, WirelessOpState::Idle);
    EXPECT_FALSE(w.pmf_active);
    EXPECT_TRUE(crypto::ConstTimeIsZero(w.fw.ptk, kPtkBytes));
    MockSaeApWipe(&rig.ap);
}

void TestSaQueryFrameBuilder()
{
    u8 out[kMlmeSaQueryFrameBytes] = {};
    auto r = MlmeBuildSaQueryFrame(kStaMac, kApMac, kSaQueryActionRequest, 0x1234u, out, sizeof(out));
    EXPECT_TRUE(r.has_value());
    EXPECT_EQ(r.value(), kMlmeSaQueryFrameBytes);
    EXPECT_FALSE(MlmeBuildSaQueryFrame(kStaMac, kApMac, 2u, 0u, out, sizeof(out)).has_value());
    EXPECT_FALSE(MlmeBuildSaQueryFrame(kStaMac, kApMac, 0u, 0u, out, kMlmeSaQueryFrameBytes - 1u).has_value());
    EXPECT_EQ(kMlmeSaQueryMaxTimeoutMs, 1024u);
    EXPECT_EQ(kMlmeSaQueryRetryTimeoutMs, 206u);
}

} // namespace

// Review S1 (cycle 2): MFP is only negotiated on a driver that verifies
// protected management frames (WirelessDeviceOps::verifies_mgmt_protection).
// A driver with the same radio ops but no such verification would drop the
// AP's genuine protected SA Query Response and lose the link, so WPA3-SAE
// (which mandates PMF) is refused on it before anything is transmitted and
// pmf_active never becomes true. The verifying mock device connects with
// PMF in effect and keeps the association on a verified protected response.
void TestPmfRequiresVerifyingDriver()
{
    static Rig rig;
    RigInit(&rig);
    g_now_ms = 60000u;
    const WirelessDeviceOps attached = rig.wdev.ops;
    WirelessDeviceOps plain{};
    plain.drv_ctx = attached.drv_ctx;
    plain.Up = attached.Up;
    plain.Down = attached.Down;
    plain.Scan = attached.Scan;
    plain.Authenticate = attached.Authenticate;
    plain.Associate = attached.Associate;
    plain.Disconnect = attached.Disconnect;
    plain.InstallKey = attached.InstallKey;
    plain.SendMgmtFrame = attached.SendMgmtFrame;
    plain.SendEapolFrame = attached.SendEapolFrame;
    plain.SendDataFrame = attached.SendDataFrame;
    rig.wdev.ops = plain;
    const u32 sent = g_tap.count;
    auto r = Connect(&rig);
    EXPECT_FALSE(r.has_value());
    EXPECT_EQ(g_tap.count, sent); // no SAE Commit went out
    EXPECT_FALSE(rig.wdev.pmf_active);
    EXPECT_TRUE(rig.wdev.op_state != WirelessOpState::Connected);

    // The verifying device: PMF in effect, and a verified protected SA Query
    // Response ends an SA Query with the association kept.
    RigInit(&rig);
    EXPECT_TRUE(Connect(&rig).has_value());
    WirelessDevice& w = rig.wdev;
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
    EXPECT_TRUE(w.pmf_active);
    u8 f[64] = {};
    u32 len = BuildDeauth(kReasonClass3FromNonAssoc, false, f);
    (void)DeliverMgmt(&w, f, len);
    EXPECT_TRUE(w.sa_query_active);
    const u16 tid = w.sa_query_trans_ids[0];
    len = BuildAction(kSaQueryActionResponse, tid, true, f);
    EXPECT_TRUE(DeliverMgmt(&w, f, len).has_value());
    EXPECT_FALSE(w.sa_query_active);
    EXPECT_EQ(w.op_state, WirelessOpState::Connected);
}

int main()
{
    MlmeSetClockForTest(&FakeNow);
    TestSaQueryFrameBuilder();
    TestSaeCommitRetransmitAndSyncExhaustion();
    TestSaeConfirmRetransmitAndDuplicateCommit();
    TestAssocComeback();
    TestSaQuery();
    TestPmfRequiresVerifyingDriver();
    MlmeSetClockForTest(nullptr);
    return duetos_host_test::finish_main("wifi_saquery_sae_retrans_wave26");
}
